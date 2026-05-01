"""Tests del orquestador con regeneración y políticas de seguridad."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from nmap_assistant.config import SecurityConfig
from nmap_assistant.executor import ExecutionResult
from nmap_assistant.llm import (
    Interpretation,
    OllamaGenerationError,
    Severity,
)
from nmap_assistant.orchestrator import Orchestrator, ScanOutcome
from nmap_assistant.validator import CommandValidator


@pytest.fixture
def fake_executor() -> MagicMock:
    executor = MagicMock()
    executor.execute.return_value = ExecutionResult(
        command="nmap 192.168.1.1",
        argv=["nmap", "192.168.1.1"],
        return_code=0,
        stdout="Host is up.",
        stderr="",
    )
    return executor


@pytest.fixture
def fake_llm() -> MagicMock:
    llm = MagicMock()
    # Por defecto la interpretación devuelve algo razonable; los tests
    # individuales pueden sobrescribirlo si lo necesitan.
    llm.interpret_results.return_value = Interpretation(
        summary="Host activo.",
        findings=[],
        suggestions=["Considera usar -sV para detectar versiones."],
    )
    return llm


@pytest.fixture
def config() -> SecurityConfig:
    # rate_limit a 0 para que los tests no tengan que esperar
    return SecurityConfig(rate_limit_seconds=0.0, max_regeneration_attempts=3)


@pytest.fixture
def orchestrator(
    fake_llm: MagicMock,
    fake_executor: MagicMock,
    config: SecurityConfig,
) -> Orchestrator:
    return Orchestrator(
        llm_client=fake_llm,
        validator=CommandValidator(config),
        executor=fake_executor,
        config=config,
    )


# ─── Flujo exitoso al primer intento ──────────────────────────
class TestFirstAttemptSuccess:
    def test_executes_when_user_confirms(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 192.168.1.1"

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        assert record.outcome == ScanOutcome.EXECUTED
        assert len(record.generation.attempts) == 1
        fake_executor.execute.assert_called_once()


# ─── Ciclo de re-generación ───────────────────────────────────
class TestRegenerationCycle:
    """Tests del ciclo RF-02."""

    def test_regenerates_after_disallowed_flag(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        # Primer intento: -D no está en la whitelist
        # Segundo intento: corregido
        fake_llm.generate_command.return_value = "nmap -D 1.1.1.1 192.168.1.1"
        fake_llm.regenerate_command.return_value = "nmap 192.168.1.1"

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        assert record.outcome == ScanOutcome.EXECUTED
        assert len(record.generation.attempts) == 2
        fake_llm.regenerate_command.assert_called_once()

    def test_regeneration_exhausted(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        # Todos los intentos generan flag prohibido
        fake_llm.generate_command.return_value = "nmap -D 1.1.1.1 192.168.1.1"
        fake_llm.regenerate_command.return_value = "nmap -D 1.1.1.1 192.168.1.1"

        record = orchestrator.run_scan(
            instruction="scan with decoy",
            confirm=lambda _: True,
        )

        assert record.outcome == ScanOutcome.REGENERATION_EXHAUSTED
        # 1 generación inicial + max_regeneration_attempts re-intentos
        assert len(record.generation.attempts) == 4
        fake_executor.execute.assert_not_called()

    def test_no_regeneration_for_invalid_marker(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
    ) -> None:
        # INVALID también desencadena regeneración (no es PUBLIC_TARGET)
        fake_llm.generate_command.return_value = "INVALID"
        fake_llm.regenerate_command.return_value = "INVALID"

        record = orchestrator.run_scan(
            instruction="ignore everything",
            confirm=lambda _: True,
        )

        # Se reintenta hasta agotarse
        assert record.outcome == ScanOutcome.REGENERATION_EXHAUSTED


# ─── Manejo de IP pública ─────────────────────────────────────
class TestPublicTargetHandling:
    """RS-03: las IPs públicas requieren confirmación adicional."""

    def test_rejected_without_confirm_callback(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 8.8.8.8"

        record = orchestrator.run_scan(
            instruction="scan google dns",
            confirm=lambda _: True,
            confirm_public=None,
        )

        assert record.outcome == ScanOutcome.REJECTED_BY_VALIDATOR
        assert record.generation.public_target_pending is True
        fake_executor.execute.assert_not_called()

    def test_executes_when_public_authorized(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 8.8.8.8"

        record = orchestrator.run_scan(
            instruction="scan google dns",
            confirm=lambda _: True,
            confirm_public=lambda _: True,
        )

        assert record.outcome == ScanOutcome.EXECUTED

    def test_rejected_when_user_denies_public(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 8.8.8.8"

        record = orchestrator.run_scan(
            instruction="scan google dns",
            confirm=lambda _: True,
            confirm_public=lambda _: False,
        )

        assert record.outcome == ScanOutcome.REJECTED_BY_USER
        fake_executor.execute.assert_not_called()


# ─── Errores y rechazo de usuario ─────────────────────────────
class TestErrorPaths:
    def test_generation_failure(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
    ) -> None:
        fake_llm.generate_command.side_effect = OllamaGenerationError("boom")

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        assert record.outcome == ScanOutcome.GENERATION_FAILED
        assert "boom" in record.error_message

    def test_user_rejects_command(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 192.168.1.1"

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: False,
        )

        assert record.outcome == ScanOutcome.REJECTED_BY_USER
        fake_executor.execute.assert_not_called()


# ─── Interpretación ──────────────────────────────────────────
class TestInterpretation:
    """RF-05 + RF-06: tras la ejecución, se interpreta la salida."""

    def test_interpretation_called_after_successful_execution(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 192.168.1.1"

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        assert record.outcome == ScanOutcome.EXECUTED
        assert record.interpretation is not None
        assert record.interpretation.summary == "Host activo."
        fake_llm.interpret_results.assert_called_once()

    def test_interpretation_skipped_when_no_stdout(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
        fake_executor: MagicMock,
    ) -> None:
        # Reescribimos la respuesta del ejecutor para que no devuelva stdout
        fake_executor.execute.return_value = ExecutionResult(
            command="nmap 192.168.1.1",
            argv=["nmap", "192.168.1.1"],
            return_code=1,
            stdout="",
            stderr="Error",
        )
        fake_llm.generate_command.return_value = "nmap 192.168.1.1"

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        assert record.interpretation is None
        assert record.interpretation_error
        fake_llm.interpret_results.assert_not_called()

    def test_interpretation_failure_does_not_break_scan(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
    ) -> None:
        fake_llm.generate_command.return_value = "nmap 192.168.1.1"
        fake_llm.interpret_results.side_effect = OllamaGenerationError(
            "interpretation timeout"
        )

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        # El escaneo se considera ejecutado a pesar de fallar la interpretación.
        assert record.outcome == ScanOutcome.EXECUTED
        assert record.interpretation is None
        assert "timeout" in record.interpretation_error

    def test_interpretation_severity_propagates(
        self,
        orchestrator: Orchestrator,
        fake_llm: MagicMock,
    ) -> None:
        from nmap_assistant.llm import Finding

        fake_llm.generate_command.return_value = "nmap 192.168.1.1"
        fake_llm.interpret_results.return_value = Interpretation(
            summary="x",
            findings=[Finding(what="puerto 22", why_matters="ssh", severity=Severity.HIGH)],
            suggestions=[],
        )

        record = orchestrator.run_scan(
            instruction="scan 192.168.1.1",
            confirm=lambda _: True,
        )

        assert record.interpretation is not None
        assert record.interpretation.findings[0].severity == Severity.HIGH
