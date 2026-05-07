"""Test de integración end-to-end del flujo completo.

Mockea el LLM y el ejecutor de Nmap para validar que todas las piezas
encajan correctamente: generación → validación → ejecución →
interpretación → registro en historial → exportación.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from nmap_assistant.config import SecurityConfig
from nmap_assistant.executor import ExecutionResult
from nmap_assistant.export import ExportFormat, export_entry
from nmap_assistant.history import EntryStatus, JsonlAuditLog
from nmap_assistant.llm import Finding, Interpretation, Severity
from nmap_assistant.orchestrator import Orchestrator, ScanOutcome
from nmap_assistant.validator import CommandValidator

SAMPLE_NMAP_OUTPUT = """\
Starting Nmap 7.95 ( https://nmap.org ) at 2026-05-06 12:00 UTC
Nmap scan report for 192.168.1.10
Host is up (0.0010s latency).

PORT     STATE SERVICE  VERSION
22/tcp   open  ssh      OpenSSH 8.9p1
80/tcp   open  http     Apache httpd 2.4.54
3306/tcp open  mysql    MySQL 8.0.31

Nmap done: 1 IP address (1 host up) scanned in 1.5 seconds
"""


@pytest.fixture
def mock_llm() -> MagicMock:
    llm = MagicMock()
    llm.generate_command.return_value = "nmap -sV 192.168.1.10"
    llm.interpret_results.return_value = Interpretation(
        summary="Host activo con SSH, HTTP y MySQL expuestos.",
        findings=[
            Finding(what="Puerto 22 (ssh) — OpenSSH 8.9p1", why_matters="", severity=Severity.LOW),
            Finding(what="Puerto 80 (http) — Apache 2.4.54", why_matters="", severity=Severity.LOW),
            Finding(
                what="Puerto 3306 (mysql) — MySQL 8.0.31",
                why_matters="Base de datos expuesta a la red",
                severity=Severity.MEDIUM,
            ),
        ],
        suggestions=[
            "Comprobar que MySQL no es accesible desde fuera de la red de confianza.",
            "Ejecutar scripts NSE de la categoría 'safe' contra los puertos descubiertos.",
        ],
    )
    return llm


@pytest.fixture
def mock_executor() -> MagicMock:
    executor = MagicMock()
    executor.execute.return_value = ExecutionResult(
        command="nmap -sV 192.168.1.10",
        argv=["nmap", "-sV", "192.168.1.10"],
        return_code=0,
        stdout=SAMPLE_NMAP_OUTPUT,
        stderr="",
    )
    return executor


class TestEndToEndFlow:
    """Flujo completo desde la instrucción hasta la exportación."""

    def test_full_scan_to_export(
        self,
        mock_llm: MagicMock,
        mock_executor: MagicMock,
        tmp_path: Path,
    ) -> None:
        # ── Configuración del sistema ──
        config = SecurityConfig(rate_limit_seconds=0.0)
        validator = CommandValidator(config)
        audit_path = tmp_path / "audit.jsonl"
        audit_log = JsonlAuditLog(audit_path)
        orchestrator = Orchestrator(
            llm_client=mock_llm,
            validator=validator,
            executor=mock_executor,
            config=config,
            audit_log=audit_log,
        )

        # ── Primer turno: escaneo ──
        record = orchestrator.run_scan(
            instruction="detecta los servicios de 192.168.1.10",
            confirm=lambda _: True,
        )

        # Validaciones del flujo principal
        assert record.outcome == ScanOutcome.EXECUTED
        assert record.execution is not None
        assert record.execution.succeeded
        assert record.interpretation is not None
        assert record.interpretation.summary
        assert len(record.interpretation.findings) == 3

        # Validaciones del historial
        assert len(orchestrator.history) == 1
        entry = orchestrator.history.entries[0]
        assert entry.is_successful
        assert entry.command == "nmap -sV 192.168.1.10"
        assert entry.summary == "Host activo con SSH, HTTP y MySQL expuestos."
        # Datos enriquecidos del parser
        assert len(entry.discovered) == 1
        host = entry.discovered[0]
        assert host["address"] == "192.168.1.10"
        port_numbers = sorted(p["number"] for p in host["ports"])
        assert port_numbers == [22, 80, 3306]

        # Validación del log de auditoría
        assert audit_path.exists()
        log_content = audit_path.read_text(encoding="utf-8")
        assert "192.168.1.10" in log_content

        # ── Segundo turno: contexto conversacional ──
        mock_llm.generate_command.reset_mock()
        mock_llm.generate_command.return_value = (
            "nmap -p 22,80,3306 --script default 192.168.1.10"
        )
        orchestrator.run_scan(
            instruction="ahora usa scripts NSE de la categoría default sobre esos puertos",
            confirm=lambda _: True,
        )

        # Comprobar que el contexto se pasó al LLM
        call_kwargs = mock_llm.generate_command.call_args.kwargs
        context = call_kwargs.get("context", "")
        assert "<conversation_history>" in context
        assert 'number="22"' in context
        assert 'number="3306"' in context
        assert 'address="192.168.1.10"' in context

        # ── Exportación de la primera entrada a TXT ──
        first_entry = orchestrator.history.entries[0]
        export_dir = tmp_path / "exports"
        out_txt = export_entry(first_entry, ExportFormat.TXT, export_dir)
        assert out_txt.exists()
        txt_content = out_txt.read_text(encoding="utf-8")
        assert "INFORME DE ESCANEO" in txt_content
        assert "nmap -sV 192.168.1.10" in txt_content
        assert "MySQL 8.0.31" in txt_content
        assert "Host activo con SSH" in txt_content


class TestEndToEndRejection:
    """El flujo también debe registrar correctamente los rechazos."""

    def test_rejected_by_validator_recorded(
        self,
        mock_llm: MagicMock,
        mock_executor: MagicMock,
        tmp_path: Path,
    ) -> None:
        config = SecurityConfig(rate_limit_seconds=0.0, max_regeneration_attempts=2)
        validator = CommandValidator(config)
        orchestrator = Orchestrator(
            llm_client=mock_llm,
            validator=validator,
            executor=mock_executor,
            config=config,
        )

        # El LLM insiste en flags prohibidos
        mock_llm.generate_command.return_value = "nmap -D 8.8.8.8 192.168.1.10"
        mock_llm.regenerate_command.return_value = "nmap -D 8.8.8.8 192.168.1.10"

        record = orchestrator.run_scan(
            instruction="usa señuelos para escanear",
            confirm=lambda _: True,
        )

        assert record.outcome == ScanOutcome.REGENERATION_EXHAUSTED
        # En el historial debe quedar registro
        assert len(orchestrator.history) == 1
        entry = orchestrator.history.entries[0]
        assert entry.status == EntryStatus.REGENERATION_EXHAUSTED
        assert entry.rejection_reason
        # No se ejecutó nada
        mock_executor.execute.assert_not_called()
