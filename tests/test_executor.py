"""Tests del ejecutor Nmap.

Algunos tests utilizan binarios de sistema (echo, sleep) en lugar de
nmap real para no depender de la presencia del binario en el entorno
de pruebas.
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from nmap_assistant.executor import ExecutionError, NmapExecutor


# ─── Casos básicos ────────────────────────────────────────────
class TestExecutorBasic:
    def test_rejects_non_nmap_command(self) -> None:
        executor = NmapExecutor()
        with pytest.raises(ExecutionError, match="nmap"):
            executor.execute(["ls"])

    def test_rejects_empty_argv(self) -> None:
        executor = NmapExecutor()
        with pytest.raises(ExecutionError):
            executor.execute([])

    def test_handles_missing_binary(self) -> None:
        """Si nmap no existe, lanza ExecutionError clara."""
        executor = NmapExecutor()
        # Patch para forzar FileNotFoundError
        with patch("subprocess.Popen", side_effect=FileNotFoundError):
            with pytest.raises(ExecutionError, match="PATH"):
                executor.execute(["nmap", "127.0.0.1"])


# ─── Timeout ─────────────────────────────────────────────────
class TestExecutorTimeout:
    """Comprobamos timeout usando un Popen mockeado."""

    def test_timeout_marks_result_and_terminates(self) -> None:
        import subprocess
        from unittest.mock import MagicMock

        executor = NmapExecutor(default_timeout=0.5)

        fake_proc = MagicMock()
        fake_proc.pid = 12345
        # communicate() lanza TimeoutExpired la primera vez (la espera con
        # timeout) y devuelve datos parciales la segunda (la limpieza).
        fake_proc.communicate.side_effect = [
            subprocess.TimeoutExpired(cmd="nmap", timeout=0.5),
            ("salida parcial", "stderr parcial"),
        ]
        fake_proc.poll.return_value = -15  # ya terminado tras SIGTERM

        with patch("subprocess.Popen", return_value=fake_proc), \
             patch("os.killpg"), patch("os.getpgid", return_value=12345):
            result = executor.execute(["nmap", "192.168.1.1"], timeout=0.5)

        assert result.timed_out
        assert "salida parcial" in result.stdout
        assert not result.succeeded


# ─── Interrupción RF-11 ──────────────────────────────────────
class TestExecutorInterrupt:
    """RF-11: el ejecutor preserva la salida parcial al interrumpir."""

    def test_keyboard_interrupt_collects_partial_output(self) -> None:
        from unittest.mock import MagicMock

        executor = NmapExecutor()

        fake_proc = MagicMock()
        fake_proc.pid = 12345
        fake_proc.communicate.side_effect = [
            KeyboardInterrupt(),  # primera espera: usuario interrumpe
            ("hosts descubiertos hasta ahora", ""),  # tras SIGTERM
        ]
        fake_proc.poll.return_value = -2  # SIGINT-like, ya terminado

        with patch("subprocess.Popen", return_value=fake_proc), \
             patch("os.killpg"), patch("os.getpgid", return_value=12345):
            result = executor.execute(["nmap", "192.168.1.0/24"])

        assert result.was_interrupted
        assert "hosts descubiertos" in result.stdout

    def test_kills_process_if_does_not_terminate(self) -> None:
        import subprocess
        from unittest.mock import MagicMock

        executor = NmapExecutor(graceful_termination_seconds=0.1)

        fake_proc = MagicMock()
        fake_proc.pid = 12345
        # El proceso no termina aunque le mandemos SIGTERM:
        # communicate() bloquea (lanza TimeoutExpired durante la limpieza).
        fake_proc.communicate.side_effect = [
            KeyboardInterrupt(),
            subprocess.TimeoutExpired(cmd="nmap", timeout=0.1),
        ]
        # poll() devuelve None hasta el segundo killpg (con SIGKILL).
        fake_proc.poll.return_value = None

        with patch("subprocess.Popen", return_value=fake_proc), \
             patch("os.killpg") as killpg, \
             patch("os.getpgid", return_value=12345):
            executor.execute(["nmap", "192.168.1.0/24"])
            # Debe haber al menos dos llamadas a killpg: SIGTERM y SIGKILL.
            assert killpg.call_count >= 2


# ─── ExecutionResult ─────────────────────────────────────────
class TestExecutionResultProperties:
    def test_succeeded_when_zero_returncode(self) -> None:
        from nmap_assistant.executor import ExecutionResult

        result = ExecutionResult(
            command="nmap 127.0.0.1",
            argv=["nmap", "127.0.0.1"],
            return_code=0,
            stdout="ok",
            stderr="",
        )
        assert result.succeeded

    def test_not_succeeded_if_interrupted(self) -> None:
        from nmap_assistant.executor import ExecutionResult

        result = ExecutionResult(
            command="nmap 127.0.0.1",
            argv=["nmap", "127.0.0.1"],
            return_code=0,
            stdout="ok parcial",
            stderr="",
            was_interrupted=True,
        )
        assert not result.succeeded

    def test_not_succeeded_if_timed_out(self) -> None:
        from nmap_assistant.executor import ExecutionResult

        result = ExecutionResult(
            command="nmap 127.0.0.1",
            argv=["nmap", "127.0.0.1"],
            return_code=-15,
            stdout="parcial",
            stderr="",
            timed_out=True,
        )
        assert not result.succeeded
