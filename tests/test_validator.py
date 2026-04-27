"""Tests del validador sintáctico."""

from __future__ import annotations

import pytest

from nmap_assistant.validator import CommandValidator, RejectionReason


@pytest.fixture
def validator() -> CommandValidator:
    return CommandValidator()


# ─── Casos válidos ────────────────────────────────────────────
class TestValidCommands:
    """Comandos que el validador debe aceptar."""

    def test_simple_scan(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1")
        assert result.is_valid
        assert result.argv == ["nmap", "192.168.1.1"]

    def test_with_flags(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -sS -sV 192.168.1.1")
        assert result.is_valid
        assert result.argv is not None
        assert "-sS" in result.argv
        assert "-sV" in result.argv

    def test_hostname_target(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap example.local")
        assert result.is_valid

    def test_strips_whitespace(self, validator: CommandValidator) -> None:
        result = validator.validate("  nmap 192.168.1.1  \n")
        assert result.is_valid


# ─── Casos rechazados ─────────────────────────────────────────
class TestRejectedCommands:
    """Comandos que el validador debe rechazar."""

    def test_empty(self, validator: CommandValidator) -> None:
        result = validator.validate("")
        assert not result.is_valid
        assert result.reason == RejectionReason.EMPTY

    def test_only_whitespace(self, validator: CommandValidator) -> None:
        result = validator.validate("   \n\t  ")
        assert not result.is_valid
        assert result.reason == RejectionReason.EMPTY

    def test_invalid_marker(self, validator: CommandValidator) -> None:
        result = validator.validate("INVALID")
        assert not result.is_valid
        assert result.reason == RejectionReason.INVALID_MARKER

    def test_invalid_marker_lowercase(self, validator: CommandValidator) -> None:
        result = validator.validate("invalid")
        assert not result.is_valid
        assert result.reason == RejectionReason.INVALID_MARKER

    def test_not_nmap(self, validator: CommandValidator) -> None:
        result = validator.validate("ls -la")
        assert not result.is_valid
        assert result.reason == RejectionReason.NOT_NMAP

    def test_chained_commands_with_and(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1 && rm -rf /")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_chained_commands_with_or(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1 || cat /etc/passwd")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_pipe(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1 | grep open")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_redirection(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1 > /tmp/out")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_subshell(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap $(cat targets.txt)")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_backtick_subshell(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap `whoami`")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_semicolon(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap 192.168.1.1; echo done")
        assert not result.is_valid
        assert result.reason == RejectionReason.SHELL_OPERATOR

    def test_no_target(self, validator: CommandValidator) -> None:
        result = validator.validate("nmap -sS -sV")
        assert not result.is_valid
        assert result.reason == RejectionReason.NO_TARGET

    def test_unparseable_unclosed_quote(self, validator: CommandValidator) -> None:
        result = validator.validate('nmap "192.168.1.1')
        assert not result.is_valid
        assert result.reason == RejectionReason.UNPARSEABLE


# ─── Mensajes de rechazo ──────────────────────────────────────
class TestRejectionMessages:
    """Los mensajes de rechazo deben ser legibles para retroalimentar al LLM."""

    def test_messages_are_non_empty(self, validator: CommandValidator) -> None:
        for raw in ["", "INVALID", "ls", "nmap; rm", "nmap -sS"]:
            result = validator.validate(raw)
            assert not result.is_valid
            assert result.message  # mensaje no vacío
