"""Tests del historial de sesión y log de auditoría."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from nmap_assistant.history import (
    EntryStatus,
    HistoryEntry,
    JsonlAuditLog,
    SessionHistory,
    redact_sensitive,
)


# ─── Modelo HistoryEntry ──────────────────────────────────────
class TestHistoryEntry:
    def test_now_factory(self) -> None:
        entry = HistoryEntry.now(
            instruction="x",
            status=EntryStatus.EXECUTED,
            command="nmap 192.168.1.1",
        )
        assert entry.instruction == "x"
        assert entry.status == EntryStatus.EXECUTED
        assert isinstance(entry.timestamp, datetime)
        assert entry.timestamp.tzinfo is not None

    def test_is_successful(self) -> None:
        executed = HistoryEntry.now("x", EntryStatus.EXECUTED, "nmap 1.1.1.1")
        rejected = HistoryEntry.now("x", EntryStatus.REJECTED_BY_VALIDATOR)
        assert executed.is_successful
        assert not rejected.is_successful

    def test_to_dict_roundtrip(self) -> None:
        entry = HistoryEntry.now(
            instruction="scan x",
            status=EntryStatus.EXECUTED,
            command="nmap 1.1.1.1",
            summary="OK",
        )
        d = entry.to_dict()
        assert d["instruction"] == "scan x"
        assert d["status"] == "executed"
        assert d["command"] == "nmap 1.1.1.1"
        # timestamp en formato ISO
        datetime.fromisoformat(d["timestamp"])


# ─── SessionHistory ───────────────────────────────────────────
class TestSessionHistory:
    def test_add_and_len(self) -> None:
        h = SessionHistory()
        h.add(HistoryEntry.now("a", EntryStatus.EXECUTED, "nmap a"))
        h.add(HistoryEntry.now("b", EntryStatus.REJECTED_BY_USER))
        assert len(h) == 2

    def test_successful_entries_filters(self) -> None:
        h = SessionHistory()
        h.add(HistoryEntry.now("a", EntryStatus.EXECUTED, "nmap a"))
        h.add(HistoryEntry.now("b", EntryStatus.REJECTED_BY_VALIDATOR))
        h.add(HistoryEntry.now("c", EntryStatus.EXECUTED, "nmap c"))
        successful = h.successful_entries()
        assert len(successful) == 2
        assert successful[0].instruction == "a"
        assert successful[1].instruction == "c"

    def test_latest(self) -> None:
        h = SessionHistory()
        for i in range(5):
            h.add(HistoryEntry.now(str(i), EntryStatus.EXECUTED, f"nmap {i}"))
        latest = h.latest(2)
        assert len(latest) == 2
        assert latest[0].instruction == "3"
        assert latest[1].instruction == "4"

    def test_latest_zero_returns_empty(self) -> None:
        h = SessionHistory()
        h.add(HistoryEntry.now("a", EntryStatus.EXECUTED, "nmap a"))
        assert h.latest(0) == []

    def test_clear(self) -> None:
        h = SessionHistory()
        h.add(HistoryEntry.now("a", EntryStatus.EXECUTED, "nmap a"))
        h.clear()
        assert len(h) == 0


# ─── Redacción de sensibles ───────────────────────────────────
class TestRedaction:
    def test_password_kv(self) -> None:
        out = redact_sensitive("user=admin password=secret123 server=foo")
        assert "secret123" not in out
        assert "[REDACTED]" in out

    def test_api_key(self) -> None:
        out = redact_sensitive("api_key=abc123def456")
        assert "abc123def456" not in out

    def test_authorization_header(self) -> None:
        out = redact_sensitive("Authorization: Bearer eyJabcdef.ghijkl.mnopqr")
        assert "eyJabcdef.ghijkl.mnopqr" not in out

    def test_long_hash(self) -> None:
        out = redact_sensitive("ntlm-hash:aabbccddeeff00112233445566778899")
        assert "aabbccddeeff00112233445566778899" not in out

    def test_short_hex_not_redacted(self) -> None:
        # Hex corto (típico en MAC parcial, etc.) no debe redactarse.
        out = redact_sensitive("abc123")
        assert out == "abc123"

    def test_session_cookie(self) -> None:
        out = redact_sensitive("Set-Cookie: PHPSESSID=abcdef123456789; Path=/")
        assert "abcdef123456789" not in out

    def test_session_token(self) -> None:
        out = redact_sensitive("session_token=xyz_secret_value_12345")
        assert "xyz_secret_value_12345" not in out

    def test_ntlm_format(self) -> None:
        # Formato típico NSE: DOMAIN\user:hash:hash
        out = redact_sensitive(
            "DOMAIN\\admin:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0"
        )
        assert "aad3b435b51404ee" not in out

    def test_private_key_block(self) -> None:
        text = (
            "Some preamble\n"
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEAvxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx\n"
            "abcdefghijklmnopqrstuvwxyz0123456789\n"
            "-----END RSA PRIVATE KEY-----\n"
            "Trailing text"
        )
        out = redact_sensitive(text)
        assert "MIIEpAIBAAKCAQEA" not in out
        assert "[REDACTED-PRIVATE-KEY]" in out
        # Lo no sensible se conserva
        assert "Some preamble" in out
        assert "Trailing text" in out

    def test_login_with_password(self) -> None:
        out = redact_sensitive("login=admin password=hunter2")
        assert "hunter2" not in out


# ─── JsonlAuditLog ────────────────────────────────────────────
class TestJsonlAuditLog:
    def test_creates_file(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        JsonlAuditLog(path)
        assert path.exists()

    def test_appends_jsonl(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        log = JsonlAuditLog(path, redact=False)
        log.append(HistoryEntry.now("scan", EntryStatus.EXECUTED, "nmap 1.1.1.1"))
        log.append(HistoryEntry.now("scan2", EntryStatus.REJECTED_BY_USER))
        lines = path.read_text(encoding="utf-8").strip().splitlines()
        assert len(lines) == 2
        for line in lines:
            json.loads(line)  # no debe lanzar

    def test_redacts_when_enabled(self, tmp_path: Path) -> None:
        path = tmp_path / "audit.jsonl"
        log = JsonlAuditLog(path, redact=True)
        entry = HistoryEntry.now(
            instruction="ssh check",
            status=EntryStatus.EXECUTED,
            command="nmap --script ssh-auth-methods 1.1.1.1",
            nmap_output="login: admin password=hunter2 status: failed",
        )
        log.append(entry)
        content = path.read_text(encoding="utf-8")
        assert "hunter2" not in content
        assert "[REDACTED]" in content
