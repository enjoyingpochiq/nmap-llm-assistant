"""Tests del aviso legal (CU-05)."""

from __future__ import annotations

from pathlib import Path

from nmap_assistant.cli.legal import LegalNoticeManager


class TestLegalNoticeManager:
    def test_initially_not_accepted(self, tmp_path: Path) -> None:
        manager = LegalNoticeManager(tmp_path / ".legal_accepted")
        assert not manager.is_accepted()

    def test_record_acceptance_persists(self, tmp_path: Path) -> None:
        path = tmp_path / ".legal_accepted"
        manager = LegalNoticeManager(path)
        manager.record_acceptance()
        assert manager.is_accepted()
        assert path.exists()

    def test_acceptance_persists_across_instances(self, tmp_path: Path) -> None:
        path = tmp_path / ".legal_accepted"
        m1 = LegalNoticeManager(path)
        m1.record_acceptance()

        m2 = LegalNoticeManager(path)
        assert m2.is_accepted()

    def test_revoke(self, tmp_path: Path) -> None:
        path = tmp_path / ".legal_accepted"
        manager = LegalNoticeManager(path)
        manager.record_acceptance()
        assert manager.is_accepted()
        manager.revoke_acceptance()
        assert not manager.is_accepted()

    def test_acceptance_includes_timestamp(self, tmp_path: Path) -> None:
        path = tmp_path / ".legal_accepted"
        manager = LegalNoticeManager(path)
        manager.record_acceptance()
        content = path.read_text(encoding="utf-8")
        assert "Aceptado" in content
