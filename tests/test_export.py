"""Tests del módulo de exportación (CU-04)."""

from __future__ import annotations

from pathlib import Path

import pytest

from nmap_assistant.export import ExportError, ExportFormat, export_entry
from nmap_assistant.history import EntryStatus, HistoryEntry


@pytest.fixture
def sample_entry() -> HistoryEntry:
    return HistoryEntry.now(
        instruction="escanea localhost",
        status=EntryStatus.EXECUTED,
        command="nmap -p- 127.0.0.1",
        nmap_output=(
            "Starting Nmap 7.95\n"
            "Nmap scan report for localhost\n"
            "PORT   STATE SERVICE\n"
            "22/tcp open  ssh\n"
        ),
        summary="Host activo con SSH abierto.",
    )


class TestTxtExport:
    def test_creates_txt_file(self, tmp_path: Path, sample_entry: HistoryEntry) -> None:
        out = export_entry(sample_entry, ExportFormat.TXT, tmp_path)
        assert out.exists()
        assert out.suffix == ".txt"

    def test_txt_content_has_all_sections(
        self, tmp_path: Path, sample_entry: HistoryEntry
    ) -> None:
        out = export_entry(sample_entry, ExportFormat.TXT, tmp_path)
        content = out.read_text(encoding="utf-8")
        assert "INFORME DE ESCANEO" in content
        assert sample_entry.command in content
        assert sample_entry.instruction in content
        assert sample_entry.summary in content
        assert "22/tcp" in content

    def test_filename_includes_timestamp(
        self, tmp_path: Path, sample_entry: HistoryEntry
    ) -> None:
        out = export_entry(sample_entry, ExportFormat.TXT, tmp_path)
        # El nombre incluye timestamp y un slug de la instrucción
        assert "scan_" in out.name
        assert "escanea_localhost" in out.name


class TestPdfExport:
    def test_creates_pdf_file(self, tmp_path: Path, sample_entry: HistoryEntry) -> None:
        try:
            out = export_entry(sample_entry, ExportFormat.PDF, tmp_path)
        except ExportError as e:
            pytest.skip(f"reportlab no disponible: {e}")
        assert out.exists()
        assert out.suffix == ".pdf"
        # PDF empieza con %PDF
        with out.open("rb") as f:
            header = f.read(4)
        assert header == b"%PDF"


class TestEmptyEntry:
    """Una entrada rechazada (sin nmap_output) también debe poder
    exportarse para uso en informes/auditoría.
    """

    def test_rejected_entry_can_be_exported(self, tmp_path: Path) -> None:
        entry = HistoryEntry.now(
            instruction="haz algo prohibido",
            status=EntryStatus.REJECTED_BY_VALIDATOR,
            command="nmap -D 1.2.3.4 192.168.1.1",
            rejection_reason="El flag '-D' no está permitido.",
        )
        out = export_entry(entry, ExportFormat.TXT, tmp_path)
        content = out.read_text(encoding="utf-8")
        assert "rejected_by_validator" in content
        assert "El flag '-D'" in content


class TestSlugify:
    def test_special_chars_handled(self, tmp_path: Path) -> None:
        entry = HistoryEntry.now(
            instruction="escanea !!!??? localhost / 192.168.1.1",
            status=EntryStatus.EXECUTED,
            command="nmap 127.0.0.1",
            nmap_output="ok",
        )
        out = export_entry(entry, ExportFormat.TXT, tmp_path)
        # No debe haber ?, !, /, etc. en el nombre
        for forbidden in "?!/<>:":
            assert forbidden not in out.name
