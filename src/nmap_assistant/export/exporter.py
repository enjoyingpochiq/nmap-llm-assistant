"""Exportación de resultados de escaneos a TXT/PDF (CU-04, RF-08).

Toma una entrada del historial y genera un fichero con el comando
ejecutado, la salida bruta de Nmap, la interpretación en lenguaje
natural y la marca temporal.

Decisiones de diseño:
- TXT está siempre disponible.
- PDF se genera con reportlab; si la librería no está disponible se
  reporta un error claro en lugar de fallar silenciosamente.
- Las exportaciones se guardan por defecto en /app/exports/, persistido
  por volumen Docker para que el usuario pueda recuperarlas desde el
  host.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import Enum
from pathlib import Path

from nmap_assistant.history import HistoryEntry


class ExportFormat(str, Enum):
    """Formatos de exportación soportados."""

    TXT = "txt"
    PDF = "pdf"


class ExportError(Exception):
    """Error durante la generación del fichero exportado."""


# ─── Texto plano ─────────────────────────────────────────────
def _render_txt(entry: HistoryEntry) -> str:
    """Renderiza una entrada como texto plano."""
    lines: list[str] = []
    lines.append("=" * 70)
    lines.append("INFORME DE ESCANEO Nmap")
    lines.append("=" * 70)
    lines.append("")
    lines.append(f"Marca temporal:  {entry.timestamp.isoformat()}")
    lines.append(f"Estado:          {entry.status.value}")
    lines.append("")
    lines.append("Instrucción del usuario:")
    lines.append(f"  {entry.instruction}")
    lines.append("")
    lines.append("Comando ejecutado:")
    lines.append(f"  {entry.command}")
    lines.append("")

    if entry.summary:
        lines.append("-" * 70)
        lines.append("Interpretación")
        lines.append("-" * 70)
        lines.append(entry.summary)
        lines.append("")

    if entry.nmap_output:
        lines.append("-" * 70)
        lines.append("Salida bruta de Nmap")
        lines.append("-" * 70)
        lines.append(entry.nmap_output.rstrip())
        lines.append("")

    if entry.rejection_reason:
        lines.append("-" * 70)
        lines.append("Motivo del rechazo")
        lines.append("-" * 70)
        lines.append(entry.rejection_reason)
        lines.append("")

    return "\n".join(lines)


# ─── PDF ─────────────────────────────────────────────────────
def _render_pdf(entry: HistoryEntry, output_path: Path) -> None:
    """Genera el PDF correspondiente a una entrada del historial.

    Importa reportlab perezosamente para no penalizar el arranque del
    sistema cuando no se usa la exportación PDF.
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm
        from reportlab.platypus import (
            Paragraph,
            SimpleDocTemplate,
            Spacer,
            Preformatted,
        )
    except ImportError as e:
        raise ExportError(
            "Falta la librería 'reportlab' para exportar a PDF. "
            "Instálala con: pip install reportlab"
        ) from e

    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=A4,
        leftMargin=2 * cm,
        rightMargin=2 * cm,
        topMargin=2 * cm,
        bottomMargin=2 * cm,
    )

    styles = getSampleStyleSheet()
    title_style = styles["Title"]
    h2_style = styles["Heading2"]
    body_style = styles["BodyText"]
    code_style = ParagraphStyle(
        "Code",
        parent=styles["Code"],
        fontName="Courier",
        fontSize=8,
        leading=10,
    )

    story: list = []
    story.append(Paragraph("Informe de escaneo Nmap", title_style))
    story.append(Spacer(1, 0.4 * cm))
    story.append(
        Paragraph(
            f"<b>Marca temporal:</b> {entry.timestamp.isoformat()}", body_style
        )
    )
    story.append(Paragraph(f"<b>Estado:</b> {entry.status.value}", body_style))
    story.append(Spacer(1, 0.3 * cm))

    story.append(Paragraph("Instrucción del usuario", h2_style))
    story.append(Paragraph(_escape_html(entry.instruction), body_style))
    story.append(Spacer(1, 0.3 * cm))

    story.append(Paragraph("Comando ejecutado", h2_style))
    story.append(Preformatted(entry.command or "(sin comando)", code_style))
    story.append(Spacer(1, 0.3 * cm))

    if entry.summary:
        story.append(Paragraph("Interpretación", h2_style))
        story.append(Paragraph(_escape_html(entry.summary), body_style))
        story.append(Spacer(1, 0.3 * cm))

    if entry.nmap_output:
        story.append(Paragraph("Salida bruta de Nmap", h2_style))
        story.append(Preformatted(entry.nmap_output.rstrip(), code_style))
        story.append(Spacer(1, 0.3 * cm))

    if entry.rejection_reason:
        story.append(Paragraph("Motivo del rechazo", h2_style))
        story.append(Paragraph(_escape_html(entry.rejection_reason), body_style))

    doc.build(story)


def _escape_html(text: str) -> str:
    """Escapa caracteres especiales para evitar conflictos con la sintaxis
    pseudo-HTML que usa reportlab en Paragraph.
    """
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
    )


# ─── API pública ─────────────────────────────────────────────
def export_entry(
    entry: HistoryEntry,
    fmt: ExportFormat,
    output_dir: Path,
) -> Path:
    """Exporta una entrada del historial al formato solicitado.

    Args:
        entry: Entrada del historial a exportar.
        fmt: Formato de exportación (TXT o PDF).
        output_dir: Directorio donde guardar el fichero.

    Returns:
        Ruta del fichero generado.

    Raises:
        ExportError: Si la generación falla.
    """
    output_dir.mkdir(parents=True, exist_ok=True)
    timestamp_str = entry.timestamp.strftime("%Y%m%d-%H%M%S")
    safe_instruction = _slugify(entry.instruction)[:40]
    base = f"scan_{timestamp_str}_{safe_instruction}".rstrip("_")
    output_path = output_dir / f"{base}.{fmt.value}"

    if fmt == ExportFormat.TXT:
        try:
            output_path.write_text(_render_txt(entry), encoding="utf-8")
        except OSError as e:
            raise ExportError(f"No se pudo escribir el fichero: {e}") from e
    elif fmt == ExportFormat.PDF:
        _render_pdf(entry, output_path)
    else:
        raise ExportError(f"Formato no soportado: {fmt}")

    return output_path


def _slugify(text: str) -> str:
    """Convierte una instrucción en un slug seguro para nombre de fichero."""
    text = re.sub(r"[^\w\s-]", "", text, flags=re.UNICODE).strip().lower()
    text = re.sub(r"[\s_-]+", "_", text)
    return text or "scan"
