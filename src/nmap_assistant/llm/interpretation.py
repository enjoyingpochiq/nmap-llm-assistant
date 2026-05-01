"""Modelo de datos para la interpretación de resultados Nmap.

La interpretación devuelta por el LLM se parsea aquí de forma defensiva,
tolerando variaciones menores en el formato JSON producido por el modelo.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    """Severidad de un hallazgo, en orden ascendente de relevancia."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Finding:
    """Hallazgo individual extraído del escaneo."""

    what: str
    why_matters: str
    severity: Severity = Severity.INFO


@dataclass(frozen=True)
class Interpretation:
    """Resultado de la interpretación de un escaneo (RF-05, RF-06).

    Attributes:
        summary: Resumen general en lenguaje natural.
        findings: Lista de hallazgos concretos.
        suggestions: Sugerencias de acciones complementarias.
        is_fallback: True si el parser no consiguió procesar la respuesta
            del modelo y se está devolviendo un resumen mínimo construido
            a partir del texto bruto. Útil para que la CLI pueda señalar
            al usuario que la calidad del resumen puede ser baja.
        raw_response: Texto bruto devuelto por el modelo, conservado por
            si la CLI quiere mostrarlo cuando is_fallback=True.
    """

    summary: str
    findings: list[Finding] = field(default_factory=list)
    suggestions: list[str] = field(default_factory=list)
    is_fallback: bool = False
    raw_response: str = ""


# ─── Parser ──────────────────────────────────────────────────
def parse_interpretation(raw: str) -> Interpretation:
    """Parsea la respuesta del modelo en una Interpretation.

    El parser es deliberadamente tolerante: si el modelo añade prefijos,
    sufijos o marcas de Markdown alrededor del JSON, intentamos
    extraerlo. Si todo falla, devolvemos una interpretación de respaldo
    con is_fallback=True y el texto bruto como summary.
    """
    raw = raw.strip()
    if not raw:
        return Interpretation(
            summary="(El modelo no ha devuelto ninguna interpretación.)",
            is_fallback=True,
            raw_response=raw,
        )

    # ── Extracción del primer objeto JSON aparente ──
    json_text = _extract_first_json_object(raw)
    if json_text is None:
        return Interpretation(
            summary=raw,
            is_fallback=True,
            raw_response=raw,
        )

    try:
        data = json.loads(json_text)
    except json.JSONDecodeError:
        return Interpretation(
            summary=raw,
            is_fallback=True,
            raw_response=raw,
        )

    if not isinstance(data, dict):
        return Interpretation(
            summary=raw,
            is_fallback=True,
            raw_response=raw,
        )

    summary = str(data.get("summary", "")).strip() or "(Sin resumen.)"
    findings = _parse_findings(data.get("findings", []))
    suggestions = _parse_suggestions(data.get("suggestions", []))

    return Interpretation(
        summary=summary,
        findings=findings,
        suggestions=suggestions,
        is_fallback=False,
        raw_response=raw,
    )


# ─── Utilidades internas ─────────────────────────────────────
def _extract_first_json_object(text: str) -> str | None:
    """Devuelve el primer objeto JSON ({...}) presente en el texto.

    Soporta el caso típico en que el modelo envuelve la respuesta en
    bloques ```json ... ``` o añade un prefijo conversacional.
    """
    # Strip code fences si existen.
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fenced:
        return fenced.group(1)

    # Buscar el primer '{' equilibrado.
    start = text.find("{")
    if start == -1:
        return None

    depth = 0
    for i in range(start, len(text)):
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
    return None


def _parse_findings(raw_list: object) -> list[Finding]:
    if not isinstance(raw_list, list):
        return []
    out: list[Finding] = []
    for item in raw_list:
        if not isinstance(item, dict):
            continue
        what = str(item.get("what", "")).strip()
        if not what:
            continue
        why = str(item.get("why_matters", "")).strip()
        sev_raw = str(item.get("severity", "info")).strip().lower()
        severity = (
            Severity(sev_raw)
            if sev_raw in {s.value for s in Severity}
            else Severity.INFO
        )
        out.append(Finding(what=what, why_matters=why, severity=severity))
    return out


def _parse_suggestions(raw_list: object) -> list[str]:
    if not isinstance(raw_list, list):
        return []
    return [str(s).strip() for s in raw_list if str(s).strip()]
