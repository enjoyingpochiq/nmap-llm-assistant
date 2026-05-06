"""Modelo de datos para la explicación didáctica en modo dry-run (CU-03)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class FlagExplanation:
    """Explicación de un flag concreto."""

    flag: str
    explanation: str


@dataclass(frozen=True)
class Explanation:
    """Explicación didáctica de un comando Nmap.

    Attributes:
        overview: Frase resumen del comando entero.
        flags: Lista de flags con su explicación.
        target_explanation: Breve descripción del objetivo.
        is_fallback: True si el parser no consiguió procesar la respuesta.
        raw_response: Texto bruto devuelto por el modelo.
    """

    overview: str
    flags: list[FlagExplanation] = field(default_factory=list)
    target_explanation: str = ""
    is_fallback: bool = False
    raw_response: str = ""


def parse_explanation(raw: str) -> Explanation:
    """Parsea la respuesta del modelo en una Explanation.

    Tolerante a variaciones igual que ``parse_interpretation``: bloques
    de código Markdown, prefijos conversacionales, claves ausentes.
    """
    raw = raw.strip()
    if not raw:
        return Explanation(
            overview="(El modelo no ha devuelto explicación.)",
            is_fallback=True,
            raw_response=raw,
        )

    json_text = _extract_first_json_object(raw)
    if json_text is None:
        return Explanation(overview=raw, is_fallback=True, raw_response=raw)

    try:
        data = json.loads(json_text)
    except json.JSONDecodeError:
        return Explanation(overview=raw, is_fallback=True, raw_response=raw)

    if not isinstance(data, dict):
        return Explanation(overview=raw, is_fallback=True, raw_response=raw)

    overview = str(data.get("overview", "")).strip() or "(Sin resumen.)"
    flags_raw = data.get("flags", [])
    flags: list[FlagExplanation] = []
    if isinstance(flags_raw, list):
        for item in flags_raw:
            if not isinstance(item, dict):
                continue
            flag = str(item.get("flag", "")).strip()
            explanation = str(item.get("explanation", "")).strip()
            if flag and explanation:
                flags.append(FlagExplanation(flag=flag, explanation=explanation))

    target_explanation = str(data.get("target_explanation", "")).strip()

    return Explanation(
        overview=overview,
        flags=flags,
        target_explanation=target_explanation,
        is_fallback=False,
        raw_response=raw,
    )


def _extract_first_json_object(text: str) -> str | None:
    """Devuelve el primer objeto JSON ({...}) presente en el texto."""
    fenced = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if fenced:
        return fenced.group(1)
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
