"""Tests del parser de interpretación."""

from __future__ import annotations

from nmap_assistant.llm import (
    Finding,
    Interpretation,
    Severity,
    parse_interpretation,
)


# ─── Casos felices ────────────────────────────────────────────
class TestHappyPath:
    """Respuestas bien formadas del modelo."""

    def test_full_valid_response(self) -> None:
        raw = """\
{
  "summary": "Se han encontrado 3 puertos abiertos en el host.",
  "findings": [
    {
      "what": "Puerto 22 (ssh) abierto, OpenSSH 8.9p1",
      "why_matters": "Permite acceso remoto. Verificar autenticación.",
      "severity": "medium"
    },
    {
      "what": "Puerto 80 (http) abierto, Apache 2.4.54",
      "why_matters": "Servicio web expuesto.",
      "severity": "low"
    }
  ],
  "suggestions": [
    "Ejecutar -sV para detección detallada de versiones.",
    "Comprobar configuración de SSH (autenticación por clave)."
  ]
}
"""
        result = parse_interpretation(raw)
        assert not result.is_fallback
        assert "3 puertos abiertos" in result.summary
        assert len(result.findings) == 2
        assert result.findings[0].severity == Severity.MEDIUM
        assert result.findings[1].severity == Severity.LOW
        assert len(result.suggestions) == 2

    def test_empty_findings_and_suggestions(self) -> None:
        raw = '{"summary": "Host inalcanzable.", "findings": [], "suggestions": []}'
        result = parse_interpretation(raw)
        assert not result.is_fallback
        assert result.summary == "Host inalcanzable."
        assert result.findings == []
        assert result.suggestions == []


# ─── Casos defensivos ─────────────────────────────────────────
class TestDefensiveParsing:
    """El parser tolera variaciones comunes en la salida del modelo."""

    def test_fenced_json(self) -> None:
        raw = """\
```json
{"summary": "OK", "findings": [], "suggestions": []}
```"""
        result = parse_interpretation(raw)
        assert not result.is_fallback
        assert result.summary == "OK"

    def test_prefix_text(self) -> None:
        raw = "Aquí tienes el JSON: " + '{"summary": "OK"}'
        result = parse_interpretation(raw)
        assert not result.is_fallback
        assert result.summary == "OK"

    def test_invalid_severity_falls_back_to_info(self) -> None:
        raw = """\
{
  "summary": "x",
  "findings": [{"what": "puerto 22", "why_matters": "y", "severity": "critical"}],
  "suggestions": []
}"""
        result = parse_interpretation(raw)
        assert not result.is_fallback
        assert result.findings[0].severity == Severity.INFO

    def test_missing_keys_handled(self) -> None:
        raw = '{"summary": "solo summary"}'
        result = parse_interpretation(raw)
        assert not result.is_fallback
        assert result.summary == "solo summary"
        assert result.findings == []
        assert result.suggestions == []

    def test_findings_without_what_are_skipped(self) -> None:
        raw = """\
{
  "summary": "x",
  "findings": [
    {"why_matters": "sin what"},
    {"what": "valido", "why_matters": "ok", "severity": "low"}
  ]
}"""
        result = parse_interpretation(raw)
        assert len(result.findings) == 1
        assert result.findings[0].what == "valido"


# ─── Casos de fallback ────────────────────────────────────────
class TestFallback:
    """Cuando el parser no puede extraer JSON."""

    def test_empty_response(self) -> None:
        result = parse_interpretation("")
        assert result.is_fallback

    def test_plain_text_response(self) -> None:
        raw = "El host respondió correctamente. Tiene varios puertos abiertos."
        result = parse_interpretation(raw)
        assert result.is_fallback
        assert raw in result.summary

    def test_malformed_json(self) -> None:
        raw = '{"summary": "incompleto'
        result = parse_interpretation(raw)
        assert result.is_fallback

    def test_array_instead_of_object(self) -> None:
        raw = "[1, 2, 3]"
        result = parse_interpretation(raw)
        assert result.is_fallback


# ─── Severity enum ────────────────────────────────────────────
class TestSeverity:
    def test_all_levels_present(self) -> None:
        levels = {s.value for s in Severity}
        assert levels == {"info", "low", "medium", "high"}

    def test_finding_default_severity(self) -> None:
        finding = Finding(what="x", why_matters="y")
        assert finding.severity == Severity.INFO
