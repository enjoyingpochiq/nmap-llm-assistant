"""Tests del modo streaming del cliente Ollama y la conexión con telemetría."""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from nmap_assistant.llm import OllamaClient
from nmap_assistant.telemetry import get_collector


# ─── Helper para emular respuestas streaming de Ollama ───────
class _FakeStreamContext:
    """Contexto de stream falso: emite líneas JSON conforme Ollama."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = lines

    def __enter__(self) -> "_FakeStreamContext":
        return self

    def __exit__(self, *args) -> None:
        return None

    def raise_for_status(self) -> None:
        return None

    def iter_lines(self) -> list[str]:
        return self._lines


class _FakeStreamClient:
    """httpx.Client falso, con sólo el método .stream() implementado."""

    def __init__(self, lines: list[str]) -> None:
        self._lines = lines

    def __enter__(self) -> "_FakeStreamClient":
        return self

    def __exit__(self, *args) -> None:
        return None

    def stream(self, method: str, url: str, **kwargs) -> _FakeStreamContext:
        return _FakeStreamContext(self._lines)


class TestStreamCollect:
    def test_streaming_yields_tokens_in_order(self) -> None:
        """El callback debe recibir los chunks en orden."""
        # Tres chunks de respuesta + uno final con done=True
        chunks = ['{"key": ', '"value', '"}']
        lines = [
            json.dumps({"response": chunks[0], "done": False}),
            json.dumps({"response": chunks[1], "done": False}),
            json.dumps({"response": chunks[2], "done": False}),
            json.dumps({
                "response": "", "done": True,
                "prompt_eval_count": 50, "eval_count": 30,
                "total_duration": 1_500_000_000,
            }),
        ]
        received: list[str] = []

        client = OllamaClient(host="http://x", model="m")
        with patch("httpx.Client", return_value=_FakeStreamClient(lines)):
            result = client._stream_collect(
                payload={"model": "m"},
                timeout=10.0,
                on_token=received.append,
                operation="interpret",
            )

        assert received == chunks
        assert result == '{"key": "value"}'

    def test_streaming_records_telemetry_on_done(self) -> None:
        """Cuando llega el chunk done, los contadores van al colector."""
        collector = get_collector()
        collector.reset()

        lines = [
            json.dumps({"response": "hola", "done": False}),
            json.dumps({
                "response": " mundo", "done": True,
                "prompt_eval_count": 12,
                "eval_count": 8,
                "total_duration": 500_000_000,
            }),
        ]
        client = OllamaClient(host="http://x", model="m")
        with patch("httpx.Client", return_value=_FakeStreamClient(lines)):
            client._stream_collect(
                payload={}, timeout=10.0,
                on_token=lambda c: None,
                operation="interpret",
            )

        s = collector.summary()
        assert s["inferences"] == 1
        assert s["total_prompt_tokens"] == 12
        assert s["total_completion_tokens"] == 8
        assert "interpret" in s["by_operation"]

    def test_malformed_lines_are_skipped(self) -> None:
        """Líneas que no son JSON válido se ignoran sin romper el stream."""
        lines = [
            "not-json-at-all",
            json.dumps({"response": "ok", "done": False}),
            "{badly-formed",
            json.dumps({
                "response": "", "done": True,
                "prompt_eval_count": 1, "eval_count": 1,
            }),
        ]
        received: list[str] = []
        client = OllamaClient(host="http://x", model="m")
        with patch("httpx.Client", return_value=_FakeStreamClient(lines)):
            result = client._stream_collect(
                payload={}, timeout=10.0,
                on_token=received.append,
                operation="interpret",
            )
        assert received == ["ok"]
        assert result == "ok"

    def test_callback_exception_does_not_break_stream(self) -> None:
        """Si el callback de UI lanza, el stream debe continuar y
        devolver el texto completo igualmente."""
        lines = [
            json.dumps({"response": "uno", "done": False}),
            json.dumps({"response": "dos", "done": False}),
            json.dumps({
                "response": "", "done": True,
                "prompt_eval_count": 1, "eval_count": 1,
            }),
        ]
        client = OllamaClient(host="http://x", model="m")

        def _broken(_chunk: str) -> None:
            raise RuntimeError("UI failure!")

        with patch("httpx.Client", return_value=_FakeStreamClient(lines)):
            result = client._stream_collect(
                payload={}, timeout=10.0,
                on_token=_broken,
                operation="interpret",
            )

        assert result == "unodos"
