"""Tests del módulo de telemetría agregada de sesión."""

from __future__ import annotations

import pytest

from nmap_assistant.telemetry import (
    InferenceCost,
    TelemetryCollector,
    get_collector,
)


@pytest.fixture
def collector() -> TelemetryCollector:
    """Devuelve una instancia limpia para cada test, sin compartir
    estado con el singleton global."""
    return TelemetryCollector()


# ─── API básica ──────────────────────────────────────────────
class TestRecordInference:
    def test_starts_empty(self, collector: TelemetryCollector) -> None:
        s = collector.summary()
        assert s["inferences"] == 0
        assert s["total_tokens"] == 0
        assert s["by_operation"] == {}

    def test_record_single_inference(self, collector: TelemetryCollector) -> None:
        collector.record_inference(
            operation="generate",
            prompt_tokens=100,
            completion_tokens=20,
            total_duration_ns=2_500_000_000,  # 2.5s
        )
        s = collector.summary()
        assert s["inferences"] == 1
        assert s["total_prompt_tokens"] == 100
        assert s["total_completion_tokens"] == 20
        assert s["total_tokens"] == 120
        assert s["total_duration_seconds"] == 2.5

    def test_aggregates_multiple_inferences(
        self, collector: TelemetryCollector
    ) -> None:
        collector.record_inference("generate", 100, 20, 1_000_000_000)
        collector.record_inference("interpret", 200, 80, 3_000_000_000)
        collector.record_inference("interpret", 250, 75, 2_000_000_000)
        s = collector.summary()
        assert s["inferences"] == 3
        assert s["total_prompt_tokens"] == 550
        assert s["total_completion_tokens"] == 175
        assert s["by_operation"]["generate"]["count"] == 1
        assert s["by_operation"]["interpret"]["count"] == 2
        assert s["by_operation"]["interpret"]["prompt_tokens"] == 450


# ─── Eventos de orquestación ─────────────────────────────────
class TestOrchestrationEvents:
    def test_acceptance_rate_with_data(
        self, collector: TelemetryCollector
    ) -> None:
        for _ in range(10):
            collector.record_instruction()
        for _ in range(7):
            collector.record_generation_accepted()
        for _ in range(3):
            collector.record_generation_rejected()
        s = collector.summary()
        assert s["instructions_submitted"] == 10
        assert s["generations_accepted"] == 7
        assert s["generations_rejected"] == 3
        assert s["acceptance_rate"] == 0.7

    def test_acceptance_rate_handles_zero_instructions(
        self, collector: TelemetryCollector
    ) -> None:
        s = collector.summary()
        assert s["acceptance_rate"] == 0.0

    def test_cache_hits(self, collector: TelemetryCollector) -> None:
        for _ in range(5):
            collector.record_cache_hit()
        s = collector.summary()
        assert s["cache_hits"] == 5

    def test_rag_hit_rate(self, collector: TelemetryCollector) -> None:
        collector.record_rag_query(useful=True)
        collector.record_rag_query(useful=False)
        collector.record_rag_query(useful=True)
        collector.record_rag_query(useful=False)
        s = collector.summary()
        assert s["rag_total_queries"] == 4
        assert s["rag_useful_queries"] == 2
        assert s["rag_hit_rate"] == 0.5

    def test_nmap_executions(self, collector: TelemetryCollector) -> None:
        collector.record_nmap_execution(success=True)
        collector.record_nmap_execution(success=True)
        collector.record_nmap_execution(success=False)
        s = collector.summary()
        assert s["nmap_executions_ok"] == 2
        assert s["nmap_executions_error"] == 1


# ─── Reset y singleton ───────────────────────────────────────
class TestResetAndSingleton:
    def test_reset_clears_everything(self, collector: TelemetryCollector) -> None:
        collector.record_inference("generate", 100, 20, 0)
        collector.record_instruction()
        collector.record_cache_hit()
        collector.reset()
        s = collector.summary()
        assert s["inferences"] == 0
        assert s["instructions_submitted"] == 0
        assert s["cache_hits"] == 0

    def test_global_collector_is_singleton(self) -> None:
        a = get_collector()
        b = get_collector()
        assert a is b


# ─── Tolerancia a entradas atípicas ──────────────────────────
class TestRobustness:
    def test_none_token_counts_become_zero(
        self, collector: TelemetryCollector
    ) -> None:
        # Ollama puede devolver None en respuestas incompletas
        collector.record_inference(
            operation="generate",
            prompt_tokens=None,  # type: ignore[arg-type]
            completion_tokens=None,  # type: ignore[arg-type]
        )
        s = collector.summary()
        assert s["total_tokens"] == 0


class TestInferenceCost:
    def test_total_tokens(self) -> None:
        cost = InferenceCost(
            operation="x", prompt_tokens=10,
            completion_tokens=5, total_duration_ns=0,
        )
        assert cost.total_tokens == 15


# ─── Integración con el cliente Ollama (modo no-streaming) ───
class TestClientIntegration:
    """Comprueba que las llamadas del cliente acumulan telemetría
    en el colector global."""

    def test_generate_command_records_telemetry(self) -> None:
        from unittest.mock import patch, MagicMock
        from nmap_assistant.llm import OllamaClient

        collector = get_collector()
        collector.reset()

        fake_response = MagicMock()
        fake_response.json.return_value = {
            "response": "nmap -p- 127.0.0.1",
            "prompt_eval_count": 150,
            "eval_count": 25,
            "total_duration": 800_000_000,
        }
        fake_response.raise_for_status = MagicMock()
        fake_client = MagicMock()
        fake_client.__enter__ = MagicMock(return_value=fake_client)
        fake_client.__exit__ = MagicMock(return_value=None)
        fake_client.post.return_value = fake_response

        client = OllamaClient(host="http://x", model="m")
        with patch("httpx.Client", return_value=fake_client):
            client.generate_command("escanea localhost")

        s = collector.summary()
        assert s["inferences"] == 1
        assert s["total_prompt_tokens"] == 150
        assert s["total_completion_tokens"] == 25
        assert "generate" in s["by_operation"]
