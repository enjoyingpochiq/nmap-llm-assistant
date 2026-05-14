"""Tests de integración de caché + feedback en el orquestador (Iteración 8)."""

from __future__ import annotations

from unittest.mock import MagicMock

import pytest

from nmap_assistant.cache import CommandCache
from nmap_assistant.config import SecurityConfig
from nmap_assistant.executor import ExecutionResult
from nmap_assistant.feedback import FeedbackStore
from nmap_assistant.orchestrator import Orchestrator, ScanOutcome
from nmap_assistant.validator import CommandValidator


@pytest.fixture
def base_setup():
    """Set up común para los tests de integración."""
    config = SecurityConfig(rate_limit_seconds=0.0)
    validator = CommandValidator(config)

    llm = MagicMock()
    llm.generate_command.return_value = "nmap 192.168.1.1"

    executor = MagicMock()
    executor.execute.return_value = ExecutionResult(
        command="nmap 192.168.1.1",
        argv=["nmap", "192.168.1.1"],
        return_code=0,
        stdout="Nmap scan report for 192.168.1.1\nHost is up.\n",
        stderr="",
    )

    return config, validator, llm, executor


# ─── Integración de la caché ─────────────────────────────────
class TestCacheIntegration:
    def test_first_call_invokes_llm_and_caches(self, base_setup) -> None:
        config, validator, llm, executor = base_setup
        cache = CommandCache()
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            command_cache=cache,
        )

        out = orch.generate("escanea 192.168.1.1")

        assert out.validation is not None
        assert out.validation.is_valid
        assert out.cache_hit is False
        # El LLM fue llamado
        llm.generate_command.assert_called_once()
        # Y se cacheó el resultado
        assert cache.lookup("escanea 192.168.1.1") is not None

    def test_second_call_uses_cache(self, base_setup) -> None:
        config, validator, llm, executor = base_setup
        cache = CommandCache()
        cache.store("escanea 192.168.1.1", "nmap 192.168.1.1")
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            command_cache=cache,
        )

        out = orch.generate("escanea 192.168.1.1")

        assert out.cache_hit is True
        # El LLM NO fue llamado
        llm.generate_command.assert_not_called()

    def test_cache_normalization_works(self, base_setup) -> None:
        config, validator, llm, executor = base_setup
        cache = CommandCache()
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            command_cache=cache,
        )

        orch.generate("escanea 192.168.1.1")
        llm.generate_command.reset_mock()

        # Misma instrucción con cambios cosméticos
        out = orch.generate("  Escanea   192.168.1.1  ")

        assert out.cache_hit is True
        llm.generate_command.assert_not_called()

    def test_cache_disabled_via_config(self, base_setup) -> None:
        _, validator, llm, executor = base_setup
        config = SecurityConfig(cache_enabled=False, rate_limit_seconds=0.0)
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
        )

        assert orch.command_cache is None
        # Generar varias veces siempre llama al LLM
        orch.generate("x")
        orch.generate("x")
        assert llm.generate_command.call_count == 2

    def test_invalid_cached_entry_falls_back_to_llm(self, base_setup) -> None:
        """Si un comando cacheado ya no pasa el validador (porque la
        config ha cambiado), debe regenerarse con el LLM."""
        config, validator, llm, executor = base_setup
        cache = CommandCache()
        # Cacheamos un comando inválido (flag no permitido)
        cache.store("x", "nmap -D 8.8.8.8 192.168.1.1")
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            command_cache=cache,
        )

        out = orch.generate("x")

        # Como el cacheado no validaba, se llamó al LLM y devolvió el válido
        llm.generate_command.assert_called_once()
        assert out.cache_hit is False
        assert out.validation.is_valid
        # Y la entrada vieja fue invalidada
        assert cache.lookup("x").command == "nmap 192.168.1.1"


# ─── Integración del feedback ────────────────────────────────
class TestFeedbackIntegration:
    def test_correction_injected_as_fewshot(self, base_setup) -> None:
        config, validator, llm, executor = base_setup
        feedback = FeedbackStore()
        feedback.add_correction(
            "escanea con timing agresivo", "nmap -T4 192.168.1.1"
        )
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            feedback_store=feedback,
        )

        orch.generate("escanea con timing agresivo 192.168.1.2")

        # Comprobamos el contexto que recibió el LLM
        context_arg = llm.generate_command.call_args.kwargs["context"]
        assert "<user_corrections>" in context_arg
        assert "nmap -T4 192.168.1.1" in context_arg

    def test_no_feedback_block_when_empty(self, base_setup) -> None:
        config, validator, llm, executor = base_setup
        feedback = FeedbackStore()  # vacío
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            feedback_store=feedback,
        )

        orch.generate("x")
        context_arg = llm.generate_command.call_args.kwargs["context"]
        assert "<user_corrections>" not in context_arg

    def test_record_correction_invalidates_old_cache(self, base_setup) -> None:
        """Si el usuario corrige y había un comando antiguo en caché,
        la caché debe actualizarse con el nuevo."""
        config, validator, llm, executor = base_setup
        cache = CommandCache()
        feedback = FeedbackStore()
        cache.store("escanea localhost", "nmap -sT 127.0.0.1")  # antiguo
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            command_cache=cache,
            feedback_store=feedback,
        )

        ok = orch.record_correction("escanea localhost", "nmap -sV 127.0.0.1")
        assert ok is True

        hit = cache.lookup("escanea localhost")
        assert hit.command == "nmap -sV 127.0.0.1"
        # Y se guardó como ejemplo de feedback
        assert len(feedback.latest_examples()) == 1

    def test_bad_feedback_invalidates_last_cached(self, base_setup) -> None:
        config, validator, llm, executor = base_setup
        cache = CommandCache()
        feedback = FeedbackStore()
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
            command_cache=cache,
            feedback_store=feedback,
        )

        orch.generate("escanea 192.168.1.1")  # cachea
        assert cache.lookup("escanea 192.168.1.1") is not None

        ok = orch.record_bad_feedback()
        assert ok is True
        # La entrada cacheada del último comando se ha invalidado
        assert cache.lookup("escanea 192.168.1.1") is None
        assert feedback.stats()["negative_signals"] == 1

    def test_feedback_disabled_returns_false(self, base_setup) -> None:
        _, validator, llm, executor = base_setup
        config = SecurityConfig(feedback_enabled=False, rate_limit_seconds=0.0)
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=config,
        )

        assert orch.feedback_store is None
        assert orch.record_correction("x", "y") is False
        assert orch.record_bad_feedback() is False


# ─── RAG semántico en perfil GPU ─────────────────────────────
class TestRAGIntegration:
    """En perfil GPU el orquestador sustituye el few-shot por recencia
    por uno seleccionado por similitud semántica desde el RAG."""

    def test_semantic_index_active_only_in_gpu_profile(self, base_setup) -> None:
        from nmap_assistant.config import DeploymentProfile
        from nmap_assistant.rag import SemanticIndex

        _, validator, llm, executor = base_setup
        cpu_config = SecurityConfig(
            profile=DeploymentProfile.CPU_ONLY,
            rate_limit_seconds=0.0,
        )
        # Aunque pasemos un índice semántico, en CPU se ignora.
        idx = SemanticIndex(embedding_provider=_FakeProvider())
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=cpu_config,
            semantic_index=idx,
        )
        assert orch.semantic_index is None

    def test_gpu_profile_uses_rag_in_context(self, base_setup) -> None:
        from nmap_assistant.config import DeploymentProfile
        from nmap_assistant.rag import SemanticIndex

        _, validator, llm, executor = base_setup
        gpu_config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rate_limit_seconds=0.0,
            rag_enabled=True,
        )
        idx = SemanticIndex(
            embedding_provider=_FakeProvider(),
            min_similarity=0.0,
        )
        feedback = FeedbackStore()
        # Pre-cargamos algo en el índice
        feedback.add_correction("escanea localhost", "nmap -sT 127.0.0.1")
        from nmap_assistant.feedback import CorrectionExample
        from datetime import datetime, timezone
        idx.index(CorrectionExample(
            instruction="escanea localhost",
            command="nmap -sT 127.0.0.1",
            timestamp=datetime.now(timezone.utc),
        ))

        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=gpu_config,
            feedback_store=feedback,
            semantic_index=idx,
        )

        orch.generate("escanea localhost otra vez")

        context_arg = llm.generate_command.call_args.kwargs["context"]
        # El bloque que se inyecta es el semántico (con similitud) y NO
        # el de recencia.
        assert "<user_corrections>" in context_arg
        assert 'similarity=' in context_arg
        assert "nmap -sT 127.0.0.1" in context_arg

    def test_reindex_feedback(self, base_setup) -> None:
        from nmap_assistant.config import DeploymentProfile
        from nmap_assistant.rag import SemanticIndex

        _, validator, llm, executor = base_setup
        gpu_config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rate_limit_seconds=0.0,
        )
        feedback = FeedbackStore()
        feedback.add_correction("a", "cmd a")
        feedback.add_correction("b", "cmd b")
        feedback.add_correction("c", "cmd c")
        idx = SemanticIndex(embedding_provider=_FakeProvider())

        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=gpu_config,
            feedback_store=feedback,
            semantic_index=idx,
        )
        assert len(idx) == 0
        n = orch.reindex_feedback()
        assert n == 3
        assert len(idx) == 3

    def test_accepted_command_indexed_in_rag_automatically(self, base_setup) -> None:
        """Cada generación válida debe indexarse en RAG automáticamente
        (no sólo las correcciones explícitas via :correct).
        """
        from nmap_assistant.config import DeploymentProfile
        from nmap_assistant.rag import SemanticIndex

        _, validator, llm, executor = base_setup
        gpu_config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rate_limit_seconds=0.0,
        )
        idx = SemanticIndex(embedding_provider=_FakeProvider())
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=gpu_config,
            feedback_store=FeedbackStore(),
            semantic_index=idx,
        )
        assert len(idx) == 0

        orch.generate("escanea 192.168.1.1")

        # El comando válido se ha auto-indexado
        assert len(idx) == 1

    def test_rejected_commands_not_indexed(self, base_setup) -> None:
        """Comandos rechazados por el validador NO deben indexarse en
        RAG, sólo los aceptados.
        """
        from nmap_assistant.config import DeploymentProfile
        from nmap_assistant.rag import SemanticIndex

        _, validator, llm, executor = base_setup
        gpu_config = SecurityConfig(
            profile=DeploymentProfile.GPU_ACCELERATED,
            rate_limit_seconds=0.0,
            max_regeneration_attempts=1,
        )
        # El LLM insiste en flags prohibidos
        llm.generate_command.return_value = "nmap -D 8.8.8.8 192.168.1.1"
        llm.regenerate_command.return_value = "nmap -D 8.8.8.8 192.168.1.1"

        idx = SemanticIndex(embedding_provider=_FakeProvider())
        orch = Orchestrator(
            llm_client=llm,
            validator=validator,
            executor=executor,
            config=gpu_config,
            feedback_store=FeedbackStore(),
            semantic_index=idx,
        )

        orch.generate("usa señuelos para escanear")

        # Nada se ha indexado porque ningún intento llegó a validar
        assert len(idx) == 0


# Proveedor de embeddings sintético compartido con los tests de RAG.
class _FakeProvider:
    def embed(self, text: str) -> list[float]:
        t = text.lower()
        return [
            1.0 if "localhost" in t else 0.0,
            1.0 if "version" in t else 0.0,
            float(len(t) % 10) / 10.0,  # ruido determinista
        ]
