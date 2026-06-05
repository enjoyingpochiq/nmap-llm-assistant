"""Tests del índice semántico (RAG, Fase 2 de Iteración 8).

Usamos un proveedor de embeddings sintético: vectores 3D fácilmente
predecibles, lo que permite testear la lógica de similitud sin
necesitar Ollama ni GPU.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from nmap_assistant.feedback import CorrectionExample
from nmap_assistant.rag import (
    SemanticIndex,
    build_semantic_fewshot_block,
)
from nmap_assistant.rag.seed import classify_requirements


# ─── Proveedor sintético de embeddings ───────────────────────
class _FakeEmbeddings:
    """Embeddings sintéticos basados en presencia de palabras clave.

    Vector 3D:
       v[0] = 1 si contiene 'localhost' o '127'
       v[1] = 1 si contiene 'version' o 'sv'
       v[2] = 1 si contiene 'os' o 'sistema operativo'

    Esto permite construir ejemplos cuya similitud sea perfectamente
    predecible.
    """

    def __init__(self) -> None:
        self.calls = 0

    def embed(self, text: str) -> list[float]:
        self.calls += 1
        t = text.lower()
        return [
            1.0 if ("localhost" in t or "127" in t) else 0.0,
            1.0 if ("version" in t or "versión" in t or "-sv" in t) else 0.0,
            1.0 if ("os" in t or "sistema operativo" in t) else 0.0,
        ]


def _make_example(instruction: str, command: str) -> CorrectionExample:
    return CorrectionExample(
        instruction=instruction,
        command=command,
        timestamp=datetime.now(timezone.utc),
    )


# ─── Tests básicos del índice ────────────────────────────────
class TestSemanticIndex:
    def test_empty_index_returns_no_hits(self) -> None:
        idx = SemanticIndex(embedding_provider=_FakeEmbeddings())
        assert idx.query("escanea localhost") == []
        assert len(idx) == 0

    def test_index_and_recover_exact(self) -> None:
        idx = SemanticIndex(
            embedding_provider=_FakeEmbeddings(),
            min_similarity=0.5,
        )
        ex = _make_example("escanea versiones de localhost", "nmap -sV 127.0.0.1")
        idx.index(ex)

        hits = idx.query("escanea versiones de localhost")
        assert len(hits) == 1
        assert hits[0].example.command == "nmap -sV 127.0.0.1"
        # Idéntico = similitud 1.0
        assert hits[0].similarity > 0.99

    def test_similarity_ordering(self) -> None:
        idx = SemanticIndex(
            embedding_provider=_FakeEmbeddings(),
            top_k=3,
            min_similarity=0.0,
        )
        idx.index(_make_example("escanea versiones de localhost", "nmap -sV 127.0.0.1"))
        idx.index(_make_example("detecta el sistema operativo de 10.0.0.1", "nmap -O 10.0.0.1"))
        idx.index(_make_example("escanea versiones", "nmap -sV target"))

        # La consulta tiene 'version' y 'localhost' (vector [1,1,0])
        hits = idx.query("escanea versiones de localhost")
        # El más similar debería ser el primero (idéntico)
        assert hits[0].example.command == "nmap -sV 127.0.0.1"

    def test_min_similarity_filter(self) -> None:
        idx = SemanticIndex(
            embedding_provider=_FakeEmbeddings(),
            top_k=5,
            min_similarity=0.99,  # Sólo idénticos
        )
        idx.index(_make_example("escanea localhost", "nmap 127.0.0.1"))
        idx.index(_make_example("detecta SO de 10.0.0.1", "nmap -O 10.0.0.1"))

        # Consulta totalmente distinta (vector [0,0,0]) → similitud 0 con todo
        hits = idx.query("haz una llamada al kernel")
        assert hits == []

    def test_top_k_limits_results(self) -> None:
        idx = SemanticIndex(
            embedding_provider=_FakeEmbeddings(),
            top_k=2,
            min_similarity=0.0,
        )
        # Tres ejemplos con embeddings idénticos → todos top similitud
        idx.index(_make_example("escanea localhost A", "nmap A"))
        idx.index(_make_example("escanea localhost B", "nmap B"))
        idx.index(_make_example("escanea localhost C", "nmap C"))

        hits = idx.query("escanea localhost")
        assert len(hits) == 2

    def test_clear(self) -> None:
        idx = SemanticIndex(embedding_provider=_FakeEmbeddings())
        idx.index(_make_example("x", "y"))
        idx.clear()
        assert len(idx) == 0

    def test_index_batch(self) -> None:
        idx = SemanticIndex(
            embedding_provider=_FakeEmbeddings(),
            min_similarity=0.0,
        )
        examples = [
            _make_example("a", "cmd a"),
            _make_example("b", "cmd b"),
            _make_example("c", "cmd c"),
        ]
        count = idx.index_batch(examples)
        assert count == 3
        assert len(idx) == 3

    def test_falls_back_to_memory_without_chroma(self, tmp_path: Path) -> None:
        # Aunque pidamos persistence_dir, si chromadb no está disponible
        # el backend cae a memoria silenciosamente.
        idx = SemanticIndex(
            embedding_provider=_FakeEmbeddings(),
            persistence_dir=tmp_path / "rag",
        )
        # Indexar y consultar debe funcionar igual
        idx.index(_make_example("escanea localhost", "nmap 127.0.0.1"))
        hits = idx.query("escanea localhost")
        assert len(hits) == 1


# ─── Embedding provider robusto ──────────────────────────────
class TestEmbeddingProviderFailures:
    def test_failed_embedding_during_index_is_silent(self) -> None:
        """Si el proveedor lanza al indexar, el ejemplo no se indexa
        pero no se rompe la aplicación."""
        class _BrokenEmbeddings:
            def embed(self, text: str) -> list[float]:
                raise RuntimeError("embeddings server down")

        idx = SemanticIndex(embedding_provider=_BrokenEmbeddings())
        idx.index(_make_example("x", "y"))
        assert len(idx) == 0

    def test_failed_embedding_during_query_returns_empty(self) -> None:
        class _BrokenEmbeddings:
            def __init__(self):
                self.first_call = True

            def embed(self, text: str) -> list[float]:
                if self.first_call:
                    self.first_call = False
                    return [1.0, 0.0, 0.0]  # primera llamada OK (indexar)
                raise RuntimeError("server down")  # segunda falla (query)

        idx = SemanticIndex(embedding_provider=_BrokenEmbeddings())
        idx.index(_make_example("x", "y"))  # OK
        hits = idx.query("x")  # falla, debe devolver []
        assert hits == []


# ─── Bloque few-shot semántico ───────────────────────────────
class TestFewshotBlock:
    def test_empty_returns_empty(self) -> None:
        assert build_semantic_fewshot_block([]) == ""

    def test_includes_similarity_pct(self) -> None:
        from nmap_assistant.rag import SemanticHit

        ex = _make_example("escanea localhost", "nmap 127.0.0.1")
        hits = [SemanticHit(example=ex, similarity=0.82)]
        block = build_semantic_fewshot_block(hits)
        assert "<user_corrections>" in block
        assert "82%" in block
        assert "nmap 127.0.0.1" in block


# ─── Regresión: la colección Chroma debe usar espacio coseno ──────────
class _ScaledEmbeddings:
    """Embeddings de magnitud grande y ángulo pequeño entre documento y
    consulta.

    Sirve para distinguir la métrica coseno de la L2: el coseno los
    considera casi paralelos (similitud ~0,95), pero la distancia L2 al
    cuadrado entre ellos es ~10. Como la conversión a similitud asume
    coseno (``1 - distancia``), sólo se obtiene un valor válido si la
    colección Chroma se creó con ``hnsw:space = cosine``. Con la métrica
    L2 por defecto, la similitud se recortaría a 0 y no habría aciertos.
    """

    def embed(self, text: str) -> list[float]:
        if "consulta" in text.lower():
            return [9.0, 3.0, 0.0, 0.0]
        return [10.0, 0.0, 0.0, 0.0]


class TestChromaCosineSpace:
    def test_query_recovers_similar_example_via_chroma(self, tmp_path: Path) -> None:
        """Una consulta semánticamente próxima debe recuperar el ejemplo
        cuando el backend es ChromaDB persistente.

        Regresión del fallo en el que la colección se creaba con la
        métrica L2 por defecto: las similitudes se recortaban a 0 y el RAG
        nunca devolvía aciertos en perfil GPU.
        """
        pytest.importorskip("chromadb")
        idx = SemanticIndex(
            embedding_provider=_ScaledEmbeddings(),
            persistence_dir=tmp_path / "rag",
            min_similarity=0.35,
        )
        # Debe estar usando ChromaDB de verdad (no el fallback en memoria).
        assert idx._using_chroma is True

        idx.index(_make_example("documento base", "nmap -sV 127.0.0.1"))
        hits = idx.query("consulta similar")

        assert len(hits) == 1
        assert hits[0].example.command == "nmap -sV 127.0.0.1"
        assert hits[0].similarity >= 0.35

    def test_chroma_preserves_tier_and_requires(self, tmp_path: Path) -> None:
        """La metadata tier/requires sobrevive al ciclo upsert -> query."""
        pytest.importorskip("chromadb")
        idx = SemanticIndex(
            embedding_provider=_ScaledEmbeddings(),
            persistence_dir=tmp_path / "rag",
            min_similarity=0.35,
        )
        idx.index(CorrectionExample(
            instruction="documento base",
            command="nmap --script vuln 10.0.0.5",
            timestamp=datetime.now(timezone.utc),
            tier="extended",
            requires_nse=("vuln",),
        ))
        hits = idx.query("consulta similar")
        assert len(hits) == 1
        assert hits[0].example.tier == "extended"
        assert hits[0].example.requires_nse == ("vuln",)


# ─── Etiquetado de requisitos del corpus semilla ──────────────────────
class TestClassifyRequirements:
    def test_default_command(self) -> None:
        assert classify_requirements("nmap -sV -O 10.0.0.5") == ("default", (), ())

    def test_extended_by_nse_category(self) -> None:
        tier, req_flags, req_nse = classify_requirements("nmap --script vuln 10.0.0.5")
        assert tier == "extended"
        assert req_nse == ("vuln",)
        assert req_flags == ()

    def test_extended_by_flag(self) -> None:
        tier, req_flags, req_nse = classify_requirements("nmap -D RND:5 10.0.0.5")
        assert tier == "extended"
        assert "-D" in req_flags

    def test_default_nse_categories_not_required(self) -> None:
        # Las categorías por defecto (safe, default...) no exigen habilitación.
        assert classify_requirements("nmap --script=default,safe 10.0.0.5") == (
            "default", (), (),
        )


# ─── Filtrado config-aware en la recuperación ─────────────────────────
class TestConfigAwareRetrieval:
    def test_keep_predicate_filters_extended(self) -> None:
        idx = SemanticIndex(embedding_provider=_FakeEmbeddings(), min_similarity=0.5)
        default_ex = CorrectionExample(
            instruction="escanea versiones de localhost",
            command="nmap -sV 127.0.0.1",
            timestamp=datetime.now(timezone.utc),
        )
        extended_ex = CorrectionExample(
            instruction="escanea versiones de localhost con vuln",
            command="nmap -sV --script vuln 127.0.0.1",
            timestamp=datetime.now(timezone.utc),
            tier="extended",
            requires_nse=("vuln",),
        )
        idx.index(default_ex)
        idx.index(extended_ex)

        # Sin filtro: ambos (mismo vector de embedding -> similitud 1,0).
        assert len(idx.query("escanea versiones de localhost")) == 2

        # Con un keep que excluye lo que requiere 'vuln': solo el default.
        hits = idx.query(
            "escanea versiones de localhost",
            keep=lambda ex: not ex.requires_nse,
        )
        assert len(hits) == 1
        assert hits[0].example.command == "nmap -sV 127.0.0.1"
