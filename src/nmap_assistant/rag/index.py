"""Recuperación semántica de correcciones del usuario (RAG).

En perfil ``gpu_accelerated`` el sistema reemplaza la selección por
recencia de los ejemplos few-shot (Fase 1) por una selección
**semántica**: dada la instrucción actual, buscamos en el almacén de
correcciones del usuario las K más parecidas por similitud coseno entre
sus embeddings y el de la instrucción nueva.

Backend:
- Por defecto se intenta usar ChromaDB (cliente persistente local).
  Si ChromaDB no está instalado o falla la inicialización, se cae a
  un índice **en memoria** con búsqueda exhaustiva. Para los tamaños
  típicos de feedback de un asistente conversacional (decenas o
  cientos de correcciones), la búsqueda exhaustiva es trivialmente
  rápida y nos vale como fallback robusto.

Decisión: separar el cliente de embeddings (que requiere Ollama y GPU
en la práctica) del índice (que es lógica pura) facilita los tests
con embeddings sintéticos.
"""

from __future__ import annotations

import logging
import math
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from nmap_assistant.feedback import CorrectionExample

logger = logging.getLogger(__name__)

# K por defecto: nº de ejemplos a recuperar por consulta.
DEFAULT_TOP_K = 3

# Umbral mínimo de similitud (coseno) para considerar un ejemplo
# relevante. Por debajo de este valor el ejemplo se descarta aunque
# esté entre los K más cercanos. Evita inyectar ruido cuando no hay
# correcciones realmente parecidas.
DEFAULT_MIN_SIMILARITY = 0.35


class EmbeddingProvider(Protocol):
    """Interfaz mínima para producir embeddings.

    Permite inyectar tanto el cliente real de Ollama como mocks /
    proveedores sintéticos en los tests.
    """

    def embed(self, text: str) -> list[float]: ...


@dataclass(frozen=True)
class SemanticHit:
    """Resultado de una búsqueda semántica."""

    example: CorrectionExample
    similarity: float


# ─── Backend en memoria (fallback) ───────────────────────────
class _InMemoryIndex:
    """Índice trivial en RAM con búsqueda exhaustiva.

    Suficiente para el orden de magnitud esperado (cientos de
    correcciones como mucho).
    """

    def __init__(self) -> None:
        self._items: list[tuple[CorrectionExample, list[float]]] = []

    def add(self, example: CorrectionExample, embedding: list[float]) -> None:
        self._items.append((example, embedding))

    def clear(self) -> None:
        self._items.clear()

    def __len__(self) -> int:
        return len(self._items)

    def query(self, embedding: list[float], top_k: int) -> list[SemanticHit]:
        if not self._items:
            return []
        scored = [
            (ex, _cosine(embedding, vec))
            for ex, vec in self._items
        ]
        scored.sort(key=lambda t: t[1], reverse=True)
        return [
            SemanticHit(example=ex, similarity=score)
            for ex, score in scored[:top_k]
        ]


def _cosine(a: list[float], b: list[float]) -> float:
    """Similitud coseno entre dos vectores (devuelve 0 si alguno es nulo)."""
    if not a or not b or len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(x * x for x in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return dot / (na * nb)


# ─── Índice semántico (API pública) ──────────────────────────
class SemanticIndex:
    """Índice semántico sobre las correcciones del usuario.

    Args:
        embedding_provider: Cliente capaz de calcular embeddings.
            Puede ser un ``OllamaEmbeddingsClient`` real o un mock.
        persistence_dir: Si se indica, intenta usar ChromaDB con
            persistencia bajo ese directorio. Si ChromaDB no está
            disponible, se usa el índice en memoria.
        top_k: Número de ejemplos a recuperar por consulta.
        min_similarity: Umbral mínimo de similitud para conservar un
            resultado tras el top-k.
    """

    def __init__(
        self,
        embedding_provider: EmbeddingProvider,
        persistence_dir: Path | None = None,
        top_k: int = DEFAULT_TOP_K,
        min_similarity: float = DEFAULT_MIN_SIMILARITY,
    ) -> None:
        self._embed = embedding_provider
        self.top_k = top_k
        self.min_similarity = min_similarity
        self._backend = _InMemoryIndex()
        self._using_chroma = False

        if persistence_dir is not None:
            self._try_init_chroma(persistence_dir)

    def _try_init_chroma(self, persistence_dir: Path) -> None:
        """Intenta inicializar ChromaDB; cae al fallback si falla."""
        try:
            import chromadb  # type: ignore

            persistence_dir.mkdir(parents=True, exist_ok=True)
            self._chroma_client = chromadb.PersistentClient(
                path=str(persistence_dir)
            )
            self._chroma_collection = self._chroma_client.get_or_create_collection(
                name="corrections",
                # ``hnsw:space: cosine`` es imprescindible: la métrica por
                # defecto de ChromaDB es L2 (euclídea), incompatible con la
                # conversión ``similarity = 1 - distancia`` que asume coseno
                # en ``_chroma_results_to_hits``. Sin esto, todas las
                # similitudes se recortan a 0 y ninguna supera el umbral.
                metadata={
                    "hnsw:space": "cosine",
                    "description": "Correcciones del usuario para RAG",
                },
            )
            self._using_chroma = True
            logger.info(
                "RAG inicializado con ChromaDB en %s (%d entradas previas).",
                persistence_dir, self._chroma_collection.count(),
            )
        except ImportError:
            # Caso esperado: el extra ``[rag]`` no está instalado. Caemos
            # al índice en memoria sin ruido, ya hay un aviso en main.py.
            logger.info(
                "ChromaDB no está instalado; usando índice RAG en memoria."
            )
            self._using_chroma = False
        except Exception as e:  # noqa: BLE001
            # Cualquier otro fallo (E/S, permisos, esquema incompatible)
            # también provoca fallback, pero se loguea con stack trace
            # para diagnóstico: no queremos enmascarar corrupciones del
            # store persistente como simples "no hay coincidencias".
            logger.warning(
                "ChromaDB no pudo inicializarse en %s (%s); "
                "usando índice en memoria.",
                persistence_dir, e, exc_info=True,
            )
            self._using_chroma = False

    # ─── Operaciones públicas ────────────────────────────────
    def index(self, example: CorrectionExample) -> None:
        """Indexa una corrección (calcula embedding y la almacena)."""
        try:
            vec = self._embed.embed(example.instruction)
        except Exception as e:  # noqa: BLE001
            logger.warning("Embedding fallido (%s); ejemplo no indexado.", e)
            return

        if self._using_chroma:
            try:
                # ChromaDB exige IDs únicos. Usamos un hash determinista
                # de instrucción + comando para evitar duplicados al
                # re-indexar.
                doc_id = self._make_id(example)
                self._chroma_collection.upsert(
                    ids=[doc_id],
                    embeddings=[vec],
                    documents=[example.instruction],
                    metadatas=[{
                        "command": example.command,
                        "timestamp": example.timestamp.isoformat(),
                        # Chroma solo admite escalares: las listas de
                        # requisitos se serializan separadas por comas.
                        "tier": example.tier,
                        "requires_flags": ",".join(example.requires_flags),
                        "requires_nse": ",".join(example.requires_nse),
                    }],
                )
                return
            except Exception as e:  # noqa: BLE001
                logger.warning("Chroma upsert falló (%s); fallback memoria.", e)
                self._using_chroma = False

        self._backend.add(example, vec)

    def index_batch(self, examples: list[CorrectionExample]) -> int:
        """Indexa varios ejemplos. Devuelve el número de éxitos."""
        count = 0
        for ex in examples:
            try:
                self.index(ex)
                count += 1
            except Exception:  # noqa: BLE001
                continue
        return count

    def query(
        self,
        instruction: str,
        keep: Callable[[CorrectionExample], bool] | None = None,
    ) -> list[SemanticHit]:
        """Devuelve las correcciones más similares a la instrucción.

        Recupera un conjunto de candidatos mayor que ``top_k``, aplica el
        predicado opcional ``keep`` (para filtrar por configuración activa,
        p.\\,ej. solo ejemplos cuyos requisitos están permitidos), filtra
        por el umbral de similitud y, finalmente, recorta a ``top_k``.
        """
        if not instruction or not instruction.strip():
            return []
        try:
            query_vec = self._embed.embed(instruction)
        except Exception as e:  # noqa: BLE001
            logger.warning("Embedding de la consulta falló (%s).", e)
            return []

        # Pool amplio para que el filtrado por configuración no agote los
        # resultados antes de aplicar el top_k.
        pool = max(self.top_k * 5, 20)
        hits: list[SemanticHit] = []
        if self._using_chroma:
            try:
                results = self._chroma_collection.query(
                    query_embeddings=[query_vec],
                    n_results=pool,
                )
                hits = self._chroma_results_to_hits(results)
            except Exception as e:  # noqa: BLE001
                logger.warning("Chroma query falló (%s); fallback memoria.", e)
                hits = self._backend.query(query_vec, pool)
        else:
            hits = self._backend.query(query_vec, pool)

        if keep is not None:
            hits = [h for h in hits if keep(h.example)]
        # Filtrado por umbral y recorte a top_k
        hits = [h for h in hits if h.similarity >= self.min_similarity]
        return hits[: self.top_k]

    def clear(self) -> None:
        """Vacía el índice."""
        self._backend.clear()
        if self._using_chroma:
            try:
                # ChromaDB no tiene un truncate atómico; eliminamos por
                # IDs si los hay.
                existing = self._chroma_collection.get()
                ids = existing.get("ids", [])
                if ids:
                    self._chroma_collection.delete(ids=ids)
            except Exception as e:  # noqa: BLE001
                logger.warning("No se pudo vaciar la colección Chroma: %s", e)

    def __len__(self) -> int:
        if self._using_chroma:
            try:
                return self._chroma_collection.count()
            except Exception:  # noqa: BLE001
                pass
        return len(self._backend)

    def stats(self) -> dict:
        return {
            "backend": "chromadb" if self._using_chroma else "memory",
            "entries": len(self),
            "top_k": self.top_k,
            "min_similarity": self.min_similarity,
        }

    # ─── Helpers ─────────────────────────────────────────────
    @staticmethod
    def _make_id(example: CorrectionExample) -> str:
        import hashlib
        raw = f"{example.instruction}||{example.command}".encode("utf-8")
        return hashlib.sha256(raw).hexdigest()[:24]

    @staticmethod
    def _chroma_results_to_hits(results: dict) -> list[SemanticHit]:
        """Convierte la respuesta de ChromaDB a SemanticHit."""
        from datetime import datetime

        docs_l = results.get("documents", [[]])[0]
        metas_l = results.get("metadatas", [[]])[0]
        # ChromaDB devuelve "distances" (más bajo = más parecido). Si
        # usamos el espacio coseno por defecto, la distancia es
        # 1 - similitud, así que convertimos.
        dists_l = results.get("distances", [[]])[0]

        out: list[SemanticHit] = []
        for doc, meta, dist in zip(docs_l, metas_l, dists_l):
            try:
                ex = CorrectionExample(
                    instruction=doc,
                    command=meta.get("command", ""),
                    timestamp=datetime.fromisoformat(meta.get("timestamp")),
                    tier=meta.get("tier", "default"),
                    requires_flags=tuple(
                        f for f in meta.get("requires_flags", "").split(",") if f
                    ),
                    requires_nse=tuple(
                        c for c in meta.get("requires_nse", "").split(",") if c
                    ),
                )
            except (TypeError, ValueError):
                continue
            similarity = max(0.0, 1.0 - float(dist))
            out.append(SemanticHit(example=ex, similarity=similarity))
        return out


def build_semantic_fewshot_block(hits: list[SemanticHit]) -> str:
    """Construye el bloque ``<user_corrections>`` con ejemplos
    seleccionados semánticamente.

    El formato es coherente con ``feedback.build_fewshot_block`` pero
    incluye la similitud como atributo para que sea inspeccionable.
    """
    if not hits:
        return ""
    lines = [
        "<user_corrections>",
        "Examples retrieved by semantic similarity to the current instruction.",
        "These pairs show how the user expected similar instructions",
        "to be translated into Nmap commands. Apply the same style and",
        "preferences when the patterns match.",
    ]
    for hit in hits:
        ex = hit.example
        sim_pct = f"{hit.similarity * 100:.0f}%"
        lines.append(
            f'  <pair similarity="{sim_pct}" '
            f'instruction="{_escape_attr(ex.instruction)}" '
            f'command="{_escape_attr(ex.command)}"/>'
        )
    lines.append("</user_corrections>")
    return "\n".join(lines)


def _escape_attr(text: str) -> str:
    return text.replace('"', "&quot;").replace("\n", " ")
