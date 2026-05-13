"""Recuperación aumentada (RAG) para el few-shot dinámico.

Sustituye la selección por recencia del módulo ``feedback`` por una
selección por **similitud semántica**: dado un texto de consulta, se
recuperan las correcciones del usuario cuyas instrucciones tienen
embedding más cercano (similitud coseno).

Sólo se activa en perfil ``gpu_accelerated`` porque requiere un modelo
de embeddings cargado en VRAM.
"""

from nmap_assistant.rag.index import (
    DEFAULT_MIN_SIMILARITY,
    DEFAULT_TOP_K,
    EmbeddingProvider,
    SemanticHit,
    SemanticIndex,
    build_semantic_fewshot_block,
)

__all__ = [
    "DEFAULT_MIN_SIMILARITY",
    "DEFAULT_TOP_K",
    "EmbeddingProvider",
    "SemanticHit",
    "SemanticIndex",
    "build_semantic_fewshot_block",
]
