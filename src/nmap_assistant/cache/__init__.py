"""Caché y mecanismos de aceleración por reutilización.

Este módulo implementa una **caché exacta** de generaciones del LLM: cuando el usuario repite una instrucción que ya generó un comando 
válido durante la sesión (o en sesiones anteriores, si la persistencia está activa), el comando se devuelve directamente sin volver a invocar
al modelo. Es una optimización fundamental en hardware CPU-only, donde cada generación cuesta decenas de segundos.

La caché semántica (búsqueda por similitud usando embeddings) NO se implementa aquí. Esa optimización está reservada al perfil 
``gpu_accelerated`` y vive en un módulo distinto."""

from nmap_assistant.cache.cache import (
    CacheHit,
    CommandCache,
    compute_config_fingerprint,
)

__all__ = ["CacheHit", "CommandCache", "compute_config_fingerprint"]
