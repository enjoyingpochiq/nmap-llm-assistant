"""Módulo de interacción con el LLM."""

from nmap_assistant.llm.client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaGenerationError,
    OllamaTimeoutError,
)
from nmap_assistant.llm.context import ContextBuilder
from nmap_assistant.llm.embeddings import (
    EmbeddingsError,
    OllamaEmbeddingsClient,
)
from nmap_assistant.llm.explanation import (
    Explanation,
    FlagExplanation,
    parse_explanation,
)
from nmap_assistant.llm.interpretation import (
    Finding,
    Interpretation,
    Severity,
    parse_interpretation,
)

__all__ = [
    "ContextBuilder",
    "EmbeddingsError",
    "Explanation",
    "Finding",
    "FlagExplanation",
    "Interpretation",
    "OllamaClient",
    "OllamaConnectionError",
    "OllamaEmbeddingsClient",
    "OllamaGenerationError",
    "OllamaTimeoutError",
    "Severity",
    "parse_explanation",
    "parse_interpretation",
]
