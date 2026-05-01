"""Módulo de interacción con el LLM.

Encapsula toda la comunicación con Ollama y gestiona la construcción de
prompts para las dos operaciones del sistema:

- Generación de comandos Nmap a partir de instrucciones en lenguaje natural.
- Interpretación de la salida de Nmap en lenguaje natural (RF-05, RF-06).
"""

from nmap_assistant.llm.client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaGenerationError,
    OllamaTimeoutError,
)
from nmap_assistant.llm.interpretation import (
    Finding,
    Interpretation,
    Severity,
    parse_interpretation,
)

__all__ = [
    "Finding",
    "Interpretation",
    "OllamaClient",
    "OllamaConnectionError",
    "OllamaGenerationError",
    "OllamaTimeoutError",
    "Severity",
    "parse_interpretation",
]
