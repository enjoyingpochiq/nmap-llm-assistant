"""Módulo de interacción con el LLM.

Encapsula toda la comunicación con Ollama y gestiona la construcción de
prompts para las dos operaciones del sistema:

- Generación de comandos Nmap a partir de instrucciones en lenguaje natural.
- Interpretación de la salida de Nmap en lenguaje natural (iteración 4).
"""

from nmap_assistant.llm.client import (
    OllamaClient,
    OllamaConnectionError,
    OllamaGenerationError,
    OllamaTimeoutError,
)

__all__ = [
    "OllamaClient",
    "OllamaConnectionError",
    "OllamaGenerationError",
    "OllamaTimeoutError",
]
