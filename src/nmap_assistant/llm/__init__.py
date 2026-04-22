"""Módulo de interacción con el LLM.

Encapsula toda la comunicación con Ollama y gestiona la construcción de
prompts para las dos operaciones del sistema:

- Generación de comandos Nmap a partir de instrucciones en lenguaje natural.
- Interpretación de la salida de Nmap en lenguaje natural.

En iteraciones posteriores se añadirán aquí la gestión del contexto
conversacional y las estrategias de truncamiento de la ventana de contexto.
"""

from nmap_assistant.llm.client import OllamaClient, OllamaConnectionError

__all__ = ["OllamaClient", "OllamaConnectionError"]
