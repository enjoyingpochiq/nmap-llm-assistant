"""Módulo de retroalimentación y aprendizaje en contexto.

Permite al usuario marcar generaciones del LLM como incorrectas o
aportar correcciones explícitas. Las correcciones se inyectan como
ejemplos few-shot en el prompt de futuras generaciones, lo que se
conoce como *in-context learning*: no se reentrena el modelo, se
aumenta su contexto con ejemplos relevantes.

Defendido en el TFG como mecanismo de adaptación al usuario sin
reentrenamiento (que requeriría infraestructura y dataset muy
superiores al ámbito de un prototipo).
"""

from nmap_assistant.feedback.feedback import (
    CorrectionExample,
    FeedbackStore,
    build_fewshot_block,
)

__all__ = ["CorrectionExample", "FeedbackStore", "build_fewshot_block"]
