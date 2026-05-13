"""Gestor de base de conocimientos y aprendizaje continuo.

Mantiene una memoria persistente de comandos validos y exitosos para 
implementar un sistema de caché exacta y aprendizaje mediante Few-Shot dinámico.

- Reduce drásticamente la latencia en operaciones previamente resueltas (Caché O(1)).
- Mejora la precisión del LLM inyectando ejemplos de éxito en el contexto.
- Persiste la inteligencia adquirida entre sesiones.
"""

from nmap_assistant.knowledge.manager import KnowledgeManager

__all__ = [
    "KnowledgeManager",
]