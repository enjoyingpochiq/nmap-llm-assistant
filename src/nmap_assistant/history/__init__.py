"""Gestor de historial.

Mantiene un registro en memoria de todas las operaciones realizadas
durante la sesión y persiste un log estructurado de auditoría en disco
con enmascaramiento de datos sensibles.

- RF-07: registro de instrucciones, comandos, resultados e interpretaciones.
- RS-04: log estructurado para auditoría.
- RNF-09: enmascaramiento de credenciales en el log.
"""

from nmap_assistant.history.audit import JsonlAuditLog, redact_sensitive
from nmap_assistant.history.model import EntryStatus, HistoryEntry, SessionHistory

__all__ = [
    "EntryStatus",
    "HistoryEntry",
    "JsonlAuditLog",
    "SessionHistory",
    "redact_sensitive",
]
