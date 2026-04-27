"""Validador de comandos.

Actúa como capa de seguridad entre la generación del comando por el LLM y su
ejecución. En la iteración 2 implementa la validación sintáctica básica
(RS-05). En la iteración 3 se añadirán las comprobaciones de lista blanca de
flags (RS-01), rangos IP (RS-03) y cálculo de nivel de riesgo (RF-09).
"""

from nmap_assistant.validator.validator import (
    CommandValidator,
    RejectionReason,
    ValidationResult,
)

__all__ = [
    "CommandValidator",
    "RejectionReason",
    "ValidationResult",
]
