"""Validador de comandos.

Aplica las cuatro capas de validación previstas en el diseño:

1. Sintáctica (RS-05).
2. Lista blanca de flags (RS-01).
3. Validación de objetivos (RS-03).
4. Cálculo de riesgo y detección de privilegios (RF-09, RS-06).
"""

from nmap_assistant.validator.targets import TargetClassification, TargetValidator
from nmap_assistant.validator.validator import (
    CommandValidator,
    RejectionReason,
    RiskLevel,
    ValidationResult,
)

__all__ = [
    "CommandValidator",
    "RejectionReason",
    "RiskLevel",
    "TargetClassification",
    "TargetValidator",
    "ValidationResult",
]
