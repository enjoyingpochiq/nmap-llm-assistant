"""Validador sintáctico básico de comandos Nmap.

En la iteración 2 el validador implementa únicamente la primera capa de
defensa (RS-05): verificar que la salida del modelo es estructuralmente
un comando Nmap, sin operadores de shell ni contenido ajeno al dominio.

La validación de flags contra lista blanca (RS-01), de rangos IP (RS-03)
y el cálculo de nivel de riesgo (RF-09) se incorporan en la iteración 3.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass
from enum import Enum


class RejectionReason(str, Enum):
    """Motivos por los que el validador puede rechazar un comando."""

    EMPTY = "empty"
    INVALID_MARKER = "invalid_marker"
    NOT_NMAP = "not_nmap"
    SHELL_OPERATOR = "shell_operator"
    UNPARSEABLE = "unparseable"
    NO_TARGET = "no_target"


@dataclass(frozen=True)
class ValidationResult:
    """Resultado de la validación de un comando.

    Attributes:
        is_valid: True si el comando ha superado todas las comprobaciones.
        command: Comando original recibido (sin modificar).
        argv: Lista de argumentos parseados (sólo si is_valid).
        reason: Motivo del rechazo (sólo si no es_valid).
        message: Mensaje legible para el usuario y para retroalimentar al LLM
            en el ciclo de re-generación.
    """

    is_valid: bool
    command: str
    argv: list[str] | None = None
    reason: RejectionReason | None = None
    message: str = ""


# ─── Patrones de detección ────────────────────────────────────
# Operadores de shell que nunca deben aparecer en la salida del modelo.
# Cubre encadenamiento (&&, ||, ;), pipes, redirecciones y subshells.
_SHELL_OPERATORS = re.compile(r"(&&|\|\||;|\||>|<|`|\$\(|\$\{)")


class CommandValidator:
    """Validador sintáctico de comandos generados por el LLM.

    En esta iteración aplica únicamente comprobaciones estructurales. Las
    capas de seguridad adicionales (lista blanca, rangos, riesgo) se añaden
    en iteraciones posteriores.
    """

    def validate(self, raw_output: str) -> ValidationResult:
        """Valida la salida del modelo.

        Args:
            raw_output: Cadena devuelta por el LLM.

        Returns:
            ValidationResult con el veredicto y el motivo en caso de rechazo.
        """
        cmd = raw_output.strip()

        # ── Casos triviales ──
        if not cmd:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.EMPTY,
                message="El modelo no ha devuelto ninguna salida.",
            )

        # ── Marcador explícito de rechazo del propio modelo ──
        if cmd.upper() == "INVALID":
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.INVALID_MARKER,
                message=(
                    "El modelo no ha podido inferir una intención legítima de "
                    "escaneo a partir de la instrucción."
                ),
            )

        # ── Operadores de shell ──
        # Esta comprobación va antes del shlex.split para detectar intentos de
        # encadenamiento incluso si el resultado se parsease correctamente.
        match = _SHELL_OPERATORS.search(cmd)
        if match:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.SHELL_OPERATOR,
                message=(
                    f"El comando contiene un operador de shell no permitido: "
                    f"'{match.group()}'. Sólo se admite un comando Nmap simple."
                ),
            )

        # ── Parseo seguro estilo POSIX ──
        try:
            argv = shlex.split(cmd, posix=True)
        except ValueError as e:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.UNPARSEABLE,
                message=f"El comando no se puede parsear: {e}.",
            )

        # ── Marcador INVALID también si aparece como token ──
        # El modelo a veces responde "nmap INVALID" o similar en lugar de
        # devolver únicamente "INVALID". Se trata como rechazo equivalente.
        if any(tok.upper() == "INVALID" for tok in argv):
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.INVALID_MARKER,
                message=(
                    "El modelo ha incluido el marcador INVALID en la respuesta. "
                    "No se ha podido inferir una intención legítima de escaneo."
                ),
            )

        # ── Debe empezar exactamente por nmap ──
        if not argv or argv[0] != "nmap":
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.NOT_NMAP,
                message=(
                    "El comando debe empezar por 'nmap'. "
                    f"Se ha recibido: '{argv[0] if argv else ''}'."
                ),
            )

        # ── Debe tener al menos un objetivo (token que no empieza por '-') ──
        targets = [tok for tok in argv[1:] if not tok.startswith("-")]
        if not targets:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.NO_TARGET,
                message="El comando no especifica ningún objetivo (IP o host).",
            )

        # ── Comando válido en esta capa ──
        return ValidationResult(
            is_valid=True,
            command=cmd,
            argv=argv,
            message="Comando estructuralmente válido.",
        )
