"""Validador completo de comandos Nmap.

Aplica las cuatro capas de validación previstas en el diseño:

1. Sintáctica (RS-05): la salida debe ser estructuralmente un comando Nmap.
2. Lista blanca de flags (RS-01): sólo flags configurados explícitamente.
3. Validación de objetivos (RS-03): IPs/hosts dentro de rangos permitidos.
4. Cálculo de riesgo y privilegios (RF-09, RS-06).

El resultado es un ``ValidationResult`` enriquecido que el orquestador
utiliza para decidir si solicitar confirmación adicional al usuario y,
en caso de rechazo, qué mensaje pasar al LLM en el ciclo de re-generación.
"""

from __future__ import annotations

import re
import shlex
from dataclasses import dataclass, field
from enum import Enum

from nmap_assistant.config import (
    INTRUSIVE_FLAGS,
    PRIVILEGED_FLAGS,
    SecurityConfig,
)
from nmap_assistant.validator.targets import TargetClassification, TargetValidator


class RejectionReason(str, Enum):
    """Motivos por los que el validador puede rechazar un comando."""

    EMPTY = "empty"
    INVALID_MARKER = "invalid_marker"
    NOT_NMAP = "not_nmap"
    SHELL_OPERATOR = "shell_operator"
    UNPARSEABLE = "unparseable"
    NO_TARGET = "no_target"
    DISALLOWED_FLAG = "disallowed_flag"
    INVALID_TARGET = "invalid_target"
    PUBLIC_TARGET = "public_target"
    OUT_OF_RANGE_TARGET = "out_of_range_target"
    DISALLOWED_NSE_CATEGORY = "disallowed_nse_category"


class RiskLevel(str, Enum):
    """Nivel de riesgo estimado del escaneo (RF-09)."""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class ValidationResult:
    """Resultado completo de la validación de un comando.

    Attributes:
        is_valid: True si el comando ha superado todas las comprobaciones.
        command: Comando original recibido.
        argv: Lista de argumentos parseados (si aplica).
        flags: Flags efectivos detectados.
        targets: Objetivos detectados con su clasificación.
        reason: Motivo del rechazo (sólo si no es válido).
        message: Mensaje legible para el usuario y para retroalimentar al LLM.
        risk_level: Nivel de riesgo estimado (RF-09). Sólo aplica a
            comandos válidos.
        requires_root: True si el comando requiere privilegios de
            superusuario (RS-06).
        risk_factors: Lista de factores que han contribuido al nivel de
            riesgo, para presentación al usuario.
    """

    is_valid: bool
    command: str
    argv: list[str] | None = None
    flags: list[str] = field(default_factory=list)
    targets: list[TargetClassification] = field(default_factory=list)
    reason: RejectionReason | None = None
    message: str = ""
    risk_level: RiskLevel = RiskLevel.LOW
    requires_root: bool = False
    risk_factors: list[str] = field(default_factory=list)


# ─── Patrones ─────────────────────────────────────────────────
_SHELL_OPERATORS = re.compile(r"(&&|\|\||;|\||>|<|`|\$\(|\$\{)")

# Flags que llevan un argumento "pegado" al token (-p80, --top-ports=10).
# Los detectamos para extraer el flag base y aplicarle la lista blanca.
_FLAG_BASE_RE = re.compile(r"^(--?[a-zA-Z][a-zA-Z0-9-]*)")


class CommandValidator:
    """Validador completo de comandos Nmap.

    Args:
        config: Configuración de seguridad. Si es None, usa los valores
            por defecto, lo cual es útil para tests.
    """

    def __init__(self, config: SecurityConfig | None = None) -> None:
        self._config = config or SecurityConfig()
        self._target_validator = TargetValidator(self._config.allowed_networks)

    # ─── Punto de entrada ────────────────────────────────────
    def validate(self, raw_output: str) -> ValidationResult:
        """Valida la salida del modelo aplicando todas las capas."""
        cmd = raw_output.strip()

        # ── Capa 1: comprobaciones sintácticas básicas ──
        syntactic = self._validate_syntax(cmd)
        if syntactic is not None:
            return syntactic

        argv = shlex.split(cmd, posix=True)

        # ── Separar flags de objetivos ──
        flags = [tok for tok in argv[1:] if tok.startswith("-")]
        target_tokens = [tok for tok in argv[1:] if not tok.startswith("-")]

        # Algunos flags llevan un valor que NO empieza por '-', y por tanto
        # ese valor aparece en target_tokens. Necesitamos identificar y
        # apartar esos valores antes de validar como objetivos.
        targets_after_args = self._strip_flag_arguments(argv[1:])

        if not targets_after_args:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                argv=argv,
                reason=RejectionReason.NO_TARGET,
                message="El comando no especifica ningún objetivo (IP o host).",
            )

        # ── Capa 2: lista blanca de flags ──
        flag_check = self._validate_flags(cmd, argv, flags)
        if flag_check is not None:
            return flag_check

        # ── Capa 3: validación de objetivos ──
        target_classifications = [
            self._target_validator.classify(t) for t in targets_after_args
        ]
        target_check = self._validate_targets(cmd, argv, flags, target_classifications)
        if target_check is not None:
            return target_check

        # ── Capa 4: riesgo y privilegios ──
        requires_root = any(f in PRIVILEGED_FLAGS for f in flags)
        risk_level, risk_factors = self._compute_risk(flags, target_classifications)

        return ValidationResult(
            is_valid=True,
            command=cmd,
            argv=argv,
            flags=flags,
            targets=target_classifications,
            risk_level=risk_level,
            requires_root=requires_root,
            risk_factors=risk_factors,
            message="Comando validado correctamente.",
        )

    # ─── Capa 1: sintaxis ────────────────────────────────────
    def _validate_syntax(self, cmd: str) -> ValidationResult | None:
        """Comprueba sintaxis básica. Devuelve None si todo OK."""
        if not cmd:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.EMPTY,
                message="El modelo no ha devuelto ninguna salida.",
            )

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

        try:
            argv = shlex.split(cmd, posix=True)
        except ValueError as e:
            return ValidationResult(
                is_valid=False,
                command=cmd,
                reason=RejectionReason.UNPARSEABLE,
                message=f"El comando no se puede parsear: {e}.",
            )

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

        return None

    # ─── Capa 2: flags ───────────────────────────────────────
    def _validate_flags(
        self, cmd: str, argv: list[str], flags: list[str]
    ) -> ValidationResult | None:
        """Comprueba la lista blanca de flags. Devuelve None si todo OK."""
        allowed = self._config.allowed_flags

        for flag in flags:
            base = self._flag_base(flag)
            # Casos especiales:
            # - "-p-" se trata como un flag completo en sí mismo.
            # - "-p80" o "-p1-1000" son "-p" con argumento adyacente: el
            #   flag base es "-p", que debe estar en la lista blanca.
            # - "--top-ports=10" se normaliza a "--top-ports".
            if "=" in base:
                base = base.split("=", 1)[0]

            # Permitir formato "-p<valor>" si "-p" está en la whitelist
            if base.startswith("-") and len(base) >= 2:
                if base in allowed:
                    continue
                # Ver si hay un prefijo válido con argumento adyacente
                # (e.g. "-p80": prefijo "-p")
                prefix_2 = base[:2]
                if prefix_2 in allowed and len(base) > 2 and not base[2].isalpha():
                    continue
                # "-p-" caso especial
                if base == "-p-" and "-p-" in allowed:
                    continue

            return ValidationResult(
                is_valid=False,
                command=cmd,
                argv=argv,
                flags=flags,
                reason=RejectionReason.DISALLOWED_FLAG,
                message=(
                    f"El flag '{flag}' no está en la lista blanca de flags "
                    f"permitidos. Si lo necesitas, añádelo a "
                    f"extra_allowed_flags en el fichero de configuración."
                ),
            )

        # ── Validación adicional de --script ──
        nse_check = self._validate_nse_categories(cmd, argv, flags)
        if nse_check is not None:
            return nse_check

        return None

    def _validate_nse_categories(
        self, cmd: str, argv: list[str], flags: list[str]
    ) -> ValidationResult | None:
        """Comprueba que las categorías NSE referenciadas están permitidas."""
        # Localizar el argumento de --script
        script_arg = None
        for i, tok in enumerate(argv):
            if tok == "--script" and i + 1 < len(argv):
                script_arg = argv[i + 1]
                break
            if tok.startswith("--script="):
                script_arg = tok.split("=", 1)[1]
                break

        if script_arg is None:
            return None

        # El argumento puede ser una lista separada por comas: nombres de
        # script concretos o categorías. Validamos sólo las categorías
        # reservadas peligrosas; los scripts individuales se permiten.
        dangerous = {"intrusive", "exploit", "vuln", "dos", "brute",
                     "malware", "external"}
        allowed_cats = self._config.allowed_nse_categories

        for token in script_arg.split(","):
            token = token.strip().lower()
            if token in dangerous and token not in allowed_cats:
                return ValidationResult(
                    is_valid=False,
                    command=cmd,
                    argv=argv,
                    flags=flags,
                    reason=RejectionReason.DISALLOWED_NSE_CATEGORY,
                    message=(
                        f"La categoría de scripts NSE '{token}' no está "
                        f"permitida. Habilítala en extra_allowed_nse_categories "
                        f"si comprendes los riesgos."
                    ),
                )

        return None

    # ─── Capa 3: objetivos ───────────────────────────────────
    def _validate_targets(
        self,
        cmd: str,
        argv: list[str],
        flags: list[str],
        targets: list[TargetClassification],
    ) -> ValidationResult | None:
        """Valida que los objetivos sean reconocibles y estén autorizados."""
        for target in targets:
            if not target.is_valid_target:
                return ValidationResult(
                    is_valid=False,
                    command=cmd,
                    argv=argv,
                    flags=flags,
                    targets=targets,
                    reason=RejectionReason.INVALID_TARGET,
                    message=(
                        f"El objetivo '{target.raw}' no es una IP, red CIDR ni "
                        f"hostname reconocible."
                    ),
                )

            # IPs/redes públicas: rechazo a menos que esté permitido.
            if target.is_public is True and not self._config.allow_public_targets:
                return ValidationResult(
                    is_valid=False,
                    command=cmd,
                    argv=argv,
                    flags=flags,
                    targets=targets,
                    reason=RejectionReason.PUBLIC_TARGET,
                    message=(
                        f"El objetivo '{target.raw}' es una dirección pública. "
                        f"Por defecto sólo se permiten escaneos contra redes "
                        f"privadas. El escaneo no autorizado de redes públicas "
                        f"puede ser ilegal."
                    ),
                )

            # IPs privadas que no están en los rangos permitidos.
            if target.is_in_allowed_networks is False and target.is_public is False:
                return ValidationResult(
                    is_valid=False,
                    command=cmd,
                    argv=argv,
                    flags=flags,
                    targets=targets,
                    reason=RejectionReason.OUT_OF_RANGE_TARGET,
                    message=(
                        f"El objetivo '{target.raw}' no está dentro de los "
                        f"rangos permitidos por la configuración."
                    ),
                )

        return None

    # ─── Capa 4: riesgo y privilegios ────────────────────────
    def _compute_risk(
        self,
        flags: list[str],
        targets: list[TargetClassification],
    ) -> tuple[RiskLevel, list[str]]:
        """Estima el nivel de riesgo del comando.

        Heurística:
        - Si algún objetivo es público → alto.
        - Si requiere privilegios root o usa flags intrusivos → medio.
        - Si nada de lo anterior → bajo.

        Devuelve (nivel, factores) con los motivos para presentación al
        usuario (RF-09).
        """
        factors: list[str] = []
        level = RiskLevel.LOW

        if any(t.is_public for t in targets):
            factors.append("se escanea una dirección pública")
            level = RiskLevel.HIGH

        privileged = [f for f in flags if f in PRIVILEGED_FLAGS]
        if privileged:
            factors.append(
                f"se usan flags que requieren privilegios elevados: "
                f"{', '.join(privileged)}"
            )
            if level != RiskLevel.HIGH:
                level = RiskLevel.MEDIUM

        intrusive = [f for f in flags if f in INTRUSIVE_FLAGS]
        if intrusive:
            factors.append(
                f"se usan flags intrusivos o detectables: "
                f"{', '.join(intrusive)}"
            )
            if level == RiskLevel.LOW:
                level = RiskLevel.MEDIUM

        return level, factors

    # ─── Utilidades ──────────────────────────────────────────
    @staticmethod
    def _flag_base(flag: str) -> str:
        """Extrae la parte 'flag' de un token (sin valor adyacente)."""
        match = _FLAG_BASE_RE.match(flag)
        return match.group(1) if match else flag

    @staticmethod
    def _strip_flag_arguments(tokens: list[str]) -> list[str]:
        """Devuelve los tokens que son objetivos, no argumentos de flags.

        Heurística simple: si un token NO empieza por '-' y el token
        previo es un flag conocido por aceptar argumento separado, se
        considera argumento, no objetivo.
        """
        # Flags que aceptan argumento separado por espacio.
        flags_with_arg = {
            "-p", "--top-ports", "--port-ratio", "--script", "--script-args",
            "--max-retries", "--max-rtt-timeout", "--min-rtt-timeout",
            "--initial-rtt-timeout", "--host-timeout", "--scan-delay",
            "-oN", "-oX", "-oG", "--max-parallelism", "--min-parallelism",
            "--min-rate", "--max-rate",
        }

        targets = []
        skip_next = False
        for i, tok in enumerate(tokens):
            if skip_next:
                skip_next = False
                continue
            if tok in flags_with_arg and i + 1 < len(tokens):
                # El siguiente token es el argumento, no un objetivo.
                skip_next = True
                continue
            if not tok.startswith("-"):
                targets.append(tok)

        return targets
