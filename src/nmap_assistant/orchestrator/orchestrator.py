"""Orquestador del flujo de operación.

Coordina los componentes del sistema y aplica las políticas transversales:

- Ciclo de re-generación cuando el validador rechaza un comando (RF-02).
- Rate limiting entre escaneos consecutivos (RS-08).
- Manejo del caso especial de IPs públicas (RS-03), que pueden autorizarse
  bajo demanda.
- Interpretación de resultados tras ejecución exitosa (RF-05, RF-06).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum

from nmap_assistant.config import SecurityConfig
from nmap_assistant.executor import ExecutionResult, NmapExecutor
from nmap_assistant.llm import (
    Interpretation,
    OllamaClient,
    OllamaGenerationError,
)
from nmap_assistant.validator import (
    CommandValidator,
    RejectionReason,
    ValidationResult,
)


class ScanOutcome(str, Enum):
    """Resultado posible del flujo de un escaneo."""

    EXECUTED = "executed"
    REJECTED_BY_VALIDATOR = "rejected_by_validator"
    REJECTED_BY_USER = "rejected_by_user"
    GENERATION_FAILED = "generation_failed"
    REGENERATION_EXHAUSTED = "regeneration_exhausted"
    RATE_LIMITED = "rate_limited"


@dataclass
class GenerationAttempt:
    """Registro de un intento individual de generación.

    Útil para el historial y para depurar el ciclo de re-generación.
    """

    raw_command: str
    validation: ValidationResult
    rejection_reason: str = ""


@dataclass
class GenerationOutcome:
    """Resultado del proceso completo de generación + re-generaciones.

    Attributes:
        validation: Validación final (válida o no).
        attempts: Lista de intentos en orden cronológico.
        error_message: Mensaje de error si la generación inicial falló.
        public_target_pending: True si la última validación fue rechazada
            por objetivo público y se está pendiente de la decisión del
            usuario para autorizarlo.
    """

    validation: ValidationResult | None = None
    attempts: list[GenerationAttempt] = field(default_factory=list)
    error_message: str = ""
    public_target_pending: bool = False


@dataclass
class ScanRecord:
    """Registro completo de un intento de escaneo."""

    instruction: str
    outcome: ScanOutcome
    generation: GenerationOutcome = field(default_factory=GenerationOutcome)
    execution: ExecutionResult | None = None
    interpretation: Interpretation | None = None
    interpretation_error: str = ""
    error_message: str = ""


class Orchestrator:
    """Coordina el flujo de un escaneo completo.

    Args:
        llm_client: Cliente del módulo LLM.
        validator: Validador de comandos.
        executor: Ejecutor Nmap.
        config: Configuración de seguridad.
    """

    def __init__(
        self,
        llm_client: OllamaClient,
        validator: CommandValidator,
        executor: NmapExecutor,
        config: SecurityConfig,
    ) -> None:
        self._llm = llm_client
        self._validator = validator
        self._executor = executor
        self._config = config
        self._last_scan_time: float = 0.0

    # ─── Generación con ciclo de re-generación ───────────────
    def generate(self, instruction: str) -> GenerationOutcome:
        """Genera un comando Nmap, reintentando ante rechazos del validador.

        Implementa el ciclo de re-generación de RF-02. La salida final puede
        ser una validación válida, una validación pendiente de autorización
        de IP pública, o un agotamiento de intentos.
        """
        outcome = GenerationOutcome()

        # ── Primer intento ──
        try:
            raw = self._llm.generate_command(instruction)
        except OllamaGenerationError as e:
            outcome.error_message = str(e)
            return outcome

        validation = self._validator.validate(raw)
        outcome.attempts.append(
            GenerationAttempt(
                raw_command=raw,
                validation=validation,
                rejection_reason=validation.message if not validation.is_valid else "",
            )
        )
        outcome.validation = validation

        if validation.is_valid:
            return outcome

        # Caso especial: IP pública. No se reintenta automáticamente; se
        # devuelve al orquestador para que pida confirmación al usuario.
        if validation.reason == RejectionReason.PUBLIC_TARGET:
            outcome.public_target_pending = True
            return outcome

        # ── Re-generaciones ──
        max_attempts = self._config.max_regeneration_attempts
        for _ in range(max_attempts):
            try:
                raw = self._llm.regenerate_command(
                    user_instruction=instruction,
                    rejected_command=raw,
                    rejection_reason=validation.message,
                )
            except OllamaGenerationError as e:
                outcome.error_message = str(e)
                return outcome

            validation = self._validator.validate(raw)
            outcome.attempts.append(
                GenerationAttempt(
                    raw_command=raw,
                    validation=validation,
                    rejection_reason=validation.message if not validation.is_valid else "",
                )
            )
            outcome.validation = validation

            if validation.is_valid:
                return outcome
            if validation.reason == RejectionReason.PUBLIC_TARGET:
                outcome.public_target_pending = True
                return outcome

        return outcome

    # ─── Autorización de objetivo público ────────────────────
    def authorize_public_target(
        self, instruction: str, generation: GenerationOutcome
    ) -> GenerationOutcome:
        """Re-evalúa el último comando autorizando objetivos públicos.

        Se invoca cuando el usuario ha confirmado expresamente que quiere
        escanear una IP pública. Crea un validador efímero con
        ``allow_public_targets=True`` y reanaliza el último comando.
        """
        if not generation.attempts:
            return generation
        last_attempt = generation.attempts[-1]

        # Validador efímero permitiendo públicas.
        relaxed = SecurityConfig(
            extra_allowed_flags=self._config.extra_allowed_flags,
            extra_allowed_networks=self._config.extra_allowed_networks,
            allow_public_targets=True,
            extra_allowed_nse_categories=self._config.extra_allowed_nse_categories,
            rate_limit_seconds=self._config.rate_limit_seconds,
            max_regeneration_attempts=self._config.max_regeneration_attempts,
        )
        permissive_validator = CommandValidator(relaxed)
        new_validation = permissive_validator.validate(last_attempt.raw_command)

        # Reemplazamos el último intento por la versión revalidada.
        generation.attempts[-1] = GenerationAttempt(
            raw_command=last_attempt.raw_command,
            validation=new_validation,
            rejection_reason=(
                new_validation.message if not new_validation.is_valid else ""
            ),
        )
        generation.validation = new_validation
        generation.public_target_pending = False
        return generation

    # ─── Ejecución ───────────────────────────────────────────
    def execute(self, validation: ValidationResult) -> ExecutionResult:
        """Ejecuta un comando previamente validado, aplicando rate limiting."""
        if not validation.is_valid or validation.argv is None:
            raise ValueError("execute() requiere una validación exitosa.")

        self._enforce_rate_limit()
        result = self._executor.execute(validation.argv)
        self._last_scan_time = time.monotonic()
        return result

    # ─── Interpretación ──────────────────────────────────────
    def interpret(
        self,
        instruction: str,
        execution: ExecutionResult,
    ) -> tuple[Interpretation | None, str]:
        """Genera una interpretación de la salida del escaneo.

        Sólo se invoca tras una ejecución exitosa (incluyendo casos
        parciales como interrupción o timeout en los que sí hay salida
        bruta utilizable).

        Args:
            instruction: Instrucción original del usuario, como contexto.
            execution: Resultado de la ejecución de Nmap.

        Returns:
            Tupla (interpretation, error_message). Si la llamada al LLM
            falla, interpretation es None y error_message describe el
            fallo. Si tiene éxito, error_message es vacía.
        """
        # Si no hay salida que interpretar, no llamamos al LLM.
        if not execution.stdout.strip():
            return (None, "El escaneo no produjo salida que interpretar.")

        try:
            interpretation = self._llm.interpret_results(
                user_instruction=instruction,
                command=execution.command,
                nmap_output=execution.stdout,
            )
        except OllamaGenerationError as e:
            return (None, str(e))

        return (interpretation, "")

    def _enforce_rate_limit(self) -> None:
        """Espera hasta que haya transcurrido el intervalo mínimo (RS-08)."""
        if self._config.rate_limit_seconds <= 0:
            return
        elapsed = time.monotonic() - self._last_scan_time
        wait = self._config.rate_limit_seconds - elapsed
        if wait > 0:
            time.sleep(wait)

    # ─── Atajo para tests y uso no interactivo ───────────────
    def run_scan(
        self,
        instruction: str,
        confirm: "callable[[ValidationResult], bool]",
        confirm_public: "callable[[ValidationResult], bool] | None" = None,
    ) -> ScanRecord:
        """Ejecuta el ciclo completo de un escaneo.

        Args:
            instruction: Instrucción del usuario.
            confirm: Callback para confirmar la ejecución del comando válido.
            confirm_public: Callback para autorizar objetivos públicos. Si
                es None, los objetivos públicos no se autorizan.

        Returns:
            ScanRecord con el resultado del flujo.
        """
        generation = self.generate(instruction)

        if generation.error_message:
            return ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.GENERATION_FAILED,
                generation=generation,
                error_message=generation.error_message,
            )

        # Manejo de IP pública pendiente
        if generation.public_target_pending:
            if confirm_public is None or generation.validation is None:
                return ScanRecord(
                    instruction=instruction,
                    outcome=ScanOutcome.REJECTED_BY_VALIDATOR,
                    generation=generation,
                )
            if confirm_public(generation.validation):
                generation = self.authorize_public_target(instruction, generation)
            else:
                return ScanRecord(
                    instruction=instruction,
                    outcome=ScanOutcome.REJECTED_BY_USER,
                    generation=generation,
                )

        validation = generation.validation
        if validation is None or not validation.is_valid:
            outcome = (
                ScanOutcome.REGENERATION_EXHAUSTED
                if len(generation.attempts) > 1
                else ScanOutcome.REJECTED_BY_VALIDATOR
            )
            return ScanRecord(
                instruction=instruction,
                outcome=outcome,
                generation=generation,
            )

        if not confirm(validation):
            return ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.REJECTED_BY_USER,
                generation=generation,
            )

        execution = self.execute(validation)
        interpretation, interp_error = self.interpret(instruction, execution)
        return ScanRecord(
            instruction=instruction,
            outcome=ScanOutcome.EXECUTED,
            generation=generation,
            execution=execution,
            interpretation=interpretation,
            interpretation_error=interp_error,
        )
