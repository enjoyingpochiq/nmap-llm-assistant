"""Orquestador del flujo de operación.

En la iteración 2 implementa el ciclo básico de CU-01:
instrucción → generación → validación → confirmación → ejecución.

Pendiente para iteraciones posteriores:
- Ciclo de re-generación con retroalimentación al LLM (iteración 3).
- Interpretación de resultados y sugerencias (iteración 4).
- Historial y contexto conversacional (iteración 5).
- Rate limiting, aviso legal, modo dry-run (iteración 6).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from nmap_assistant.executor import ExecutionResult, NmapExecutor
from nmap_assistant.llm import OllamaClient, OllamaGenerationError
from nmap_assistant.validator import CommandValidator, ValidationResult


class ScanOutcome(str, Enum):
    """Resultado posible del flujo de un escaneo."""

    EXECUTED = "executed"
    REJECTED_BY_VALIDATOR = "rejected_by_validator"
    REJECTED_BY_USER = "rejected_by_user"
    GENERATION_FAILED = "generation_failed"


@dataclass
class ScanRecord:
    """Registro completo de un intento de escaneo.

    Reúne toda la información que necesitará el gestor de historial cuando
    se implemente en la iteración 5.
    """

    instruction: str
    outcome: ScanOutcome
    generated_command: str = ""
    validation: ValidationResult | None = None
    execution: ExecutionResult | None = None
    error_message: str = ""
    metadata: dict[str, str] = field(default_factory=dict)


# ─── Callback para la confirmación del usuario ────────────────
# Se inyecta como dependencia para mantener el orquestador desacoplado de la
# CLI y facilitar los tests unitarios.
ConfirmationCallback = "callable[[ValidationResult], bool]"


class Orchestrator:
    """Coordina el flujo de un escaneo completo.

    Args:
        llm_client: Cliente del módulo LLM.
        validator: Validador de comandos.
        executor: Ejecutor Nmap.
    """

    def __init__(
        self,
        llm_client: OllamaClient,
        validator: CommandValidator,
        executor: NmapExecutor,
    ) -> None:
        self._llm = llm_client
        self._validator = validator
        self._executor = executor

    def generate(self, instruction: str) -> tuple[str, ValidationResult | None, str]:
        """Genera y valida un comando a partir de una instrucción.

        Args:
            instruction: Instrucción del usuario.

        Returns:
            Tupla (raw_command, validation, error_message). Si la generación
            falla, raw_command está vacío, validation es None y error_message
            describe el fallo. Si supera la generación, validation contiene
            el veredicto del validador.
        """
        try:
            raw_command = self._llm.generate_command(instruction)
        except OllamaGenerationError as e:
            return ("", None, str(e))

        validation = self._validator.validate(raw_command)
        return (raw_command, validation, "")

    def execute(self, validation: ValidationResult) -> ExecutionResult:
        """Ejecuta un comando previamente validado.

        Args:
            validation: Resultado de la validación. Debe ser válido.

        Returns:
            ExecutionResult con la salida del escaneo.
        """
        if not validation.is_valid or validation.argv is None:
            raise ValueError("execute() requiere una validación exitosa.")
        return self._executor.execute(validation.argv)

    def run_scan(
        self,
        instruction: str,
        confirm: "callable[[ValidationResult], bool]",
    ) -> ScanRecord:
        """Ejecuta el ciclo completo de un escaneo (atajo).

        Útil para tests y para usos no interactivos. La CLI interactiva usa
        ``generate`` y ``execute`` por separado para poder mostrar mensajes
        de progreso adecuados a cada fase.

        Args:
            instruction: Instrucción del usuario en lenguaje natural.
            confirm: Callback que recibe el resultado de la validación y
                devuelve True si el usuario confirma la ejecución.

        Returns:
            ScanRecord con el resultado del flujo.
        """
        raw_command, validation, error = self.generate(instruction)

        if validation is None:
            return ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.GENERATION_FAILED,
                error_message=error,
            )

        if not validation.is_valid:
            return ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.REJECTED_BY_VALIDATOR,
                generated_command=raw_command,
                validation=validation,
                error_message=validation.message,
            )

        if not confirm(validation):
            return ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.REJECTED_BY_USER,
                generated_command=raw_command,
                validation=validation,
            )

        execution = self.execute(validation)
        return ScanRecord(
            instruction=instruction,
            outcome=ScanOutcome.EXECUTED,
            generated_command=raw_command,
            validation=validation,
            execution=execution,
        )
