"""Orquestador del flujo de operación.

Coordina los componentes del sistema y aplica las políticas transversales:

- Ciclo de re-generación cuando el validador rechaza un comando (RF-02).
- Rate limiting entre escaneos consecutivos (RS-08).
- Manejo del caso especial de IPs públicas (RS-03), que pueden autorizarse
  bajo demanda.
- Interpretación de resultados tras ejecución exitosa (RF-05, RF-06).
- Historial de sesión y contexto conversacional (RF-07, RF-10).
- Log estructurado de auditoría (RS-04).
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable

from nmap_assistant.cache import CacheHit, CommandCache
from nmap_assistant.config import SecurityConfig
from nmap_assistant.executor import (
    ExecutionResult,
    NmapExecutor,
    parse_nmap_output,
)
from nmap_assistant.feedback import (
    CorrectionExample,
    FeedbackStore,
    build_fewshot_block,
)
from nmap_assistant.history import (
    EntryStatus,
    HistoryEntry,
    JsonlAuditLog,
    SessionHistory,
)
from nmap_assistant.llm import (
    ContextBuilder,
    Explanation,
    Interpretation,
    OllamaClient,
    OllamaGenerationError,
)
from nmap_assistant.rag import SemanticIndex, build_semantic_fewshot_block
from nmap_assistant.telemetry import get_collector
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
        cache_hit: True si el comando se devolvió desde la caché sin
            invocar al LLM. La validación se aplica igualmente.
    """

    validation: ValidationResult | None = None
    attempts: list[GenerationAttempt] = field(default_factory=list)
    error_message: str = ""
    public_target_pending: bool = False
    cache_hit: bool = False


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
        audit_log: Log de auditoría opcional. Si None, no se persiste en
            disco (sólo se mantiene en memoria).
        context_builder: Constructor del contexto conversacional. Si None,
            se usa uno con valores por defecto.
        command_cache: Caché exacta de generaciones. Si None y
            ``config.cache_enabled`` es True, se crea una en memoria. Si
            ``config.cache_enabled`` es False, se ignora.
        feedback_store: Almacén de correcciones para few-shot dinámico.
            Si None y ``config.feedback_enabled`` es True, se crea uno en
            memoria.
    """

    def __init__(
        self,
        llm_client: OllamaClient,
        validator: CommandValidator,
        executor: NmapExecutor,
        config: SecurityConfig,
        audit_log: JsonlAuditLog | None = None,
        context_builder: ContextBuilder | None = None,
        command_cache: CommandCache | None = None,
        feedback_store: FeedbackStore | None = None,
        semantic_index: SemanticIndex | None = None,
    ) -> None:
        self._llm = llm_client
        self._validator = validator
        self._executor = executor
        self._config = config
        self._audit_log = audit_log
        self._context_builder = context_builder or ContextBuilder()
        self._history = SessionHistory()
        self._last_scan_time: float = 0.0

        # Caché y feedback son opcionales y dependen de la configuración.
        # Importante: usar 'is None' en lugar de 'or' porque tanto
        # CommandCache como FeedbackStore evalúan a "falsy" cuando están
        # vacíos (por su __len__), lo que provocaría que se ignorase la
        # instancia pasada por el llamante.
        if config.cache_enabled:
            self._command_cache = (
                command_cache if command_cache is not None else CommandCache()
            )
        else:
            self._command_cache = None
        if config.feedback_enabled:
            self._feedback_store = (
                feedback_store if feedback_store is not None else FeedbackStore()
            )
        else:
            self._feedback_store = None

        # Índice semántico para RAG. Sólo tiene efecto si el perfil es
        # GPU y el RAG está habilitado en la configuración. Se inyecta
        # desde fuera porque su construcción requiere un cliente de
        # embeddings, que sólo se justifica en GPU.
        self._semantic_index = semantic_index if config.rag_active else None

        # Última instrucción procesada por la CLI (para el feedback
        # implícito vía :feedback bad cuando no se aporta el comando
        # correcto inmediatamente).
        self._last_instruction: str = ""
        self._last_generated_command: str = ""

    # ─── Acceso al historial ─────────────────────────────────
    @property
    def history(self) -> SessionHistory:
        """Historial de la sesión actual."""
        return self._history

    @property
    def context_builder(self) -> ContextBuilder:
        """Constructor de contexto utilizado para los prompts."""
        return self._context_builder

    def clear_history(self) -> None:
        """Vacía el historial en memoria. No afecta al log de auditoría."""
        self._history.clear()

    # ─── Caché y feedback (acceso desde la CLI) ──────────────
    @property
    def command_cache(self) -> CommandCache | None:
        """Caché de generaciones, o None si está deshabilitada."""
        return self._command_cache

    @property
    def feedback_store(self) -> FeedbackStore | None:
        """Almacén de feedback, o None si está deshabilitado."""
        return self._feedback_store

    @property
    def semantic_index(self) -> SemanticIndex | None:
        """Índice semántico (RAG), o None si está deshabilitado.

        Sólo está activo en perfil ``gpu_accelerated`` con RAG
        habilitado en la configuración.
        """
        return self._semantic_index

    def reindex_feedback(self) -> int:
        """Reindexa todas las correcciones del feedback en el índice
        semántico. Útil cuando se activa el RAG en una sesión que ya
        acumulaba correcciones, o al cambiar el modelo de embeddings.

        Returns:
            Número de correcciones indexadas con éxito. 0 si el RAG no
            está activo.
        """
        if self._semantic_index is None or self._feedback_store is None:
            return 0
        # Indexamos todas las correcciones disponibles (sin tope), no
        # sólo las recientes: en RAG nos interesa máxima cobertura.
        examples = self._feedback_store.latest_examples(
            limit=10**9  # efectivamente "todas"
        )
        self._semantic_index.clear()
        return self._semantic_index.index_batch(examples)

    def record_correction(self, instruction: str, command: str) -> bool:
        """Registra una corrección del usuario para una instrucción.

        Returns:
            True si se registró, False si el feedback está deshabilitado.
        """
        if self._feedback_store is None:
            return False
        self._feedback_store.add_correction(instruction, command)
        # Si hay caché activa, la corrección sobrescribe la entrada
        # cacheada (si la hubiere) para que la próxima vez se devuelva
        # el comando correcto en lugar del incorrecto.
        if self._command_cache is not None:
            self._command_cache.store(instruction, command)
        # Si el índice semántico está activo, indexamos también el
        # nuevo ejemplo para que esté disponible en consultas futuras.
        if self._semantic_index is not None:
            examples = self._feedback_store.latest_examples(limit=1)
            if examples:
                self._semantic_index.index(examples[0])
        return True

    def record_bad_feedback(self) -> bool:
        """Marca el último comando generado como incorrecto sin aportar
        corrección. Invalida la entrada cacheada correspondiente.

        Returns:
            True si se registró señal negativa, False si feedback off.
        """
        if self._feedback_store is None:
            return False
        self._feedback_store.mark_bad()
        # Invalidamos la entrada cacheada del último comando para que no
        # se devuelva en futuras consultas (al usuario no le gustó).
        if (
            self._command_cache is not None
            and self._last_instruction
        ):
            self._command_cache.invalidate(self._last_instruction)
        return True

    # ─── Configuración en runtime (CU-06) ────────────────────
    @property
    def config(self) -> SecurityConfig:
        """Configuración de seguridad actual."""
        return self._config

    def update_config(self, new_config: SecurityConfig) -> None:
        """Aplica una nueva configuración de seguridad en runtime.

        Reconstruye el validador con la nueva config para que las
        comprobaciones tengan en cuenta los cambios. El historial y el
        contexto conversacional no se ven afectados.
        """
        self._config = new_config
        self._validator = CommandValidator(new_config)

    # ─── Generación con ciclo de re-generación ───────────────
    def generate(self, instruction: str) -> GenerationOutcome:
        """Genera un comando Nmap, reintentando ante rechazos del validador.

        Flujo:
        1. Consulta a la caché exacta. Si hay impacto y el comando
           cacheado pasa el validador con la configuración actual, se
           devuelve directamente sin invocar al LLM.
        2. Si no hay impacto, se construye el contexto (historial
           conversacional + ejemplos few-shot del feedback del usuario)
           y se llama al LLM.
        3. Si el comando es válido, se almacena en la caché para
           futuras llamadas.
        4. Si el validador rechaza, se entra en el ciclo de re-generación
           (RF-02) hasta agotar intentos.

        Implementa RF-02, RF-10 y el sistema de caché de Iteración 8.
        """
        outcome = GenerationOutcome()

        # Recordamos la última instrucción para que el feedback "bad"
        # sepa a qué comando invalidar.
        self._last_instruction = instruction
        get_collector().record_instruction()

        # ── (1) Consulta a la caché ──
        if self._command_cache is not None:
            hit = self._command_cache.lookup(instruction)
            if hit is not None:
                validation = self._validator.validate(hit.command)
                outcome.attempts.append(
                    GenerationAttempt(
                        raw_command=hit.command,
                        validation=validation,
                        rejection_reason=(
                            validation.message if not validation.is_valid else ""
                        ),
                    )
                )
                outcome.validation = validation
                if validation.is_valid:
                    outcome.cache_hit = True
                    self._last_generated_command = hit.command
                    get_collector().record_cache_hit()
                    get_collector().record_generation_accepted()
                    return outcome
                # Si la entrada cacheada ya no pasa la validación,
                # la invalidamos y continuamos con el LLM.
                self._command_cache.invalidate(instruction)

        # ── (2) Construcción del contexto (historial + feedback) ──
        context = self._build_augmented_context(instruction)

        # ── Primer intento de generación ──
        try:
            raw = self._llm.generate_command(instruction, context=context)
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
            self._store_successful_generation(instruction, raw)
            self._last_generated_command = raw
            get_collector().record_generation_accepted()
            return outcome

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
                    context=context,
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
                self._store_successful_generation(instruction, raw)
                self._last_generated_command = raw
                get_collector().record_generation_accepted()
                return outcome
            if validation.reason == RejectionReason.PUBLIC_TARGET:
                outcome.public_target_pending = True
                return outcome

        # Si llegamos aquí, el ciclo de re-generación se ha agotado
        # sin obtener un comando válido. Cuenta como rechazo agregado.
        get_collector().record_generation_rejected()
        return outcome

    def _example_permitted(self, example: CorrectionExample) -> bool:
        """True si los requisitos del ejemplo están permitidos por la
        configuración activa (flags y categorías NSE).

        Permite mantener en el corpus ejemplos avanzados (tier
        "extended") pero inyectarlos como few-shot solo cuando el
        operador ha habilitado lo que necesitan.
        """
        cfg = self._config
        return (
            all(f in cfg.allowed_flags for f in example.requires_flags)
            and all(c in cfg.allowed_nse_categories for c in example.requires_nse)
        )

    def _build_augmented_context(self, instruction: str = "") -> str:
        """Construye el contexto del LLM combinando feedback e historial.

        Estrategia:
        - Si el índice semántico (RAG) está activo y la instrucción se
          proporciona, los ejemplos few-shot se eligen por similitud
          semántica respecto a la instrucción actual.
        - Si no, se cae al modo Fase 1 (los N más recientes).
        - El bloque de feedback se antepone al de conversación, ya que
          las correcciones marcan preferencias persistentes y deberían
          pesar más que turnos puntuales anteriores.
        """
        parts: list[str] = []

        # Bloque de ejemplos few-shot
        if self._semantic_index is not None and instruction:
            # Filtrado config-aware: solo se inyectan ejemplos cuyos
            # requisitos (flags/categorías NSE) están permitidos por la
            # configuración activa, para no enseñar al modelo a emitir
            # opciones que el validador bloquearía.
            hits = self._semantic_index.query(
                instruction, keep=self._example_permitted
            )
            get_collector().record_rag_query(useful=bool(hits))
            block = build_semantic_fewshot_block(hits)
            if block:
                parts.append(block)
        elif self._feedback_store is not None:
            examples = self._feedback_store.latest_examples()
            block = build_fewshot_block(examples)
            if block:
                parts.append(block)

        # Bloque de historial conversacional
        conv_block = self._context_builder.build(self._history)
        if conv_block:
            parts.append(conv_block)

        return "\n\n".join(parts)

    def _store_successful_generation(
        self, instruction: str, command: str
    ) -> None:
        """Registra una generación exitosa.

        - Almacena en la caché exacta para que llamadas idénticas
          futuras eviten la inferencia del LLM.
        - Si el RAG está activo, indexa también el par
          (instrucción, comando) como ejemplo. Esto permite que
          instrucciones **semánticamente similares** futuras se
          beneficien del comando aprendido aquí, sin requerir
          corrección explícita del usuario.

        La indexación en RAG sobre comandos aceptados (no sólo sobre
        correcciones) hace que el sistema se vaya enriqueciendo solo
        a medida que el usuario lo usa, lo cual es deseable en una
        herramienta interactiva donde la mayoría de comandos
        generados son aceptables sin corrección.

        La indexación es best-effort: si el servidor de embeddings
        no responde o el índice falla, se registra warning pero no
        se interrumpe la operación normal.
        """
        if self._command_cache is not None:
            self._command_cache.store(instruction, command)
        if self._semantic_index is not None:
            from nmap_assistant.feedback import CorrectionExample
            from datetime import datetime, timezone
            example = CorrectionExample(
                instruction=instruction.strip(),
                command=command.strip(),
                timestamp=datetime.now(timezone.utc),
            )
            self._semantic_index.index(example)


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
        # Telemetría: registramos si la ejecución completó correctamente.
        # ``return_code == 0`` es el criterio estándar; consideramos
        # también que el escaneo es OK si Nmap arrojó alguna salida útil
        # aunque el return code no sea cero (puede ocurrir con timeouts
        # o avisos), pero por sencillez y trazabilidad mantenemos el
        # criterio simple.
        get_collector().record_nmap_execution(success=(result.return_code == 0))
        return result

    # ─── Interpretación ──────────────────────────────────────
    def interpret(
        self,
        instruction: str,
        execution: ExecutionResult,
        on_token: "Callable[[str], None] | None" = None,
    ) -> tuple[Interpretation | None, str]:
        """Genera una interpretación de la salida del escaneo.

        Sólo se invoca tras una ejecución exitosa (incluyendo casos
        parciales como interrupción o timeout en los que sí hay salida
        bruta utilizable).

        Args:
            instruction: Instrucción original del usuario, como contexto.
            execution: Resultado de la ejecución de Nmap.
            on_token: Callback opcional para streaming. Si se pasa, la
                CLI recibe chunks de texto conforme el modelo los emite,
                lo que permite mostrar la interpretación progresivamente.
                Si es None, se usa modo no-streaming.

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
                on_token=on_token,
            )
        except OllamaGenerationError as e:
            return (None, str(e))

        return (interpretation, "")

    # ─── Modo dry-run (CU-03) ────────────────────────────────
    def explain(self, command: str) -> tuple[Explanation | None, str]:
        """Genera una explicación didáctica de un comando sin ejecutarlo.

        Args:
            command: Comando Nmap ya validado.

        Returns:
            Tupla (explanation, error_message). Si la llamada al LLM falla,
            explanation es None y error_message describe el fallo.
        """
        try:
            explanation = self._llm.explain_command(command)
        except OllamaGenerationError as e:
            return (None, str(e))
        return (explanation, "")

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
        confirm: callable[[ValidationResult], bool],
        confirm_public: callable[[ValidationResult], bool] | None = None,
    ) -> ScanRecord:
        """Ejecuta el ciclo completo de un escaneo y registra el resultado."""
        record = self._run_scan_inner(instruction, confirm, confirm_public)
        self._record_history(record)
        return record

    def record_history(self, record: ScanRecord) -> None:
        """Registra el resultado de un escaneo en el historial.

        Pensado para que la CLI lo invoque al final de cada turno cuando
        no usa ``run_scan`` y opera fase a fase.
        """
        self._record_history(record)

    def _record_history(self, record: ScanRecord) -> None:
        """Convierte un ScanRecord en HistoryEntry y lo registra."""
        status_map = {
            ScanOutcome.EXECUTED: EntryStatus.EXECUTED,
            ScanOutcome.REJECTED_BY_VALIDATOR: EntryStatus.REJECTED_BY_VALIDATOR,
            ScanOutcome.REJECTED_BY_USER: EntryStatus.REJECTED_BY_USER,
            ScanOutcome.GENERATION_FAILED: EntryStatus.GENERATION_FAILED,
            ScanOutcome.REGENERATION_EXHAUSTED: EntryStatus.REGENERATION_EXHAUSTED,
            ScanOutcome.RATE_LIMITED: EntryStatus.GENERATION_FAILED,
        }
        last_command = ""
        rejection_reason = ""
        if record.generation.attempts:
            last_attempt = record.generation.attempts[-1]
            last_command = last_attempt.raw_command
            rejection_reason = last_attempt.rejection_reason

        nmap_output = record.execution.stdout if record.execution else ""
        summary = (
            record.interpretation.summary if record.interpretation else ""
        )

        # ── Parseo de la salida para enriquecer el contexto ──
        # Sólo tiene sentido para escaneos ejecutados con salida útil.
        discovered: list[dict] = []
        script_output = ""
        if record.execution and record.execution.stdout.strip():
            parsed = parse_nmap_output(record.execution.stdout)
            for host in parsed.hosts:
                discovered.append(
                    {
                        "address": host.address,
                        "hostname": host.hostname,
                        "ports": [
                            {
                                "number": p.number,
                                "protocol": p.protocol,
                                "state": p.state,
                                "service": p.service,
                                "version": p.version,
                            }
                            for p in host.ports
                        ],
                    }
                )
            script_output = parsed.host_script_output

        entry = HistoryEntry.now(
            instruction=record.instruction,
            status=status_map.get(record.outcome, EntryStatus.GENERATION_FAILED),
            command=last_command,
            nmap_output=nmap_output,
            summary=summary,
            rejection_reason=rejection_reason,
            discovered=discovered,
            script_output=script_output,
        )
        self._history.add(entry)
        if self._audit_log is not None:
            self._audit_log.append(entry)

    def _run_scan_inner(
        self,
        instruction: str,
        confirm: callable[[ValidationResult], bool],
        confirm_public: callable[[ValidationResult], bool] | None = None,
    ) -> ScanRecord:
        """Lógica del flujo principal, sin registro de historial."""
        generation = self.generate(instruction)

        if generation.error_message:
            return ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.GENERATION_FAILED,
                generation=generation,
                error_message=generation.error_message,
            )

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
