"""Interfaz de línea de comandos interactiva.

Estructurada en fases visualmente distinguibles:

1. Generación + re-generaciones del comando (LLM, lento en CPU).
2. Confirmación con presentación del nivel de riesgo y privilegios.
3. Eventual confirmación adicional para objetivos públicos.
4. Ejecución del escaneo.
5. Presentación del resultado.
"""

from __future__ import annotations

try:
    import readline  # noqa: F401
except ImportError:  # pragma: no cover
    pass

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax

from nmap_assistant.executor import ExecutionResult
from nmap_assistant.llm import Interpretation, Severity
from nmap_assistant.orchestrator import GenerationOutcome, Orchestrator
from nmap_assistant.validator import RiskLevel, ValidationResult


class InteractiveCLI:
    """Bucle interactivo del asistente."""

    def __init__(self, orchestrator: Orchestrator, console: Console) -> None:
        self._orchestrator = orchestrator
        self._console = console

    # ─── Entrada principal ───────────────────────────────────
    def run(self) -> None:
        self._print_welcome()
        while True:
            try:
                instruction = Prompt.ask(
                    "\n[bold cyan]nmap-assistant[/bold cyan]",
                    default="",
                    show_default=False,
                )
            except (KeyboardInterrupt, EOFError):
                self._console.print("\n[dim]Sesión finalizada.[/dim]")
                return

            instruction = instruction.strip()
            if not instruction:
                continue
            if instruction.lower() in {"exit", "quit", "salir"}:
                self._console.print("[dim]Sesión finalizada.[/dim]")
                return

            self._handle_instruction(instruction)

    # ─── Manejo de una instrucción ───────────────────────────
    def _handle_instruction(self, instruction: str) -> None:
        # ── Fase 1: generación + re-generaciones ──
        self._console.print(
            "\n[dim]Generando comando con el LLM "
            "(la inferencia en CPU puede tardar 30-90 s)...[/dim]"
        )
        with self._console.status(
            "[cyan]Esperando al modelo...[/cyan]", spinner="dots"
        ):
            generation = self._orchestrator.generate(instruction)

        # ── Mostrar trazas de re-generación si hubo varias ──
        if len(generation.attempts) > 1:
            self._show_regeneration_trace(generation)

        # ── Errores de generación ──
        if generation.error_message:
            self._console.print(
                f"[bold red]✗ No se pudo generar el comando:[/bold red] "
                f"{generation.error_message}"
            )
            return

        # ── IP pública pendiente de autorización ──
        if generation.public_target_pending:
            if not self._authorize_public_target(generation):
                self._console.print(
                    "[dim]Ejecución cancelada: objetivo público no autorizado.[/dim]"
                )
                return
            generation = self._orchestrator.authorize_public_target(
                instruction, generation
            )

        validation = generation.validation
        if validation is None or not validation.is_valid:
            reason = generation.attempts[-1].rejection_reason if generation.attempts else ""
            self._present_validation_failure(generation, reason)
            return

        # ── Fase 2: confirmación ──
        if not self._confirm_execution(validation):
            self._console.print("[dim]Ejecución cancelada por el usuario.[/dim]")
            return

        # ── Fase 3: ejecución ──
        self._console.print(
            "\n[dim]Ejecutando escaneo con Nmap "
            "(puede tardar según el tipo de escaneo y la red)...[/dim]"
        )
        with self._console.status(
            "[cyan]Escaneando...[/cyan]", spinner="dots"
        ):
            execution = self._orchestrator.execute(validation)

        self._present_execution(execution)

        # ── Fase 4: interpretación (sólo si hay salida útil) ──
        if execution.stdout.strip():
            self._console.print(
                "\n[dim]Interpretando los resultados con el LLM...[/dim]"
            )
            with self._console.status(
                "[cyan]Generando resumen e indicaciones...[/cyan]",
                spinner="dots",
            ):
                interpretation, interp_error = self._orchestrator.interpret(
                    instruction, execution
                )
            if interpretation is not None:
                self._present_interpretation(interpretation)
            elif interp_error:
                self._console.print(
                    f"[dim yellow]No se pudo generar interpretación: "
                    f"{interp_error}[/dim yellow]"
                )

    # ─── Mostrar trazas del ciclo de re-generación ───────────
    def _show_regeneration_trace(self, generation: GenerationOutcome) -> None:
        """Imprime un resumen de los reintentos para que el usuario lo vea."""
        lines = []
        for i, attempt in enumerate(generation.attempts[:-1], start=1):
            lines.append(
                f"[dim]Intento {i}:[/dim] "
                f"[yellow]{attempt.raw_command or '(vacío)'}[/yellow]\n"
                f"   [red]→ rechazado:[/red] {attempt.rejection_reason}"
            )
        last = generation.attempts[-1]
        if last.validation.is_valid:
            lines.append(
                f"[dim]Intento {len(generation.attempts)}:[/dim] "
                f"[green]{last.raw_command}[/green] [green]→ aceptado[/green]"
            )

        self._console.print(
            Panel(
                "\n".join(lines),
                title="[bold]Ciclo de re-generación[/bold]",
                border_style="dim",
            )
        )

    # ─── Confirmación del comando ────────────────────────────
    def _confirm_execution(self, validation: ValidationResult) -> bool:
        self._console.print()
        self._console.print(
            Panel(
                Syntax(validation.command, "bash", theme="ansi_dark", line_numbers=False),
                title="[bold]Comando generado[/bold]",
                border_style="green",
            )
        )

        # Información del nivel de riesgo y privilegios
        risk_color = {
            RiskLevel.LOW: "green",
            RiskLevel.MEDIUM: "yellow",
            RiskLevel.HIGH: "red",
        }[validation.risk_level]
        risk_label = {
            RiskLevel.LOW: "BAJO",
            RiskLevel.MEDIUM: "MEDIO",
            RiskLevel.HIGH: "ALTO",
        }[validation.risk_level]

        details = [f"[bold {risk_color}]Riesgo: {risk_label}[/bold {risk_color}]"]
        if validation.risk_factors:
            for factor in validation.risk_factors:
                details.append(f"  · {factor}")
        if validation.requires_root:
            details.append(
                "[bold yellow]⚠ Este comando requiere privilegios de "
                "superusuario.[/bold yellow]"
            )

        self._console.print("\n".join(details))
        self._console.print()
        return Confirm.ask("¿Ejecutar este comando?", default=False)

    # ─── Autorización de objetivo público ────────────────────
    def _authorize_public_target(self, generation: GenerationOutcome) -> bool:
        """Pide doble confirmación para objetivos públicos."""
        last = generation.attempts[-1]
        self._console.print()
        self._console.print(
            Panel(
                f"[yellow]Comando generado:[/yellow] [white]{last.raw_command}[/white]\n\n"
                f"[bold red]⚠ ATENCIÓN:[/bold red] el comando intenta escanear "
                f"una dirección [bold]pública[/bold].\n\n"
                f"El escaneo de redes públicas sin autorización del propietario "
                f"puede [bold]constituir una infracción legal[/bold] en muchas "
                f"jurisdicciones. Asegúrate de tener autorización explícita "
                f"antes de proceder.",
                title="[bold red]Objetivo público detectado[/bold red]",
                border_style="red",
            )
        )
        return Confirm.ask(
            "[bold]¿Tienes autorización y deseas continuar?[/bold]",
            default=False,
        )

    # ─── Presentación de validación fallida ──────────────────
    def _present_validation_failure(
        self, generation: GenerationOutcome, reason: str
    ) -> None:
        last_command = (
            generation.attempts[-1].raw_command if generation.attempts else ""
        )
        n_attempts = len(generation.attempts)
        if n_attempts == 1:
            title = "[bold yellow]Comando rechazado por el validador[/bold yellow]"
        else:
            # 1 intento inicial + (n-1) re-generaciones.
            n_regens = n_attempts - 1
            title = (
                f"[bold yellow]Re-generación agotada "
                f"(1 intento inicial + {n_regens} re-generaciones)"
                f"[/bold yellow]"
            )
        self._console.print(
            Panel(
                f"[yellow]Última salida del modelo:[/yellow] [dim]{last_command}[/dim]\n\n"
                f"[red]Motivo del rechazo:[/red] {reason}",
                title=title,
                border_style="yellow",
            )
        )

    # ─── Presentación del resultado de ejecución ─────────────
    def _present_execution(self, execution: ExecutionResult) -> None:
        if execution.was_interrupted:
            title = "[bold yellow]Escaneo interrumpido[/bold yellow]"
            border = "yellow"
        elif execution.timed_out:
            title = "[bold yellow]Escaneo agotó el tiempo[/bold yellow]"
            border = "yellow"
        elif execution.succeeded:
            title = "[bold green]Resultado del escaneo[/bold green]"
            border = "green"
        else:
            title = "[bold red]El escaneo terminó con errores[/bold red]"
            border = "red"

        body = execution.stdout or "[dim]Sin salida estándar.[/dim]"
        if execution.stderr:
            body += f"\n\n[dim]stderr:[/dim] {execution.stderr}"

        self._console.print(Panel(body, title=title, border_style=border))

    # ─── Presentación de la interpretación (RF-05, RF-06) ────
    def _present_interpretation(self, interpretation: Interpretation) -> None:
        """Muestra el resumen, hallazgos y sugerencias del escaneo."""
        # ── Resumen ──
        if interpretation.is_fallback:
            self._console.print(
                Panel(
                    f"[yellow]No se pudo procesar la respuesta del modelo "
                    f"como JSON estructurado. Texto bruto:[/yellow]\n\n"
                    f"{interpretation.summary}",
                    title="[bold yellow]Resumen (formato no estructurado)[/bold yellow]",
                    border_style="yellow",
                )
            )
            return

        sections: list[str] = [interpretation.summary]

        # ── Hallazgos ──
        if interpretation.findings:
            sections.append("\n[bold]Hallazgos:[/bold]")
            for finding in interpretation.findings:
                color = self._severity_color(finding.severity)
                label = self._severity_label(finding.severity)
                line = (
                    f"  [{color}]●[/{color}] [bold]{finding.what}[/bold] "
                    f"[{color}]({label})[/{color}]"
                )
                if finding.why_matters:
                    line += f"\n     [dim]{finding.why_matters}[/dim]"
                sections.append(line)

        # ── Sugerencias ──
        if interpretation.suggestions:
            sections.append("\n[bold]Sugerencias:[/bold]")
            for sug in interpretation.suggestions:
                sections.append(f"  → {sug}")

        self._console.print(
            Panel(
                "\n".join(sections),
                title="[bold cyan]Interpretación[/bold cyan]",
                border_style="cyan",
            )
        )

    @staticmethod
    def _severity_color(severity: Severity) -> str:
        return {
            Severity.INFO: "blue",
            Severity.LOW: "green",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
        }[severity]

    @staticmethod
    def _severity_label(severity: Severity) -> str:
        return {
            Severity.INFO: "info",
            Severity.LOW: "bajo",
            Severity.MEDIUM: "medio",
            Severity.HIGH: "alto",
        }[severity]

    # ─── Bienvenida ──────────────────────────────────────────
    def _print_welcome(self) -> None:
        self._console.print(
            Panel.fit(
                "[bold cyan]nmap-llm-assistant[/bold cyan]\n"
                "[dim]Asistente Nmap basado en LLMs locales[/dim]\n\n"
                "Introduce una instrucción en lenguaje natural describiendo\n"
                "el escaneo que quieres realizar. Escribe [bold]exit[/bold] para salir.",
                border_style="cyan",
            )
        )
