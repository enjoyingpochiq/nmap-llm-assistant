"""Interfaz de línea de comandos interactiva.

Estructurada en fases visualmente distinguibles para que el usuario sepa en
todo momento qué está haciendo el sistema:

1. Generación del comando (LLM, lento en CPU).
2. Validación (instantánea).
3. Confirmación.
4. Ejecución del escaneo (variable según el tipo de escaneo y la red).
5. Presentación del resultado.
"""

from __future__ import annotations

# Import readline para que input() procese correctamente Backspace,
# flechas de cursor e historial. El módulo se activa simplemente al
# importarlo. Si el binario de Python no está enlazado contra libreadline
# (caso raro en imágenes mínimas), el import puede fallar; en ese caso
# el sistema sigue funcionando aunque sin edición avanzada.
try:
    import readline  # noqa: F401
except ImportError:  # pragma: no cover
    pass

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax

from nmap_assistant.executor import ExecutionResult
from nmap_assistant.orchestrator import Orchestrator
from nmap_assistant.validator import ValidationResult


class InteractiveCLI:
    """Bucle interactivo del asistente."""

    def __init__(self, orchestrator: Orchestrator, console: Console) -> None:
        self._orchestrator = orchestrator
        self._console = console

    # ─── Entrada principal ───────────────────────────────────
    def run(self) -> None:
        """Ejecuta el bucle interactivo hasta que el usuario lo finalice."""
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
        # ── Fase 1: generación + validación ──
        self._console.print(
            "\n[dim]Generando comando con el LLM "
            "(la inferencia en CPU puede tardar 30-90 s)...[/dim]"
        )
        with self._console.status(
            "[cyan]Esperando al modelo...[/cyan]", spinner="dots"
        ):
            raw_command, validation, error = self._orchestrator.generate(instruction)

        if validation is None:
            self._console.print(
                f"[bold red]✗ No se pudo generar el comando:[/bold red] {error}"
            )
            return

        if not validation.is_valid:
            self._present_validation_failure(raw_command, validation.message)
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

        # ── Fase 4: presentación ──
        self._present_execution(execution)

    # ─── Confirmación del usuario ────────────────────────────
    def _confirm_execution(self, validation: ValidationResult) -> bool:
        """Muestra el comando validado y solicita confirmación."""
        self._console.print()
        self._console.print(
            Panel(
                Syntax(validation.command, "bash", theme="ansi_dark", line_numbers=False),
                title="[bold]Comando generado[/bold]",
                border_style="green",
            )
        )
        return Confirm.ask("¿Ejecutar este comando?", default=False)

    # ─── Presentación de validación fallida ──────────────────
    def _present_validation_failure(self, raw_command: str, reason: str) -> None:
        self._console.print(
            Panel(
                f"[yellow]Salida del modelo:[/yellow] [dim]{raw_command}[/dim]\n\n"
                f"[red]Motivo del rechazo:[/red] {reason}",
                title="[bold yellow]Comando rechazado por el validador[/bold yellow]",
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
