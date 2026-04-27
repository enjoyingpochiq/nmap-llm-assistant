"""Interfaz de línea de comandos interactiva.

En la iteración 2 implementa el bucle básico de interacción: lee una
instrucción del usuario, delega en el orquestador, presenta el comando
generado para confirmación y muestra la salida del escaneo. En iteraciones
posteriores incorporará el aviso legal (CU-05), modo dry-run (CU-03),
historial (CU-02) y exportación (CU-04).
"""

from __future__ import annotations

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax

from nmap_assistant.orchestrator import Orchestrator, ScanOutcome, ScanRecord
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
        with self._console.status("[cyan]Generando comando...[/cyan]", spinner="dots"):
            record = self._orchestrator.run_scan(
                instruction=instruction,
                confirm=self._confirm_execution,
            )
        self._present_result(record)

    def _confirm_execution(self, validation: ValidationResult) -> bool:
        """Muestra el comando validado y solicita confirmación al usuario."""
        self._console.print()
        self._console.print(
            Panel(
                Syntax(validation.command, "bash", theme="ansi_dark", line_numbers=False),
                title="[bold]Comando generado[/bold]",
                border_style="green",
            )
        )
        return Confirm.ask("¿Ejecutar este comando?", default=False)

    # ─── Presentación de resultados ──────────────────────────
    def _present_result(self, record: ScanRecord) -> None:
        if record.outcome == ScanOutcome.GENERATION_FAILED:
            self._console.print(
                f"[bold red]✗ No se pudo generar el comando:[/bold red] "
                f"{record.error_message}"
            )
            return

        if record.outcome == ScanOutcome.REJECTED_BY_VALIDATOR:
            self._console.print(
                Panel(
                    f"[yellow]Salida del modelo:[/yellow] "
                    f"[dim]{record.generated_command}[/dim]\n\n"
                    f"[red]Motivo del rechazo:[/red] {record.error_message}",
                    title="[bold yellow]Comando rechazado[/bold yellow]",
                    border_style="yellow",
                )
            )
            return

        if record.outcome == ScanOutcome.REJECTED_BY_USER:
            self._console.print("[dim]Ejecución cancelada por el usuario.[/dim]")
            return

        # Ejecutado
        assert record.execution is not None
        execution = record.execution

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

        self._console.print(
            Panel(body, title=title, border_style=border)
        )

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
