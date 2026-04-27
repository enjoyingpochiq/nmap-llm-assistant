"""Punto de entrada principal del asistente.

En la iteración 2 verifica la conectividad con Ollama, construye los
componentes principales (LLM, validador, ejecutor, orquestador) y arranca
la sesión interactiva.
"""

from __future__ import annotations

import os
import sys

from rich.console import Console

from nmap_assistant.cli import InteractiveCLI
from nmap_assistant.executor import NmapExecutor
from nmap_assistant.llm import OllamaClient, OllamaConnectionError
from nmap_assistant.orchestrator import Orchestrator
from nmap_assistant.validator import CommandValidator

console = Console()


def main() -> int:
    """Punto de entrada del CLI.

    Returns:
        Código de salida: 0 en caso de éxito, 1 en caso de error.
    """
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    model = os.environ.get("NMAP_ASSISTANT_MODEL", "llama3:8b")

    # ── Health check antes de arrancar la sesión ──
    console.print(f"[dim]Conectando a Ollama en {host} (modelo: {model})...[/dim]")
    llm_client = OllamaClient(host=host, model=model)
    try:
        llm_client.health_check()
    except OllamaConnectionError as e:
        console.print(f"[bold red]✗ Error de conexión:[/bold red] {e}")
        console.print(
            "\n[dim]Verifica que el contenedor de Ollama está en ejecución y "
            "que el modelo se ha descargado con [bold]make pull-model[/bold].[/dim]"
        )
        return 1

    # ── Construcción de los componentes ──
    validator = CommandValidator()
    executor = NmapExecutor()
    orchestrator = Orchestrator(
        llm_client=llm_client,
        validator=validator,
        executor=executor,
    )

    # ── Sesión interactiva ──
    cli = InteractiveCLI(orchestrator=orchestrator, console=console)
    cli.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
