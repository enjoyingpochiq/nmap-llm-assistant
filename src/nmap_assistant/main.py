"""Punto de entrada principal del asistente."""

from __future__ import annotations

import os
import sys

from rich.console import Console

from nmap_assistant.cli import InteractiveCLI
from nmap_assistant.config import load_config
from nmap_assistant.executor import NmapExecutor
from nmap_assistant.llm import OllamaClient, OllamaConnectionError
from nmap_assistant.orchestrator import Orchestrator
from nmap_assistant.validator import CommandValidator

console = Console()


def main() -> int:
    """Punto de entrada del CLI."""
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    model = os.environ.get("NMAP_ASSISTANT_MODEL", "llama3:8b")
    # Timeout en segundos para la ejecución de Nmap. Por defecto 10 minutos,
    # suficiente para escaneos -p- en redes locales pero no excesivamente
    # largo para cuelgues. Configurable mediante NMAP_ASSISTANT_TIMEOUT.
    nmap_timeout = float(os.environ.get("NMAP_ASSISTANT_TIMEOUT", "600"))

    # ── Configuración de seguridad ──
    config = load_config()
    console.print(
        f"[dim]Configuración cargada: "
        f"{len(config.allowed_flags)} flags permitidos, "
        f"{len(config.allowed_networks)} redes autorizadas.[/dim]"
    )

    # ── Health check ──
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
    validator = CommandValidator(config=config)
    executor = NmapExecutor(default_timeout=nmap_timeout)
    orchestrator = Orchestrator(
        llm_client=llm_client,
        validator=validator,
        executor=executor,
        config=config,
    )

    # ── Sesión interactiva ──
    cli = InteractiveCLI(orchestrator=orchestrator, console=console)
    cli.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
