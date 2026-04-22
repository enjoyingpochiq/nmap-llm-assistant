"""Punto de entrada principal del asistente.

En esta primera iteración, el main() realiza un simple "hello world" que
verifica la comunicación con el servicio Ollama. En iteraciones posteriores,
delegará en el módulo de CLI para iniciar la sesión interactiva.
"""

from __future__ import annotations

import os
import sys

from rich.console import Console
from rich.panel import Panel

from nmap_assistant.llm.client import OllamaClient, OllamaConnectionError

console = Console()


def main() -> int:
    """Punto de entrada del CLI.

    Returns:
        Código de salida: 0 en caso de éxito, 1 en caso de error.
    """
    console.print(
        Panel.fit(
            "[bold cyan]nmap-llm-assistant[/bold cyan]\n"
            "[dim]Iteración 1 — Verificación de conectividad[/dim]",
            border_style="cyan",
        )
    )

    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    model = os.environ.get("NMAP_ASSISTANT_MODEL", "llama3:8b")

    console.print(f"\n[yellow]→[/yellow] Conectando a Ollama en [bold]{host}[/bold]...")
    console.print(f"[yellow]→[/yellow] Modelo configurado: [bold]{model}[/bold]\n")

    try:
        client = OllamaClient(host=host, model=model)
        response = client.health_check()
    except OllamaConnectionError as e:
        console.print(f"[bold red]✗ Error de conexión:[/bold red] {e}")
        console.print(
            "\n[dim]Verifica que el contenedor de Ollama está en ejecución "
            "y que el modelo ha sido descargado con [/dim]"
            "[bold]make pull-model[/bold][dim].[/dim]"
        )
        return 1

    console.print(f"[bold green]✓[/bold green] Conexión establecida.")
    console.print(f"[dim]Respuesta del modelo:[/dim] {response}\n")

    console.print(
        "[dim]En iteraciones posteriores, este punto de entrada iniciará "
        "la sesión interactiva del asistente.[/dim]"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
