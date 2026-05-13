"""Punto de entrada principal del asistente."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from rich.console import Console

from nmap_assistant.cache import CommandCache, compute_config_fingerprint
from nmap_assistant.cli import InteractiveCLI
from nmap_assistant.cli.legal import LegalNoticeManager
from nmap_assistant.config import load_config
from nmap_assistant.executor import NmapExecutor
from nmap_assistant.feedback import FeedbackStore
from nmap_assistant.history import JsonlAuditLog
from nmap_assistant.llm import OllamaClient, OllamaConnectionError
from nmap_assistant.orchestrator import Orchestrator
from nmap_assistant.validator import CommandValidator

console = Console()


def main() -> int:
    """Punto de entrada del CLI."""
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    model = os.environ.get("NMAP_ASSISTANT_MODEL", "llama3:8b")
    nmap_timeout = float(os.environ.get("NMAP_ASSISTANT_TIMEOUT", "600"))
    # Timeouts del LLM en segundos. Generación de comandos es más rápida
    # (una sola línea); la interpretación produce JSON multi-línea y
    # requiere más tiempo en CPU.
    llm_gen_timeout = float(os.environ.get("NMAP_ASSISTANT_LLM_TIMEOUT", "180"))
    llm_interp_timeout = float(
        os.environ.get("NMAP_ASSISTANT_LLM_INTERP_TIMEOUT", "600")
    )

    # ── Configuración de seguridad ──
    config = load_config()
    console.print(
        f"[dim]Configuración cargada: "
        f"{len(config.allowed_flags)} flags permitidos, "
        f"{len(config.allowed_networks)} redes autorizadas. "
        f"Perfil: {config.profile.value}.[/dim]"
    )

    # ── Health check ──
    console.print(f"[dim]Conectando a Ollama en {host} (modelo: {model})...[/dim]")
    llm_client = OllamaClient(
        host=host,
        model=model,
        request_timeout=llm_gen_timeout,
        interpretation_timeout=llm_interp_timeout,
    )
    try:
        llm_client.health_check()
    except OllamaConnectionError as e:
        console.print(f"[bold red]✗ Error de conexión:[/bold red] {e}")
        console.print(
            "\n[dim]Verifica que el contenedor de Ollama está en ejecución y "
            "que el modelo se ha descargado con [bold]make pull-model[/bold].[/dim]"
        )
        return 1

    # ── Log de auditoría (RS-04) ──
    audit_path = Path(os.environ.get("NMAP_ASSISTANT_AUDIT_LOG", "/app/logs/audit.jsonl"))
    audit_log = JsonlAuditLog(path=audit_path, redact=True)
    console.print(f"[dim]Log de auditoría: {audit_path}[/dim]")

    # ── Construcción de los componentes ──
    validator = CommandValidator(config=config)
    executor = NmapExecutor(default_timeout=nmap_timeout)

    # Caché y feedback con persistencia opcional en disco. Se almacenan
    # bajo /app/state/ (volumen Docker) para sobrevivir a reinicios.
    state_dir = Path(os.environ.get("NMAP_ASSISTANT_STATE_DIR", "/app/state"))
    command_cache = None
    feedback_store = None
    if config.cache_enabled:
        command_cache = CommandCache(
            persistence_path=state_dir / "cache.json",
            config_fingerprint=compute_config_fingerprint(config),
        )
        console.print(
            f"[dim]Caché activa: {len(command_cache)} entradas reutilizables.[/dim]"
        )
    if config.feedback_enabled:
        feedback_store = FeedbackStore(
            persistence_path=state_dir / "feedback.json",
        )
        fb_stats = feedback_store.stats()
        if fb_stats["corrections"]:
            console.print(
                f"[dim]Feedback cargado: "
                f"{fb_stats['corrections']} correcciones disponibles.[/dim]"
            )

    orchestrator = Orchestrator(
        llm_client=llm_client,
        validator=validator,
        executor=executor,
        config=config,
        audit_log=audit_log,
        command_cache=command_cache,
        feedback_store=feedback_store,
    )

    # ── Sesión interactiva ──
    legal_manager = LegalNoticeManager()
    export_dir = Path(os.environ.get("NMAP_ASSISTANT_EXPORT_DIR", "/app/exports"))
    cli = InteractiveCLI(
        orchestrator=orchestrator,
        console=console,
        legal_manager=legal_manager,
        export_dir=export_dir,
    )
    cli.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
