"""Punto de entrada principal del asistente."""

from __future__ import annotations

import os
import sys
from pathlib import Path

from rich.console import Console

from nmap_assistant.cache import CommandCache, compute_config_fingerprint
from nmap_assistant.cli import InteractiveCLI
from nmap_assistant.cli.legal import LegalNoticeManager
from nmap_assistant.config import DeploymentProfile, load_config
from nmap_assistant.executor import NmapExecutor
from nmap_assistant.feedback import FeedbackStore
from nmap_assistant.history import JsonlAuditLog
from nmap_assistant.llm import (
    OllamaClient,
    OllamaConnectionError,
    OllamaEmbeddingsClient,
)
from nmap_assistant.orchestrator import Orchestrator
from nmap_assistant.rag import SemanticIndex
from nmap_assistant.validator import CommandValidator

console = Console()


def main() -> int:
    """Punto de entrada del CLI."""
    host = os.environ.get("OLLAMA_HOST", "http://localhost:11434")
    nmap_timeout = float(os.environ.get("NMAP_ASSISTANT_TIMEOUT", "600"))

    # ── Configuración de seguridad ──
    config = load_config()

    # El modelo activo depende del perfil seleccionado. Permitimos
    # también un override directo por env var para escenarios de
    # benchmark donde se prueban modelos distintos sin tocar el YAML.
    model = os.environ.get("NMAP_ASSISTANT_MODEL") or config.active_model
    llm_gen_timeout, llm_interp_timeout = config.active_timeouts
    # Los timeouts del LLM también admiten override por env (mantiene
    # compatibilidad con la documentación previa).
    llm_gen_timeout = float(
        os.environ.get("NMAP_ASSISTANT_LLM_TIMEOUT", str(llm_gen_timeout))
    )
    llm_interp_timeout = float(
        os.environ.get("NMAP_ASSISTANT_LLM_INTERP_TIMEOUT", str(llm_interp_timeout))
    )

    is_gpu = config.profile == DeploymentProfile.GPU_ACCELERATED

    console.print(
        f"[dim]Configuración cargada: "
        f"{len(config.allowed_flags)} flags permitidos, "
        f"{len(config.allowed_networks)} redes autorizadas. "
        f"Perfil: [bold]{config.profile.value}[/bold].[/dim]"
    )
    console.print(
        f"[dim]Modelo: {model} · timeouts: "
        f"gen={llm_gen_timeout:.0f}s, interp={llm_interp_timeout:.0f}s · "
        f"interp. rica: {'sí' if is_gpu else 'no'} · "
        f"RAG: {'activo' if config.rag_active else 'inactivo'}.[/dim]"
    )

    # ── Health check ──
    console.print(f"[dim]Conectando a Ollama en {host} ...[/dim]")
    llm_client = OllamaClient(
        host=host,
        model=model,
        request_timeout=llm_gen_timeout,
        interpretation_timeout=llm_interp_timeout,
        rich_interpretation=is_gpu,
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

    state_dir = Path(os.environ.get("NMAP_ASSISTANT_STATE_DIR", "/app/state"))
    command_cache = None
    feedback_store = None
    semantic_index = None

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

    # ── RAG semántico (sólo perfil GPU) ──
    if config.rag_active:
        try:
            emb_client = OllamaEmbeddingsClient(
                host=host,
                model=config.embedding_model,
                timeout=30.0,
            )
            semantic_index = SemanticIndex(
                embedding_provider=emb_client,
                persistence_dir=state_dir / "rag",
            )
            backend = semantic_index.stats()["backend"]
            console.print(
                f"[dim]RAG semántico activo "
                f"({backend}, {len(semantic_index)} entradas).[/dim]"
            )
            # Auto-siembra del corpus semilla la primera vez (índice
            # vacío) para resolver el arranque en frío del RAG.
            if len(semantic_index) == 0:
                from nmap_assistant.rag.seed import (
                    default_seed_path,
                    load_seed_corpus,
                )
                seeded = load_seed_corpus(
                    semantic_index, default_seed_path(), only_if_empty=True
                )
                if seeded:
                    console.print(
                        f"[dim]Corpus semilla del RAG cargado: "
                        f"{seeded} ejemplos.[/dim]"
                    )
            if backend == "memory":
                console.print(
                    "[yellow]ChromaDB no está instalado.[/yellow] "
                    "[dim]El RAG funciona en memoria y se reiniciará "
                    "al cerrar la sesión. Para persistencia entre "
                    "sesiones, instala el extra opcional:[/dim]\n"
                    "[cyan]  pip install 'nmap-assistant[rag]'[/cyan]\n"
                    "[dim]o, si has clonado el repo:[/dim] "
                    "[cyan]pip install -e '.[rag]'[/cyan]"
                )
        except Exception as e:  # noqa: BLE001
            console.print(
                f"[yellow]No se pudo inicializar el RAG semántico:[/yellow] {e}\n"
                f"[dim]Se continuará en modo few-shot por recencia.[/dim]"
            )
            semantic_index = None

    orchestrator = Orchestrator(
        llm_client=llm_client,
        validator=validator,
        executor=executor,
        config=config,
        audit_log=audit_log,
        command_cache=command_cache,
        feedback_store=feedback_store,
        semantic_index=semantic_index,
    )

    # ── Indexa el feedback previo si el RAG se acaba de activar y aún
    # no está indexado.
    if (
        semantic_index is not None
        and feedback_store is not None
        and len(semantic_index) == 0
        and feedback_store.stats()["corrections"] > 0
    ):
        console.print(
            "[dim]Indexando correcciones previas en el RAG semántico...[/dim]"
        )
        n = orchestrator.reindex_feedback()
        console.print(f"[dim]  {n} correcciones indexadas.[/dim]")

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
