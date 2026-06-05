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

import ipaddress
import socket
from pathlib import Path

from rich.console import Console
from rich.panel import Panel
from rich.prompt import Confirm, Prompt
from rich.syntax import Syntax
from rich.table import Table

from nmap_assistant.cli.legal import LEGAL_NOTICE_TEXT, LegalNoticeManager
from nmap_assistant.config import SecurityConfig
from nmap_assistant.executor import ExecutionResult
from nmap_assistant.export import ExportError, ExportFormat, export_entry
from nmap_assistant.history import EntryStatus, HistoryEntry
from nmap_assistant.llm import Explanation, Interpretation, Severity
from nmap_assistant.orchestrator import (
    GenerationOutcome,
    Orchestrator,
    ScanOutcome,
    ScanRecord,
)
from nmap_assistant.validator import RiskLevel, ValidationResult


class InteractiveCLI:
    """Bucle interactivo del asistente."""

    def __init__(
        self,
        orchestrator: Orchestrator,
        console: Console,
        legal_manager: LegalNoticeManager | None = None,
        export_dir: Path | None = None,
    ) -> None:
        self._orchestrator = orchestrator
        self._console = console
        self._legal = legal_manager or LegalNoticeManager()
        self._export_dir = export_dir or Path("/app/exports")

    # ─── Entrada principal ───────────────────────────────────
    def run(self) -> None:
        # ── CU-05: aviso legal en el primer arranque ──
        if not self._legal.is_accepted():
            if not self._show_legal_notice():
                return  # usuario rechazó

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

            # Comandos especiales del CLI (empiezan por ':')
            if instruction.startswith(":"):
                self._handle_meta_command(instruction)
                continue

            self._handle_instruction(instruction)

    # ─── CU-05: aviso legal ──────────────────────────────────
    def _show_legal_notice(self) -> bool:
        """Muestra el aviso legal y solicita aceptación.

        Returns:
            True si el usuario acepta, False si no.
        """
        self._console.print(
            Panel(
                LEGAL_NOTICE_TEXT,
                title="[bold red]AVISO LEGAL[/bold red]",
                border_style="red",
            )
        )
        accepted = Confirm.ask(
            "[bold]¿Ha leído, comprendido y acepta este aviso?[/bold]",
            default=False,
        )
        if accepted:
            self._legal.record_acceptance()
            self._console.print(
                "[dim]Aceptación registrada. No se mostrará en futuras sesiones.[/dim]"
            )
            return True
        self._console.print(
            "[yellow]No se ha aceptado el aviso. Finalizando.[/yellow]"
        )
        return False

    # ─── Comandos especiales ─────────────────────────────────
    # ─── Comandos especiales ─────────────────────────────────
    def _handle_meta_command(self, command: str) -> None:
        """Procesa comandos de la CLI que no se envían al LLM."""
        # Algunas variantes con argumentos: ':dry <texto>',
        # ':export <num> <fmt>', ':config <subcmd> ...'
        parts = command.split(maxsplit=1)
        cmd = parts[0].lower()
        rest = parts[1] if len(parts) > 1 else ""

        if cmd in {":history", ":h"}:
            self._show_history()
        elif cmd in {":clear", ":c"}:
            self._orchestrator.clear_history()
            self._console.print("[dim]Historial vaciado.[/dim]")
        elif cmd in {":debug-context", ":dc"}:
            self._show_debug_context()
        elif cmd in {":dry", ":d"}:
            if not rest:
                self._console.print(
                    "[yellow]Uso:[/yellow] [bold]:dry <instrucción>[/bold]"
                )
                return
            self._handle_dry_run(rest.strip())
        elif cmd in {":export", ":e"}:
            self._handle_export(rest)
        elif cmd in {":config", ":cfg"}:
            self._handle_config(rest)
        elif cmd in {":feedback", ":fb"}:
            self._handle_feedback(rest)
        elif cmd in {":correct"}:
            self._handle_correct(rest)
        elif cmd in {":cache"}:
            self._handle_cache(rest)
        elif cmd in {":rag"}:
            self._handle_rag(rest)
        elif cmd in {":stats", ":s"}:
            self._handle_stats()
        elif cmd in {":help", ":?"}:
            self._print_help()
        else:
            self._console.print(
                f"[yellow]Comando desconocido:[/yellow] {command}\n"
                f"[dim]Usa [bold]:help[/bold] para ver los comandos disponibles.[/dim]"
            )

    # ─── CU-03: modo dry-run ─────────────────────────────────
    def _handle_dry_run(self, instruction: str) -> None:
        """Genera y valida un comando, y produce explicación didáctica
        sin ejecutarlo.
        """
        self._console.print(
            "\n[dim]Modo dry-run: el comando NO se ejecutará.[/dim]"
        )
        self._console.print(
            "[dim]Generando comando con el LLM "
            "(la inferencia en CPU puede tardar 30-90 s)...[/dim]"
        )
        with self._console.status(
            "[cyan]Esperando al modelo...[/cyan]", spinner="dots"
        ):
            generation = self._orchestrator.generate(instruction)

        if len(generation.attempts) > 1:
            self._show_regeneration_trace(generation)

        if generation.error_message:
            self._console.print(
                f"[bold red]✗ No se pudo generar el comando:[/bold red] "
                f"{generation.error_message}"
            )
            return

        validation = generation.validation
        if validation is None or not validation.is_valid:
            reason = (
                generation.attempts[-1].rejection_reason
                if generation.attempts
                else ""
            )
            self._present_validation_failure(generation, reason)
            return

        # Mostrar el comando validado
        self._console.print()
        self._console.print(
            Panel(
                Syntax(
                    validation.command,
                    "bash",
                    theme="ansi_dark",
                    line_numbers=False,
                ),
                title="[bold]Comando que se ejecutaría[/bold]",
                border_style="green",
            )
        )

        # Pedir explicación al LLM
        self._console.print(
            "\n[dim]Solicitando explicación didáctica al LLM...[/dim]"
        )
        with self._console.status(
            "[cyan]Generando explicación...[/cyan]", spinner="dots"
        ):
            explanation, error = self._orchestrator.explain(validation.command)

        if explanation is None:
            self._console.print(
                f"[dim yellow]No se pudo generar explicación: {error}[/dim yellow]"
            )
            return
        self._present_explanation(explanation)

    def _present_explanation(self, explanation: Explanation) -> None:
        """Muestra la explicación didáctica generada por el LLM."""
        if explanation.is_fallback:
            self._console.print(
                Panel(
                    f"[yellow]No se pudo procesar la respuesta como JSON:[/yellow]"
                    f"\n\n{explanation.overview}",
                    title="[bold yellow]Explicación (no estructurada)[/bold yellow]",
                    border_style="yellow",
                )
            )
            return

        sections: list[str] = [explanation.overview]
        if explanation.flags:
            sections.append("\n[bold]Flags utilizados:[/bold]")
            for fe in explanation.flags:
                sections.append(
                    f"  [cyan]{fe.flag}[/cyan]\n"
                    f"     [dim]{fe.explanation}[/dim]"
                )
        if explanation.target_explanation:
            sections.append(f"\n[bold]Objetivo:[/bold] {explanation.target_explanation}")

        self._console.print(
            Panel(
                "\n".join(sections),
                title="[bold cyan]Explicación didáctica (dry-run)[/bold cyan]",
                border_style="cyan",
            )
        )

    # ─── CU-04: exportación ──────────────────────────────────
    def _handle_export(self, args: str) -> None:
        """Procesa el comando :export <num> [txt|pdf].

        Si no se especifica formato, usa TXT. Si no se especifica
        número, exporta la última entrada exitosa.
        """
        entries = list(self._orchestrator.history.entries)
        if not entries:
            self._console.print("[dim]El historial está vacío.[/dim]")
            return

        tokens = args.split() if args else []
        index_str = tokens[0] if tokens else ""
        fmt_str = tokens[1].lower() if len(tokens) > 1 else "txt"

        # Resolver índice
        if index_str:
            try:
                idx = int(index_str)
                if idx < 1 or idx > len(entries):
                    raise ValueError
            except ValueError:
                self._console.print(
                    f"[yellow]Número inválido:[/yellow] '{index_str}'. "
                    f"El historial tiene {len(entries)} entradas."
                )
                return
            entry = entries[idx - 1]
        else:
            # Última entrada exitosa
            successful = [e for e in entries if e.is_successful]
            if not successful:
                self._console.print(
                    "[yellow]No hay escaneos ejecutados que exportar.[/yellow]"
                )
                return
            entry = successful[-1]

        # Resolver formato
        try:
            fmt = ExportFormat(fmt_str)
        except ValueError:
            self._console.print(
                f"[yellow]Formato inválido:[/yellow] '{fmt_str}'. "
                f"Usa [bold]txt[/bold] o [bold]pdf[/bold]."
            )
            return

        try:
            output_path = export_entry(entry, fmt, self._export_dir)
        except ExportError as e:
            self._console.print(f"[bold red]✗ Error al exportar:[/bold red] {e}")
            return

        self._console.print(
            f"[bold green]✓[/bold green] Fichero generado: "
            f"[cyan]{output_path}[/cyan]"
        )

    # ─── CU-06: configuración via CLI ────────────────────────
    def _handle_config(self, args: str) -> None:
        """Procesa subcomandos de :config.

        Subcomandos:
        - (sin argumentos) → muestra la configuración actual.
        - allow-flag <flag>
        - allow-network <cidr>
        - allow-nse-category <categoria>
        - set <key> <value>
        """
        tokens = args.split() if args else []
        if not tokens:
            self._show_config()
            return

        sub = tokens[0].lower()
        if sub == "allow-flag":
            if len(tokens) < 2:
                self._console.print(
                    "[yellow]Uso:[/yellow] [bold]:config allow-flag <flag>[/bold]"
                )
                return
            self._cmd_config_allow_flag(tokens[1])
        elif sub == "allow-network":
            if len(tokens) < 2:
                self._console.print(
                    "[yellow]Uso:[/yellow] [bold]:config allow-network <cidr>[/bold]"
                )
                return
            self._cmd_config_allow_network(tokens[1])
        elif sub in {"allow-nse-category", "allow-nse"}:
            if len(tokens) < 2:
                self._console.print(
                    "[yellow]Uso:[/yellow] "
                    "[bold]:config allow-nse-category <categoria>[/bold]\n"
                    "[dim]Categorías habituales: vuln, exploit, intrusive, "
                    "brute, dos. Ten en cuenta los riesgos antes de habilitar "
                    "categorías intrusivas o de explotación.[/dim]"
                )
                return
            self._cmd_config_allow_nse_category(tokens[1])
        elif sub == "set":
            if len(tokens) < 3:
                self._console.print(
                    "[yellow]Uso:[/yellow] [bold]:config set <key> <value>[/bold]"
                )
                return
            self._cmd_config_set(tokens[1], tokens[2])
        else:
            self._console.print(
                f"[yellow]Subcomando desconocido:[/yellow] {sub}\n"
                f"Disponibles: allow-flag, allow-network, allow-nse-category, set"
            )

    def _show_config(self) -> None:
        """Muestra los parámetros principales de la configuración actual."""
        cfg = self._orchestrator.config
        body = (
            f"[bold]Flags permitidos:[/bold] "
            f"{len(cfg.allowed_flags)} en total "
            f"({len(cfg.extra_allowed_flags)} adicionales del usuario)\n\n"
            f"[bold]Redes autorizadas:[/bold] "
            f"{len(cfg.allowed_networks)} en total "
            f"({len(cfg.extra_allowed_networks)} adicionales del usuario)\n\n"
            f"[bold]Permitir IPs públicas:[/bold] "
            f"{'sí' if cfg.allow_public_targets else 'no'}\n\n"
            f"[bold]Categorías NSE permitidas:[/bold] "
            f"{', '.join(sorted(cfg.allowed_nse_categories))}\n\n"
            f"[bold]Rate limit:[/bold] {cfg.rate_limit_seconds:.1f} s\n\n"
            f"[bold]Reintentos máx. de regeneración:[/bold] "
            f"{cfg.max_regeneration_attempts}"
        )
        self._console.print(
            Panel(body, title="[bold]Configuración[/bold]", border_style="cyan")
        )
        self._console.print(
            "\n[dim]Los cambios desde la CLI se aplican sólo a la sesión actual.\n"
            "Para persistirlos, edita el fichero config/security.yaml.[/dim]"
        )

    def _cmd_config_allow_flag(self, flag: str) -> None:
        from dataclasses import replace

        cfg = self._orchestrator.config
        new_extra = frozenset(cfg.extra_allowed_flags | {flag})
        # Usar dataclasses.replace para preservar TODOS los campos
        # actuales (incluidos profile, model_cpu, model_gpu, timeouts,
        # rag_enabled, etc.). Reconstruir manualmente con
        # SecurityConfig(...) habría reseteado silenciosamente los
        # campos no listados a sus defaults — un bug.
        new_cfg = replace(cfg, extra_allowed_flags=new_extra)
        self._orchestrator.update_config(new_cfg)
        self._console.print(
            f"[bold green]✓[/bold green] Flag [cyan]{flag}[/cyan] añadido a la sesión."
        )

    def _cmd_config_allow_network(self, cidr: str) -> None:
        # Validación mínima del CIDR.
        import ipaddress
        from dataclasses import replace

        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError as e:
            self._console.print(f"[bold red]✗ CIDR inválido:[/bold red] {e}")
            return

        cfg = self._orchestrator.config
        new_extra = (*cfg.extra_allowed_networks, cidr)
        new_cfg = replace(cfg, extra_allowed_networks=new_extra)
        self._orchestrator.update_config(new_cfg)
        self._console.print(
            f"[bold green]✓[/bold green] Red [cyan]{cidr}[/cyan] añadida a la sesión."
        )

    def _cmd_config_allow_nse_category(self, category: str) -> None:
        """Habilita una categoría NSE adicional en la sesión.

        Las categorías base permitidas (auth, default, discovery, safe,
        version) están en la lista por defecto. Aquí se añaden las
        extras como vuln, exploit, intrusive, brute, dos.
        """
        from dataclasses import replace

        # Normalización conservadora: la categoría se aplica en
        # minúsculas porque así las espera el validador NSE.
        cat = category.strip().lower().lstrip("-")
        if not cat:
            self._console.print(
                "[yellow]Categoría vacía.[/yellow]"
            )
            return

        cfg = self._orchestrator.config
        new_extra = frozenset(cfg.extra_allowed_nse_categories | {cat})
        new_cfg = replace(cfg, extra_allowed_nse_categories=new_extra)
        self._orchestrator.update_config(new_cfg)
        self._console.print(
            f"[bold green]✓[/bold green] Categoría NSE [cyan]{cat}[/cyan] "
            f"añadida a la sesión."
        )
        # Aviso explícito si la categoría es de riesgo conocido.
        risky = {"vuln", "exploit", "intrusive", "brute", "dos"}
        if cat in risky:
            self._console.print(
                f"[yellow]⚠ La categoría '{cat}' puede ejecutar acciones "
                f"intrusivas o detectables. Úsala sólo sobre sistemas que "
                f"tengas explícitamente autorizados.[/yellow]"
            )

    def _cmd_config_set(self, key: str, value: str) -> None:
        from dataclasses import replace

        cfg = self._orchestrator.config
        try:
            if key == "rate_limit_seconds":
                new_value: object = float(value)
            elif key == "max_regeneration_attempts":
                new_value = int(value)
            elif key == "allow_public_targets":
                new_value = value.lower() in {"true", "yes", "y", "sí", "si", "1"}
            else:
                self._console.print(
                    f"[yellow]Clave desconocida:[/yellow] {key}\n"
                    f"Editables: rate_limit_seconds, max_regeneration_attempts, "
                    f"allow_public_targets"
                )
                return
        except ValueError as e:
            self._console.print(f"[bold red]✗ Valor inválido:[/bold red] {e}")
            return

        # dataclasses.replace preserva los campos no listados (profile,
        # model_cpu, model_gpu, timeouts, rag_enabled...), evitando
        # resetearlos silenciosamente.
        new_cfg = replace(cfg, **{key: new_value})
        self._orchestrator.update_config(new_cfg)
        self._console.print(
            f"[bold green]✓[/bold green] {key} = [cyan]{value}[/cyan] aplicado."
        )

    # ─── Feedback (bucle de aprendizaje en contexto) ─────────
    def _handle_feedback(self, args: str) -> None:
        """Procesa el comando :feedback bad.

        Registra una señal negativa sobre el último comando generado e
        invalida la entrada cacheada correspondiente.
        """
        signal = args.strip().lower()
        if signal not in {"bad", "wrong", "incorrect", "malo"}:
            self._console.print(
                "[yellow]Uso:[/yellow] [bold]:feedback bad[/bold]\n"
                "[dim]Para aportar el comando correcto, usa "
                "[bold]:correct <comando>[/bold].[/dim]"
            )
            return
        ok = self._orchestrator.record_bad_feedback()
        if not ok:
            self._console.print(
                "[yellow]El feedback está deshabilitado en la configuración.[/yellow]"
            )
            return
        self._console.print(
            "[bold green]✓[/bold green] Señal negativa registrada. "
            "Si quieres, escribe el comando correcto con "
            "[cyan]:correct <comando>[/cyan]."
        )

    def _handle_correct(self, args: str) -> None:
        """Procesa el comando :correct <comando>.

        El usuario aporta el comando correcto para la última instrucción.
        La corrección se almacena y se inyectará como ejemplo few-shot
        en futuras llamadas al LLM.
        """
        correction = args.strip()
        if not correction:
            self._console.print(
                "[yellow]Uso:[/yellow] [bold]:correct <comando_correcto>[/bold]"
            )
            return
        # La instrucción a la que aplica es la última procesada.
        last_instruction = self._orchestrator._last_instruction
        if not last_instruction:
            self._console.print(
                "[yellow]No hay instrucción reciente a la que aplicar la "
                "corrección. Lanza primero una instrucción.[/yellow]"
            )
            return
        ok = self._orchestrator.record_correction(last_instruction, correction)
        if not ok:
            self._console.print(
                "[yellow]El feedback está deshabilitado en la configuración.[/yellow]"
            )
            return
        self._console.print(
            f"[bold green]✓[/bold green] Corrección registrada para:\n"
            f"  [dim]{last_instruction}[/dim]\n"
            f"  → [cyan]{correction}[/cyan]\n"
            f"[dim]Se incluirá como ejemplo en futuras generaciones.[/dim]"
        )

    # ─── Caché de generación ─────────────────────────────────
    def _handle_cache(self, args: str) -> None:
        """Procesa el comando :cache [stats|clear].

        Sin argumentos muestra estadísticas. Con 'clear' vacía la caché.
        """
        sub = args.strip().lower()
        cache = self._orchestrator.command_cache
        if cache is None:
            self._console.print(
                "[yellow]La caché está deshabilitada en la configuración.[/yellow]"
            )
            return

        if sub in {"", "stats"}:
            stats = cache.stats()
            fb_stats = (
                self._orchestrator.feedback_store.stats()
                if self._orchestrator.feedback_store is not None
                else None
            )
            body = (
                f"[bold]Caché de generaciones:[/bold]\n"
                f"  Entradas almacenadas: {stats['entries']}\n"
                f"  Impactos totales:     {stats['total_hits']}\n"
                f"  Huella de configuración: {stats['config_fingerprint']}"
            )
            if fb_stats is not None:
                body += (
                    f"\n\n[bold]Feedback del usuario:[/bold]\n"
                    f"  Correcciones guardadas:  {fb_stats['corrections']}\n"
                    f"  Señales negativas:       {fb_stats['negative_signals']}"
                )
            self._console.print(
                Panel(body, title="[bold]Estadísticas[/bold]", border_style="cyan")
            )
        elif sub == "clear":
            cache.clear()
            self._console.print("[dim]Caché vaciada.[/dim]")
        else:
            self._console.print(
                f"[yellow]Subcomando desconocido:[/yellow] {sub}\n"
                f"Disponibles: stats (por defecto), clear"
            )

    # ─── RAG semántico ───────────────────────────────────────
    def _handle_rag(self, args: str) -> None:
        """Procesa :rag [stats|reindex|clear]."""
        sub = args.strip().lower()
        index = self._orchestrator.semantic_index
        if index is None:
            self._console.print(
                "[yellow]El RAG semántico no está activo.[/yellow]\n"
                "[dim]Sólo se habilita en perfil [bold]gpu_accelerated[/bold] "
                "con [bold]rag_enabled: true[/bold].[/dim]"
            )
            return

        if sub in {"", "stats"}:
            stats = index.stats()
            body = (
                f"[bold]RAG semántico:[/bold]\n"
                f"  Backend:        {stats['backend']}\n"
                f"  Entradas:       {stats['entries']}\n"
                f"  Top-K:          {stats['top_k']}\n"
                f"  Umbral mínimo:  {stats['min_similarity']}"
            )
            self._console.print(
                Panel(body, title="[bold]RAG[/bold]", border_style="cyan")
            )
        elif sub == "reindex":
            self._console.print(
                "[dim]Reindexando feedback en el RAG (puede tardar "
                "varios segundos)...[/dim]"
            )
            n = self._orchestrator.reindex_feedback()
            self._console.print(
                f"[bold green]✓[/bold green] {n} correcciones reindexadas."
            )
        elif sub == "clear":
            index.clear()
            self._console.print("[dim]Índice semántico vaciado.[/dim]")
        else:
            self._console.print(
                f"[yellow]Subcomando desconocido:[/yellow] {sub}\n"
                f"Disponibles: stats (por defecto), reindex, clear"
            )

    # ─── Telemetría agregada de sesión ───────────────────────
    def _handle_stats(self) -> None:
        """Muestra el resumen acumulado de telemetría de esta sesión.

        El comando es de sólo lectura: no altera ningún estado. Útil
        para sesiones largas y para tomar capturas para la memoria del
        TFG (Capítulo 6).
        """
        from nmap_assistant.telemetry import get_collector

        s = get_collector().summary()

        # Sección 1: inferencias y coste de tokens.
        lines = ["[bold]Inferencias y coste de tokens[/bold]"]
        lines.append(
            f"  Inferencias totales:     {s['inferences']}"
        )
        lines.append(
            f"  Tokens de prompt:        {s['total_prompt_tokens']:,}"
        )
        lines.append(
            f"  Tokens generados:        {s['total_completion_tokens']:,}"
        )
        lines.append(
            f"  Tokens totales:          {s['total_tokens']:,}"
        )
        lines.append(
            f"  Tiempo total LLM:        {s['total_duration_seconds']:.1f}s"
        )
        lines.append(
            f"  Media tokens/inferencia: {s['avg_tokens_per_inference']:.1f}"
        )

        # Desglose por operación, sólo si hay datos
        if s["by_operation"]:
            lines.append("")
            lines.append("[bold]Desglose por operación[/bold]")
            for op, stats in sorted(s["by_operation"].items()):
                avg_s = stats["duration_ns"] / 1e9 / max(stats["count"], 1)
                lines.append(
                    f"  {op:>12}: {stats['count']:>4} llamadas · "
                    f"{stats['prompt_tokens']:>5} + {stats['completion_tokens']:>5} tok · "
                    f"{avg_s:>5.1f}s/llamada media"
                )

        # Sección 3: flujo de generación.
        lines.append("")
        lines.append("[bold]Flujo de generación[/bold]")
        lines.append(
            f"  Instrucciones enviadas:  {s['instructions_submitted']}"
        )
        lines.append(
            f"  Comandos aceptados:      {s['generations_accepted']} "
            f"({s['acceptance_rate'] * 100:.0f}%)"
        )
        lines.append(
            f"  Comandos rechazados:     {s['generations_rejected']}"
        )
        lines.append(
            f"  Impactos de caché:       {s['cache_hits']}"
        )

        if s["rag_total_queries"] > 0:
            lines.append(
                f"  Consultas a RAG:         {s['rag_total_queries']} "
                f"({s['rag_useful_queries']} útiles, "
                f"{s['rag_hit_rate'] * 100:.0f}%)"
            )

        # Sección 4: ejecuciones de Nmap.
        total_exec = s["nmap_executions_ok"] + s["nmap_executions_error"]
        if total_exec > 0:
            lines.append("")
            lines.append("[bold]Ejecuciones de Nmap[/bold]")
            lines.append(
                f"  Completadas:             {s['nmap_executions_ok']}"
            )
            lines.append(
                f"  Con error o interrumpidas: {s['nmap_executions_error']}"
            )

        self._console.print(
            Panel(
                "\n".join(lines),
                title="[bold]Estadísticas de la sesión[/bold]",
                border_style="cyan",
            )
        )

    def _show_debug_context(self) -> None:
        """Muestra el bloque de contexto que se enviaría al LLM en el siguiente turno.

        Útil para depurar el comportamiento del modelo y para documentar
        ejecuciones reales en pruebas (Capítulo 6 de la memoria).
        """
        ctx = self._orchestrator.context_builder.build(self._orchestrator.history)
        if not ctx:
            self._console.print(
                "[dim]Sin contexto: aún no hay turnos exitosos en el historial.[/dim]"
            )
            return
        self._console.print(
            Panel(
                ctx,
                title="[bold]Contexto enviado al LLM[/bold]",
                border_style="dim",
            )
        )

    def _show_history(self) -> None:
        """Muestra el historial de la sesión en una tabla."""
        entries = list(self._orchestrator.history.entries)
        if not entries:
            self._console.print("[dim]El historial está vacío.[/dim]")
            return

        table = Table(
            title="[bold]Historial de la sesión[/bold]",
            show_header=True,
            header_style="bold cyan",
            border_style="dim",
        )
        table.add_column("#", style="dim", width=3)
        table.add_column("Hora", style="dim", width=8)
        table.add_column("Instrucción", overflow="fold")
        table.add_column("Comando / Estado", overflow="fold")

        for i, entry in enumerate(entries, start=1):
            time_str = entry.timestamp.strftime("%H:%M:%S")
            status_label = self._format_status(entry)
            command_or_status = (
                entry.command if entry.command else f"[dim]{status_label}[/dim]"
            )
            if entry.status != EntryStatus.EXECUTED and entry.command:
                command_or_status = f"{entry.command}\n[dim]({status_label})[/dim]"

            table.add_row(str(i), time_str, entry.instruction, command_or_status)

        self._console.print(table)

    @staticmethod
    def _format_status(entry: HistoryEntry) -> str:
        return {
            EntryStatus.EXECUTED: "ejecutado",
            EntryStatus.REJECTED_BY_VALIDATOR: "rechazado por validador",
            EntryStatus.REJECTED_BY_USER: "cancelado por usuario",
            EntryStatus.GENERATION_FAILED: "fallo de generación",
            EntryStatus.REGENERATION_EXHAUSTED: "re-generación agotada",
        }.get(entry.status, entry.status.value)

    def _print_help(self) -> None:
        self._console.print(
            Panel(
                "[bold]Comandos especiales:[/bold]\n"
                "  [cyan]:dry <instrucción>[/cyan]  ([cyan]:d[/cyan])  – Genera y explica un comando sin ejecutarlo.\n"
                "  [cyan]:export [N] [txt|pdf][/cyan] ([cyan]:e[/cyan]) – Exporta una entrada del historial.\n"
                "  [cyan]:history[/cyan]            ([cyan]:h[/cyan])  – Muestra el historial de la sesión.\n"
                "  [cyan]:clear[/cyan]              ([cyan]:c[/cyan])  – Vacía el historial.\n"
                "  [cyan]:config [...][/cyan]       ([cyan]:cfg[/cyan]) – Muestra o modifica la configuración.\n"
                "  [cyan]:feedback bad[/cyan]       ([cyan]:fb[/cyan]) – Marca el último comando como incorrecto.\n"
                "  [cyan]:correct <comando>[/cyan]   – Aporta el comando correcto para la última instrucción.\n"
                "  [cyan]:cache [stats|clear][/cyan] – Estadísticas o limpieza de la caché.\n"
                "  [cyan]:rag [stats|reindex|clear][/cyan] – Estado del RAG semántico (sólo perfil GPU).\n"
                "  [cyan]:stats[/cyan]              ([cyan]:s[/cyan])  – Telemetría agregada de la sesión.\n"
                "  [cyan]:debug-context[/cyan]      ([cyan]:dc[/cyan]) – Muestra el contexto que se envía al LLM.\n"
                "  [cyan]:help[/cyan]               ([cyan]:?[/cyan])  – Muestra esta ayuda.\n"
                "  [cyan]exit[/cyan]                – Finaliza la sesión.\n\n"
                "[bold]Subcomandos de :config:[/bold]\n"
                "  [cyan]:config[/cyan]                          – Muestra la configuración actual.\n"
                "  [cyan]:config allow-flag <flag>[/cyan]        – Permite un flag adicional.\n"
                "  [cyan]:config allow-network <cidr>[/cyan]     – Permite una red adicional.\n"
                "  [cyan]:config allow-nse-category <cat>[/cyan] – Permite una categoría NSE adicional (vuln, exploit...).\n"
                "  [cyan]:config set <key> <value>[/cyan]        – Cambia un parámetro escalar.\n\n"
                "Cualquier otra entrada se interpreta como una instrucción\n"
                "en lenguaje natural para el asistente.",
                title="[bold]Ayuda[/bold]",
                border_style="cyan",
            )
        )

    # ─── Manejo de una instrucción ───────────────────────────
    def _handle_instruction(self, instruction: str) -> None:
        # ── Fase 1: generación + re-generaciones ──
        # Si la caché está activa, primero consultamos; sólo si falla
        # hablaremos con el LLM, así que el mensaje al usuario varía.
        cache = self._orchestrator.command_cache
        cache_lookup = None
        if cache is not None:
            cache_lookup = cache.lookup(instruction)
            # NB: el lookup ya incrementó el contador. La generación
            # volverá a consultar la caché y aplicará la validación; en
            # ese momento devuelve cache_hit=True si pasa. El doble
            # lookup tiene coste despreciable (un dict get) y nos
            # permite informar al usuario antes de bloquear.

        if cache_lookup is not None:
            self._console.print(
                f"\n[dim]Caché: comando recuperado de una generación previa "
                f"({cache_lookup.hits + 1} usos). Sin llamada al LLM.[/dim]"
            )
            generation = self._orchestrator.generate(instruction)
        else:
            self._console.print(
                "\n[dim]Generando comando con el LLM "
                "(la inferencia en CPU puede tardar 30-90 s)...[/dim]"
            )
            with self._console.status(
                "[cyan]Esperando al modelo...[/cyan]", spinner="dots"
            ):
                generation = self._orchestrator.generate(instruction)

        if len(generation.attempts) > 1:
            self._show_regeneration_trace(generation)

        # ── Errores de generación ──
        if generation.error_message:
            self._console.print(
                f"[bold red]✗ No se pudo generar el comando:[/bold red] "
                f"{generation.error_message}"
            )
            self._orchestrator.record_history(
                ScanRecord(
                    instruction=instruction,
                    outcome=ScanOutcome.GENERATION_FAILED,
                    generation=generation,
                    error_message=generation.error_message,
                )
            )
            return

        # ── IP pública pendiente de autorización ──
        if generation.public_target_pending:
            if not self._authorize_public_target(generation):
                self._console.print(
                    "[dim]Ejecución cancelada: objetivo público no autorizado.[/dim]"
                )
                self._orchestrator.record_history(
                    ScanRecord(
                        instruction=instruction,
                        outcome=ScanOutcome.REJECTED_BY_USER,
                        generation=generation,
                    )
                )
                return
            generation = self._orchestrator.authorize_public_target(
                instruction, generation
            )

        validation = generation.validation
        if validation is None or not validation.is_valid:
            reason = generation.attempts[-1].rejection_reason if generation.attempts else ""
            self._present_validation_failure(generation, reason)
            outcome = (
                ScanOutcome.REGENERATION_EXHAUSTED
                if len(generation.attempts) > 1
                else ScanOutcome.REJECTED_BY_VALIDATOR
            )
            self._orchestrator.record_history(
                ScanRecord(
                    instruction=instruction,
                    outcome=outcome,
                    generation=generation,
                )
            )
            return

        # ── Fase 2: confirmación ──
        if not self._confirm_execution(validation):
            self._console.print("[dim]Ejecución cancelada por el usuario.[/dim]")
            self._orchestrator.record_history(
                ScanRecord(
                    instruction=instruction,
                    outcome=ScanOutcome.REJECTED_BY_USER,
                    generation=generation,
                )
            )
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
        interpretation = None
        interp_error = ""
        if execution.stdout.strip():
            self._console.print(
                "\n[dim]Interpretando los resultados con el LLM "
                "(streaming activado; se mostrará el progreso)...[/dim]"
            )
            # Streaming: usamos un callback que cuenta caracteres
            # recibidos y va mostrando una línea de progreso
            # ligera. No mostramos el JSON crudo (resulta ruidoso) —
            # sólo el indicador de actividad. El JSON completo se
            # parsea al final y se presenta como antes.
            token_state = {"chars": 0, "bursts": 0}

            def _on_token(chunk: str) -> None:
                token_state["chars"] += len(chunk)
                token_state["bursts"] += 1
                # Indicador discreto cada ~20 chunks para no saturar
                # la terminal pero dar feedback visible.
                if token_state["bursts"] % 20 == 0:
                    self._console.print(
                        f"[dim]  · recibidos {token_state['chars']:,} caracteres...[/dim]"
                    )

            interpretation, interp_error = self._orchestrator.interpret(
                instruction, execution, on_token=_on_token,
            )
            if interpretation is not None:
                # Resumen final del streaming antes de presentar
                self._console.print(
                    f"[dim]  · completado: {token_state['chars']:,} caracteres "
                    f"en {token_state['bursts']} chunks.[/dim]\n"
                )
                self._present_interpretation(interpretation)
            elif interp_error:
                self._console.print(
                    f"[dim yellow]No se pudo generar interpretación: "
                    f"{interp_error}[/dim yellow]"
                )

        # ── Registro en historial ──
        self._orchestrator.record_history(
            ScanRecord(
                instruction=instruction,
                outcome=ScanOutcome.EXECUTED,
                generation=generation,
                execution=execution,
                interpretation=interpretation,
                interpretation_error=interp_error,
            )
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
        # Hostnames sin resolver (is_public es None): intentamos una
        # resolución DNS *best-effort* SÓLO para reforzar el aviso. No
        # interviene en la decisión de aceptar/rechazar (ya tomada por el
        # validador sin red), por lo que el TOCTOU no es explotable: en el
        # peor caso el aviso es impreciso, nunca se ejecuta algo denegado.
        unresolved = [
            t for t in validation.targets
            if t.is_public is None and t.is_valid_target
        ]
        verdicts = {t.raw: self._resolve_hostname_publicity(t.raw) for t in unresolved}

        if any(v == "public" for v in verdicts.values()):
            # El dominio resuelve a una IP pública: mismo encuadre legal que
            # para una IP pública literal (doble confirmación).
            self._console.print("\n".join(details))
            self._console.print()
            self._console.print(
                Panel(
                    "[bold red]⚠ ATENCIÓN:[/bold red] el dominio indicado "
                    "resuelve a una dirección [bold]pública[/bold].\n\n"
                    "El escaneo de redes públicas sin autorización del "
                    "propietario puede [bold]constituir una infracción "
                    "legal[/bold] en muchas jurisdicciones. Asegúrate de tener "
                    "autorización explícita antes de proceder.",
                    title="[bold red]Objetivo público detectado (por DNS)[/bold red]",
                    border_style="red",
                )
            )
            return Confirm.ask(
                "[bold]¿Tienes autorización y deseas continuar?[/bold]",
                default=False,
            )

        if any(v is None for v in verdicts.values()):
            # No se pudo resolver: se mantiene el aviso conservador.
            details.append(
                "[bold yellow]⚠ El comando incluye un dominio/hostname sin resolver. "
                "Asegúrate de tener autorización si apunta a una IP pública.[/bold yellow]"
            )
        elif verdicts:
            # Resolvió y ninguna IP es pública.
            details.append(
                "[dim]El dominio resuelve a una dirección privada.[/dim]"
            )

        self._console.print("\n".join(details))
        self._console.print()
        return Confirm.ask("¿Ejecutar este comando?", default=False)

    @staticmethod
    def _resolve_hostname_publicity(hostname: str) -> str | None:
        """Resuelve un hostname *best-effort* para reforzar el aviso.

        La resolución NO decide si el comando se acepta o rechaza (eso lo hace
        el validador de forma determinista y sin red); sólo sirve para elevar
        el nivel de advertencia mostrado al operador antes de confirmar.

        Returns:
            "public"  si alguna IP resuelta es global (pública),
            "private" si resuelve y ninguna IP resuelta es pública,
            None      si la resolución DNS falla (se mantiene el aviso por
                      defecto).
        """
        try:
            infos = socket.getaddrinfo(hostname, None)
        except (socket.gaierror, OSError, UnicodeError):
            return None
        addresses = {info[4][0] for info in infos}
        if not addresses:
            return None
        for addr in addresses:
            try:
                if ipaddress.ip_address(addr).is_global:
                    return "public"
            except ValueError:
                continue
        return "private"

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
                "el escaneo que quieres realizar.\n\n"
                "Comandos: [bold]:history[/bold] · [bold]:clear[/bold] · "
                "[bold]:help[/bold] · [bold]exit[/bold]",
                border_style="cyan",
            )
        )
