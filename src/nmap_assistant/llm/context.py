"""Gestor de contexto conversacional para el LLM.

Implementa la estrategia descrita en el Capítulo 4 del TFG:

- El system prompt siempre está presente (fijo, no se trunca).
- Los N turnos más recientes se incluyen literalmente, con sus datos
  estructurados (hosts, puertos) y la sección "Host script results" en
  bruto (recortada).
- Los turnos más antiguos se comprimen en un resumen breve.

Antes de incluir cualquier salida bruta de scripts NSE en el contexto,
se aplica el enmascaramiento de credenciales (RNF-09): aunque la salida
no se persista directamente, sí pasa al LLM, y éste podría reflejarla en
sus respuestas.
"""

from __future__ import annotations

from dataclasses import dataclass

from nmap_assistant.history.audit import redact_sensitive
from nmap_assistant.history.model import HistoryEntry, SessionHistory


# Presupuesto de tokens para el contexto conversacional (excluyendo
# system prompt y respuesta). LLaMA 3 8B tiene ~8K tokens de ventana;
# dejamos ~2.5K para system prompt y ~1K para la respuesta.
DEFAULT_CONTEXT_TOKEN_BUDGET = 4500

# Caracteres por token estimados (aproximación conservadora).
_CHARS_PER_TOKEN = 4

# Turnos recientes que se incluyen siempre literalmente, antes incluso
# de aplicar el presupuesto de tokens.
DEFAULT_RECENT_TURNS = 3


@dataclass
class ContextBuilder:
    """Construye el bloque <conversation_history> a partir del historial.

    Args:
        token_budget: Presupuesto aproximado de tokens disponibles.
        recent_turns: Número de turnos recientes que se incluyen siempre,
            independientemente del presupuesto.
    """

    token_budget: int = DEFAULT_CONTEXT_TOKEN_BUDGET
    recent_turns: int = DEFAULT_RECENT_TURNS

    def build(self, history: SessionHistory) -> str:
        """Construye el contexto a partir del historial actual.

        Returns:
            Cadena con el bloque ``<conversation_history>...</conversation_history>``,
            o cadena vacía si no hay turnos previos relevantes.
        """
        successful = history.successful_entries()
        if not successful:
            return ""

        # ── Particionar entre 'antiguos' y 'recientes' ──
        if len(successful) <= self.recent_turns:
            old, recent = [], successful
        else:
            split = len(successful) - self.recent_turns
            old, recent = successful[:split], successful[split:]

        sections: list[str] = []

        if old:
            summary = self._summarize_old(old)
            sections.append(f"<earlier_turns_summary>\n{summary}\n</earlier_turns_summary>")

        for i, entry in enumerate(recent, start=1):
            sections.append(self._format_turn(entry, index=len(old) + i))

        body = "\n\n".join(sections)
        block = f"<conversation_history>\n{body}\n</conversation_history>"

        # ── Aplicar presupuesto de tokens recortando turnos antiguos ──
        # Si el bloque excede el presupuesto, eliminamos turnos antiguos
        # uno por uno hasta encajar (los recientes son intocables).
        while self._estimate_tokens(block) > self.token_budget and old:
            old = old[1:]
            sections = []
            if old:
                summary = self._summarize_old(old)
                sections.append(
                    f"<earlier_turns_summary>\n{summary}\n</earlier_turns_summary>"
                )
            for i, entry in enumerate(recent, start=1):
                sections.append(self._format_turn(entry, index=len(old) + i))
            body = "\n\n".join(sections)
            block = f"<conversation_history>\n{body}\n</conversation_history>"

        return block

    # ─── Auxiliares ──────────────────────────────────────────
    @staticmethod
    def _format_turn(entry: HistoryEntry, index: int) -> str:
        """Formatea un turno para incluirlo literalmente en el contexto.

        Incluye:
        - instruction: la instrucción original del usuario.
        - command: el comando Nmap ejecutado.
        - discovered: hosts y puertos en formato XML ligero, fáciles de
          consumir por el modelo en el turno siguiente.
        - script_output: la sección "Host script results" en bruto,
          ya redactada para enmascarar credenciales (RNF-09).
        - summary: resumen del LLM del turno anterior.
        """
        lines = [
            f'<turn index="{index}">',
            f"  <instruction>{entry.instruction}</instruction>",
            f"  <command>{entry.command}</command>",
        ]

        if entry.discovered:
            lines.append("  <discovered>")
            for host in entry.discovered:
                addr = host.get("address", "")
                hostname = host.get("hostname", "")
                attrs = f'address="{addr}"'
                if hostname:
                    attrs += f' hostname="{hostname}"'
                lines.append(f"    <host {attrs}>")
                for port in host.get("ports", []):
                    p_attrs = (
                        f'number="{port.get("number", "")}" '
                        f'protocol="{port.get("protocol", "")}" '
                        f'state="{port.get("state", "")}"'
                    )
                    service = port.get("service", "")
                    version = port.get("version", "")
                    if service:
                        p_attrs += f' service="{service}"'
                    if version:
                        # Escapar comillas dobles dentro del atributo
                        version_safe = version.replace('"', "&quot;")
                        p_attrs += f' version="{version_safe}"'
                    lines.append(f"      <port {p_attrs}/>")
                lines.append("    </host>")
            lines.append("  </discovered>")

        if entry.script_output:
            # Enmascarado por seguridad antes de pasar al LLM (RNF-09).
            safe = redact_sensitive(entry.script_output)
            lines.append("  <script_findings>")
            lines.append(safe)
            lines.append("  </script_findings>")

        if entry.summary:
            lines.append(f"  <summary>{entry.summary}</summary>")
        lines.append("</turn>")
        return "\n".join(lines)

    @staticmethod
    def _summarize_old(entries: list[HistoryEntry]) -> str:
        """Resume turnos antiguos en una línea cada uno.

        El resumen es deliberadamente conciso: comando + resumen breve.
        """
        out = []
        for entry in entries:
            line = f"- {entry.command}"
            if entry.summary:
                # Recortamos el summary a un máximo razonable para
                # mantener la compresión.
                snippet = entry.summary[:200]
                if len(entry.summary) > 200:
                    snippet += "..."
                line += f" → {snippet}"
            out.append(line)
        return "\n".join(out)

    @staticmethod
    def _estimate_tokens(text: str) -> int:
        """Estimación grosera de tokens basada en longitud en caracteres."""
        return len(text) // _CHARS_PER_TOKEN
