"""Gestor de la memoria a largo plazo del asistente."""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path
from typing import TYPE_CHECKING

# Usamos TYPE_CHECKING para evitar importaciones circulares en tiempo de ejecución
if TYPE_CHECKING:
    from nmap_assistant.history.model import SessionHistory

logger = logging.getLogger(__name__)


class KnowledgeManager:
    """Gestiona la base de conocimientos del asistente.

    Implementa caché exacta (O(1)) para evitar la llamada al LLM en
    consultas idénticas, y memoria Few-Shot para inyectar ejemplos de
    éxito en el prompt, mejorando la precisión.

    Args:
        path: Ruta del fichero JSON donde se persistirá el conocimiento.
            Se crea si no existe.
    """

    def __init__(self, path: Path) -> None:
        self.path = path
        self.memory: dict[str, str] = self._load_memory()

    # ─── Persistencia ────────────────────────────────────────────

    def _load_memory(self) -> dict[str, str]:
        """Carga la memoria desde el disco de forma segura."""
        if not self.path.exists():
            return {}
        try:
            with self.path.open("r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.warning("No se pudo cargar la memoria de conocimiento: %s", e)
            return {}

    def _save_memory(self) -> None:
        """Guarda la memoria en disco. No bloquea en caso de error I/O."""
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            with self.path.open("w", encoding="utf-8") as f:
                json.dump(self.memory, f, indent=4, ensure_ascii=False)
        except OSError as e:
            logger.warning("No se pudo persistir la memoria de conocimiento: %s", e)

    # ─── Generación de firmas (Keys) ─────────────────────────────

    def _normalize_text(self, text: str) -> str:
        """Normaliza la instrucción para maximizar los aciertos en caché."""
        text = text.lower().strip()
        # Elimina puntuación básica para que "¡analiza vulnerabilidades!" 
        # y "analiza vulnerabilidades" hagan match.
        text = re.sub(r'[^\w\s]', '', text)
        return re.sub(r'\s+', ' ', text)

    def _extract_ports_signature(self, discovered: list[dict]) -> str:
        """Crea una firma única basada en los puertos descubiertos."""
        ports = set()
        for host in discovered:
            for port in host.get("ports", []):
                # Omitimos puertos explícitamente cerrados si existieran en el JSON
                if port.get("state", "open") in ("open", "unknown"):
                    ports.add(str(port.get("number")))
        
        if not ports:
            return "no_ports"
        return "_".join(sorted(list(ports)))

    def _generate_key(self, instruction: str, discovered: list[dict]) -> str:
        """Genera la clave de búsqueda que une intención y contexto técnico."""
        norm_inst = self._normalize_text(instruction)
        ports_sig = self._extract_ports_signature(discovered)
        return f"{norm_inst}|[PORTS:{ports_sig}]"

    # ─── Operaciones principales ─────────────────────────────────

    def get_cached_command(self, instruction: str, history: SessionHistory) -> str | None:
        """Recupera un comando de la caché exacta si existe.

        Si la instrucción actual, aplicada al contexto de puertos actual,
        ya se resolvió con éxito en el pasado, se devuelve el comando.
        """
        if not history.entries:
            return None

        last_entry = history.entries[-1]
        key = self._generate_key(instruction, last_entry.discovered)

        cached = self.memory.get(key)
        if cached:
            logger.info("Caché hit (O(1)): Reutilizando comando para '%s'", key)
        return cached

    def get_few_shot_context(self) -> str:
        """Devuelve ejemplos exitosos para inyectar en el System Prompt.

        Toma los últimos ejemplos aprendidos para dar contexto al modelo
        sin exceder el límite de tokens.
        """
        if not self.memory:
            return ""

        # Tomamos un máximo de 3 ejemplos para no saturar la ventana de contexto
        examples = list(self.memory.items())[-3:]
        context = "\n\n=== EJEMPLOS DE COMANDOS PREVIOS EXITOSOS ===\n"
        for key, cmd in examples:
            instr = key.split('|')[0]
            context += f"- Instrucción: {instr}\n  Comando sugerido: {cmd}\n"
        return context

    def learn(self, instruction: str, discovered: list[dict], command: str) -> None:
        """Almacena un comando validado y exitoso en la memoria persistente."""
        key = self._generate_key(instruction, discovered)

        if self.memory.get(key) != command:
            self.memory[key] = command
            self._save_memory()
            logger.info("Aprendizaje registrado: %s", key)