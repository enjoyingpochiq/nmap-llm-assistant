"""Bucle de retroalimentación con few-shot dinámico.

Permite al usuario aportar señal explícita sobre la calidad de las
generaciones del LLM:

- ``mark_bad``: el último comando generado no era el deseado.
- ``correct``: el usuario aporta el comando correcto para una
  instrucción concreta.

Las correcciones se almacenan como pares ``(instrucción, comando_correcto)``
y se inyectan como ejemplos few-shot en el prompt de generación de
turnos posteriores. NO se reentrena el modelo: se aumenta el prompt
con ejemplos relevantes. Esta técnica se conoce como "few-shot dynamic
prompting" o "in-context learning".

Decisiones de diseño:

- La selección de qué ejemplos incluir se hace por **recencia**: los N
  últimos pares correctores se inyectan en el prompt, sin filtrado
  semántico. La selección semántica (recuperar los ejemplos más
  parecidos a la instrucción actual) es propia del módulo RAG y
  requiere embeddings, por lo que pertenece al perfil GPU.

- Las correcciones se persisten a disco como JSONL para sobrevivir a
  reinicios. El operador puede inspeccionar y editar el fichero
  manualmente.

- La inyección queda capada a un número máximo de ejemplos para evitar
  inflar el prompt y degradar la latencia (especialmente importante en
  CPU). Si hay más correcciones que el cap, se conservan las más
  recientes.
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

logger = logging.getLogger(__name__)


# Máximo número de ejemplos few-shot que se inyectan en el prompt.
# Más ejemplos = más calidad potencial pero más tokens = más latencia.
DEFAULT_MAX_EXAMPLES = 3


@dataclass(frozen=True)
class CorrectionExample:
    """Par instrucción-comando aportado por el usuario o por el corpus semilla.

    Los campos ``tier`` y ``requires_*`` describen las exigencias de
    seguridad del comando y los usa el RAG para inyectar como ejemplo
    sólo lo que la configuración activa permite:

    - ``tier``: "default" si el comando es válido con la configuración por
      defecto, o "extended" si emplea flags o categorías NSE que deben
      habilitarse explícitamente.
    - ``requires_flags`` / ``requires_nse``: los flags y categorías NSE
      que no están en la lista blanca por defecto y que habría que
      autorizar para que el comando se ejecute.
    """

    instruction: str
    command: str
    timestamp: datetime
    tier: str = "default"
    requires_flags: tuple[str, ...] = ()
    requires_nse: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {
            "instruction": self.instruction,
            "command": self.command,
            "timestamp": self.timestamp.isoformat(),
            "tier": self.tier,
            "requires_flags": list(self.requires_flags),
            "requires_nse": list(self.requires_nse),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "CorrectionExample":
        return cls(
            instruction=data["instruction"],
            command=data["command"],
            timestamp=datetime.fromisoformat(data["timestamp"]),
            tier=data.get("tier", "default"),
            requires_flags=tuple(data.get("requires_flags", ())),
            requires_nse=tuple(data.get("requires_nse", ())),
        )


@dataclass
class FeedbackStore:
    """Almacén de correcciones del usuario, con persistencia opcional.

    Args:
        persistence_path: Si se indica, las correcciones se serializan a
            este fichero JSONL. Si es None, viven sólo en memoria.
        max_examples_in_prompt: Tope máximo de ejemplos few-shot a
            inyectar en cada llamada al LLM.
    """

    persistence_path: Path | None = None
    max_examples_in_prompt: int = DEFAULT_MAX_EXAMPLES

    # Pares en orden cronológico (los más recientes al final).
    _corrections: list[CorrectionExample] = field(default_factory=list)
    # Contador de "malos" sin corrección concreta (señal agregada).
    _negative_signals: int = 0

    def __post_init__(self) -> None:
        if self.persistence_path is not None:
            self._load_from_disk()

    # ─── API pública ─────────────────────────────────────────
    def add_correction(self, instruction: str, command: str) -> None:
        """Registra que el comando correcto para una instrucción es el
        que el usuario ha indicado.
        """
        example = CorrectionExample(
            instruction=instruction.strip(),
            command=command.strip(),
            timestamp=datetime.now(timezone.utc),
        )
        self._corrections.append(example)
        self._save_to_disk()
        logger.info("Corrección registrada para: %s", instruction[:60])

    def mark_bad(self) -> None:
        """Incrementa la señal negativa agregada.

        Útil cuando el usuario no quiere o no puede aportar el comando
        correcto, pero sí señalar que el último no era válido. Se usa
        para métricas y monitorización.
        """
        self._negative_signals += 1
        self._save_to_disk()

    def latest_examples(self, limit: int | None = None) -> list[CorrectionExample]:
        """Devuelve los ejemplos más recientes para inyectar en el prompt.

        Args:
            limit: Tope a aplicar. Si es None, se usa el cap configurado.
        """
        cap = limit if limit is not None else self.max_examples_in_prompt
        if cap <= 0 or not self._corrections:
            return []
        return list(self._corrections[-cap:])

    def stats(self) -> dict:
        return {
            "corrections": len(self._corrections),
            "negative_signals": self._negative_signals,
        }

    def clear(self) -> None:
        """Vacía todas las correcciones almacenadas."""
        self._corrections.clear()
        self._negative_signals = 0
        self._save_to_disk()

    # ─── Persistencia ────────────────────────────────────────
    def _load_from_disk(self) -> None:
        if self.persistence_path is None or not self.persistence_path.exists():
            return
        try:
            with self.persistence_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            logger.warning("Feedback ilegible (%s); se ignora.", e)
            return

        try:
            self._corrections = [
                CorrectionExample.from_dict(item)
                for item in data.get("corrections", [])
            ]
            self._negative_signals = int(data.get("negative_signals", 0))
        except (KeyError, ValueError, TypeError):
            logger.warning("Feedback en formato inesperado; descartado.")
            self._corrections = []
            self._negative_signals = 0

    def _save_to_disk(self) -> None:
        if self.persistence_path is None:
            return
        payload = {
            "corrections": [c.to_dict() for c in self._corrections],
            "negative_signals": self._negative_signals,
        }
        try:
            self.persistence_path.parent.mkdir(parents=True, exist_ok=True)
            with self.persistence_path.open("w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
        except OSError as e:
            logger.warning("No se pudo persistir el feedback: %s", e)


def build_fewshot_block(examples: list[CorrectionExample]) -> str:
    """Construye el bloque ``<user_corrections>`` para inyectar en el prompt.

    Devuelve cadena vacía si no hay ejemplos. El formato usa etiquetas
    XML ligeras coherentes con el resto de bloques que ya manejamos
    (conversación, descubierto, etc.).
    """
    if not examples:
        return ""

    lines = [
        "<user_corrections>",
        "Examples of past corrections provided by the user.",
        "These pairs show how the user expected specific instructions",
        "to be translated into Nmap commands. Apply the same style and",
        "preferences when the current instruction matches a similar pattern.",
    ]
    for ex in examples:
        lines.append(
            f'  <pair instruction="{_escape_attr(ex.instruction)}" '
            f'command="{_escape_attr(ex.command)}"/>'
        )
    lines.append("</user_corrections>")
    return "\n".join(lines)


def _escape_attr(text: str) -> str:
    """Escapa comillas dobles dentro de atributos XML."""
    return text.replace('"', "&quot;").replace("\n", " ")
