"""Modelo de datos del historial de sesión.

Cubre RF-07 (registro de instrucciones, comandos, resultados e
interpretaciones) y RS-04 (registro de comandos ejecutados con marca
temporal para auditoría posterior). El historial vive en memoria durante
la sesión; opcionalmente se persiste como JSONL en disco para auditoría.

Decisiones de diseño:
- Se distingue entre 'aceptado' y 'rechazado': los comandos rechazados
  por el validador también quedan registrados (CU-02), aunque NO se
  envían al LLM como contexto conversacional (sólo los aceptados aportan
  valor para refinar escaneos).
- Cada entrada lleva marca temporal monotónica + UTC. La monotónica es
  útil para ordenar; la UTC para mostrar al usuario.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum


class EntryStatus(str, Enum):
    """Estado de una entrada del historial."""

    EXECUTED = "executed"
    REJECTED_BY_VALIDATOR = "rejected_by_validator"
    REJECTED_BY_USER = "rejected_by_user"
    GENERATION_FAILED = "generation_failed"
    REGENERATION_EXHAUSTED = "regeneration_exhausted"


@dataclass(frozen=True)
class HistoryEntry:
    """Una entrada del historial de sesión.

    Attributes:
        timestamp: Instante UTC de la entrada.
        instruction: Instrucción del usuario en lenguaje natural.
        command: Comando Nmap final (vacío si no se llegó a generar).
        status: Estado del intento.
        nmap_output: Salida bruta de Nmap (sólo si se ejecutó).
        summary: Resumen de la interpretación (sólo si la hubo).
        rejection_reason: Motivo del rechazo (sólo si aplica).
        discovered: Datos estructurados extraídos de la salida (hosts y
            puertos). Se usa para enriquecer el contexto conversacional
            del siguiente turno (RF-10).
        script_output: Sección "Host script results" en bruto, recortada
            si es demasiado larga. Contiene la información variable que
            generan los scripts NSE (usuarios SMB, certificados,
            banners, etc.) y se pasa al LLM en el contexto.
    """

    timestamp: datetime
    instruction: str
    command: str = ""
    status: EntryStatus = EntryStatus.GENERATION_FAILED
    nmap_output: str = ""
    summary: str = ""
    rejection_reason: str = ""
    discovered: list[dict] = field(default_factory=list)
    script_output: str = ""

    @property
    def is_successful(self) -> bool:
        """True si la entrada corresponde a un escaneo ejecutado."""
        return self.status == EntryStatus.EXECUTED

    def to_dict(self) -> dict:
        """Serialización para persistencia JSONL."""
        return {
            "timestamp": self.timestamp.isoformat(),
            "instruction": self.instruction,
            "command": self.command,
            "status": self.status.value,
            "nmap_output": self.nmap_output,
            "summary": self.summary,
            "rejection_reason": self.rejection_reason,
            "discovered": self.discovered,
            "script_output": self.script_output,
        }

    @classmethod
    def now(
        cls,
        instruction: str,
        status: EntryStatus,
        command: str = "",
        nmap_output: str = "",
        summary: str = "",
        rejection_reason: str = "",
        discovered: list[dict] | None = None,
        script_output: str = "",
    ) -> "HistoryEntry":
        """Construye una entrada con timestamp UTC actual."""
        return cls(
            timestamp=datetime.now(timezone.utc),
            instruction=instruction,
            command=command,
            status=status,
            nmap_output=nmap_output,
            summary=summary,
            rejection_reason=rejection_reason,
            discovered=discovered or [],
            script_output=script_output,
        )


@dataclass
class SessionHistory:
    """Historial de la sesión actual.

    Mantiene la lista completa de entradas en memoria. Las consultas se
    hacen en orden cronológico inverso (más recientes primero) cuando se
    presenta al usuario.
    """

    entries: list[HistoryEntry] = field(default_factory=list)

    def add(self, entry: HistoryEntry) -> None:
        """Añade una entrada al final del historial."""
        self.entries.append(entry)

    def successful_entries(self) -> list[HistoryEntry]:
        """Devuelve sólo las entradas correspondientes a escaneos ejecutados.

        Útil para construir el contexto conversacional, donde sólo los
        escaneos exitosos aportan información valiosa al modelo.
        """
        return [e for e in self.entries if e.is_successful]

    def latest(self, n: int) -> list[HistoryEntry]:
        """Devuelve las n entradas más recientes en orden cronológico."""
        if n <= 0:
            return []
        return self.entries[-n:]

    def clear(self) -> None:
        """Vacía el historial."""
        self.entries.clear()

    def __len__(self) -> int:
        return len(self.entries)
