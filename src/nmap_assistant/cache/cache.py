"""Caché exacta de generaciones de comandos.

Evita llamadas innecesarias al LLM cuando el usuario repite una
instrucción que ya generó un comando válido durante la sesión. Es un
mecanismo simple por memorización: clave = instrucción normalizada,
valor = último comando válido que se generó para esa instrucción.

Decisiones de diseño:

- Persistencia OPCIONAL en disco entre sesiones. Permite que las
  generaciones cacheadas sobrevivan al reinicio del contenedor, lo que
  multiplica el beneficio en hardware CPU-only donde cada generación
  cuesta 30-90 s. La invalidación se hace por hash de la configuración
  de seguridad relevante (flags permitidos, redes); si cambia, la caché
  se considera obsoleta y se ignora.

- La normalización de la clave es deliberadamente conservadora: se
  recortan espacios y se pasa a minúsculas, pero NO se normaliza
  semánticamente. "escanea localhost" y "escanéame localhost" se
  consideran distintos. Esto es intencional: la caché semántica con
  embeddings es un componente aparte (solo perfil GPU).

- Cuando la caché impacta, el comando devuelto todavía pasa por el
  validador. La caché ahorra inferencia LLM, NO seguridad: si la
  configuración cambió de modo que un comando antes válido ahora no lo
  es, el validador lo rechazará igual.
"""

from __future__ import annotations

import hashlib
import json
import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from nmap_assistant.config import SecurityConfig

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class CacheHit:
    """Resultado de una consulta exitosa a la caché.

    Attributes:
        command: Comando Nmap que se generó originalmente.
        cached_at: Cuándo se guardó la entrada (UTC).
        hits: Cuántas veces se ha reutilizado.
    """

    command: str
    cached_at: datetime
    hits: int = 0


@dataclass
class _CacheEntry:
    """Entrada interna de la caché (mutable, persistible)."""

    command: str
    cached_at: str  # ISO datetime
    hits: int = 0


@dataclass
class CommandCache:
    """Caché de generaciones exitosas (instrucción → comando).

    Args:
        persistence_path: Si se indica, la caché se serializa a este
            fichero JSON tras cada inserción y se restaura al construirse.
            Si es None, la caché es exclusivamente en memoria.
        config_fingerprint: Hash del estado relevante de la configuración
            de seguridad. Si al cargar de disco el fingerprint persistido
            no coincide, las entradas se descartan (la configuración ha
            cambiado y los comandos cacheados podrían ya no validar).
    """

    persistence_path: Path | None = None
    config_fingerprint: str = ""

    # ── Estado interno (no parámetros) ──
    _entries: dict[str, _CacheEntry] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.persistence_path is not None:
            self._load_from_disk()

    # ─── API pública ─────────────────────────────────────────
    def lookup(self, instruction: str) -> CacheHit | None:
        """Busca un comando cacheado para la instrucción dada.

        Returns:
            CacheHit si hay impacto, None en caso contrario. La consulta
            incrementa el contador de hits y, si la persistencia está
            activa, se serializa.
        """
        key = self._normalize(instruction)
        entry = self._entries.get(key)
        if entry is None:
            return None
        entry.hits += 1
        self._save_to_disk()
        return CacheHit(
            command=entry.command,
            cached_at=datetime.fromisoformat(entry.cached_at),
            hits=entry.hits,
        )

    def store(self, instruction: str, command: str) -> None:
        """Registra un comando exitoso en la caché.

        Si ya existía una entrada para la misma instrucción, se sobrescribe
        con el nuevo comando y se conserva el contador de hits.
        """
        key = self._normalize(instruction)
        existing = self._entries.get(key)
        hits = existing.hits if existing else 0
        self._entries[key] = _CacheEntry(
            command=command,
            cached_at=datetime.now(timezone.utc).isoformat(),
            hits=hits,
        )
        self._save_to_disk()

    def invalidate(self, instruction: str) -> bool:
        """Elimina una entrada concreta. Devuelve True si existía."""
        key = self._normalize(instruction)
        if key in self._entries:
            del self._entries[key]
            self._save_to_disk()
            return True
        return False

    def clear(self) -> None:
        """Vacía la caché completa."""
        self._entries.clear()
        self._save_to_disk()

    def __len__(self) -> int:
        return len(self._entries)

    def stats(self) -> dict:
        """Estadísticas para depuración / presentación al usuario."""
        total_hits = sum(e.hits for e in self._entries.values())
        return {
            "entries": len(self._entries),
            "total_hits": total_hits,
            "config_fingerprint": self.config_fingerprint,
        }

    # ─── Internos ────────────────────────────────────────────
    @staticmethod
    def _normalize(instruction: str) -> str:
        """Normalización conservadora: trim + lower + colapso de espacios."""
        return " ".join(instruction.strip().lower().split())

    def _load_from_disk(self) -> None:
        if self.persistence_path is None or not self.persistence_path.exists():
            return
        try:
            with self.persistence_path.open("r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, json.JSONDecodeError) as e:
            logger.warning("Caché ilegible (%s); se ignora.", e)
            return

        stored_fp = data.get("fingerprint", "")
        if stored_fp != self.config_fingerprint:
            logger.info(
                "Fingerprint de configuración cambiado; descartando caché previa."
            )
            return

        entries = data.get("entries", {})
        for key, payload in entries.items():
            try:
                self._entries[key] = _CacheEntry(
                    command=payload["command"],
                    cached_at=payload["cached_at"],
                    hits=int(payload.get("hits", 0)),
                )
            except (KeyError, TypeError, ValueError):
                continue

    def _save_to_disk(self) -> None:
        if self.persistence_path is None:
            return
        payload = {
            "fingerprint": self.config_fingerprint,
            "entries": {
                key: {
                    "command": entry.command,
                    "cached_at": entry.cached_at,
                    "hits": entry.hits,
                }
                for key, entry in self._entries.items()
            },
        }
        try:
            self.persistence_path.parent.mkdir(parents=True, exist_ok=True)
            with self.persistence_path.open("w", encoding="utf-8") as f:
                json.dump(payload, f, ensure_ascii=False, indent=2)
        except OSError as e:
            logger.warning("No se pudo persistir la caché: %s", e)


def compute_config_fingerprint(config: SecurityConfig) -> str:
    """Hash de los aspectos de la configuración que afectan a la
    validación de comandos.

    Cualquier cambio aquí debe invalidar la caché porque puede provocar
    que un comando antes válido deje de serlo (o viceversa).
    """
    payload = {
        "allowed_flags": sorted(config.allowed_flags),
        "allowed_networks": list(config.allowed_networks),
        "allow_public_targets": config.allow_public_targets,
        "allowed_nse_categories": sorted(config.allowed_nse_categories),
    }
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:16]
