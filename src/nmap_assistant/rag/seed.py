"""Corpus semilla del RAG: carga de ejemplos curados y etiquetado de
requisitos de seguridad.

Cada par (instrucción, comando) se etiqueta automáticamente reutilizando
la lógica del validador y la configuración POR DEFECTO, de modo que la
metadata refleje si el comando es válido tal cual ("default") o si
necesita habilitar flags o categorías NSE ("extended"). El RAG usa esa
metadata para inyectar como ejemplo únicamente lo que la configuración
activa permite (filtrado *config-aware* en la recuperación).
"""

from __future__ import annotations

import json
import logging
import os
import shlex
from datetime import datetime, timezone
from pathlib import Path

from nmap_assistant.config.model import SecurityConfig
from nmap_assistant.feedback import CorrectionExample
from nmap_assistant.validator.validator import CommandValidator

logger = logging.getLogger(__name__)

# Categorías NSE peligrosas. Coincide con la lista de
# CommandValidator._validate_nse_categories.
_DANGEROUS_NSE = frozenset(
    {"intrusive", "exploit", "vuln", "dos", "brute", "malware", "external"}
)

# Variable de entorno para sobrescribir la ruta del corpus semilla.
_SEED_PATH_ENV = "NMAP_ASSISTANT_RAG_SEED"


def default_seed_path() -> Path:
    """Ruta por defecto del corpus semilla.

    Prioridad: variable de entorno ``NMAP_ASSISTANT_RAG_SEED``; en su
    defecto, ``datasets/rag_seed.jsonl`` en la raíz del repositorio
    (resuelta de forma relativa al paquete, válida en instalación
    editable). Si no existe, ``load_seed_corpus`` simplemente no siembra.
    """
    env = os.environ.get(_SEED_PATH_ENV)
    if env:
        return Path(env)
    # src/nmap_assistant/rag/seed.py -> parents: rag, nmap_assistant, src, raíz
    return Path(__file__).resolve().parents[3] / "datasets" / "rag_seed.jsonl"


def _flag_allowed(flag: str, allowed: frozenset[str] | set[str]) -> bool:
    """Replica la comprobación por-flag de ``CommandValidator._validate_flags``."""
    base = CommandValidator._flag_base(flag)
    if "=" in base:
        base = base.split("=", 1)[0]
    if base.startswith("-") and len(base) >= 2:
        if base in allowed:
            return True
        prefix_2 = base[:2]
        if prefix_2 in allowed and len(base) > 2 and not base[2].isalpha():
            return True
        if base == "-p-" and "-p-" in allowed:
            return True
    return base in allowed


def _flag_base_name(flag: str) -> str:
    base = CommandValidator._flag_base(flag)
    return base.split("=", 1)[0] if "=" in base else base


def _nse_categories(argv: list[str]) -> list[str]:
    """Extrae las categorías referenciadas en ``--script`` (réplica del parseo
    del validador)."""
    script_arg = None
    for i, tok in enumerate(argv):
        if tok == "--script" and i + 1 < len(argv):
            script_arg = argv[i + 1]
            break
        if tok.startswith("--script="):
            script_arg = tok.split("=", 1)[1]
            break
    if script_arg is None:
        return []
    return [t.strip().lower() for t in script_arg.split(",") if t.strip()]


def classify_requirements(
    command: str, config: SecurityConfig | None = None
) -> tuple[str, tuple[str, ...], tuple[str, ...]]:
    """Clasifica un comando según los requisitos de seguridad.

    Returns:
        (tier, requires_flags, requires_nse), donde ``tier`` es
        "default" o "extended".
    """
    config = config or SecurityConfig()
    try:
        argv = shlex.split(command, posix=True)
    except ValueError:
        return ("default", (), ())

    flags = [t for t in argv[1:] if t.startswith("-")]
    allowed_flags = config.allowed_flags
    allowed_nse = config.allowed_nse_categories

    req_flags: list[str] = []
    for f in flags:
        if not _flag_allowed(f, allowed_flags):
            base = _flag_base_name(f)
            if base not in req_flags:
                req_flags.append(base)

    req_nse: list[str] = []
    for cat in _nse_categories(argv):
        if cat in _DANGEROUS_NSE and cat not in allowed_nse and cat not in req_nse:
            req_nse.append(cat)

    tier = "extended" if (req_flags or req_nse) else "default"
    return (tier, tuple(req_flags), tuple(req_nse))


def load_seed_corpus(index, path, *, only_if_empty: bool = False) -> int:
    """Carga el corpus semilla (formato JSONL) en el índice semántico.

    Args:
        index: ``SemanticIndex`` destino.
        path: Ruta al fichero JSONL con objetos ``{"instruction", "command"}``.
        only_if_empty: Si True, no hace nada si el índice ya tiene entradas
            (útil para auto-sembrar solo la primera vez).

    Returns:
        Número de ejemplos indexados.
    """
    path = Path(path)
    if not path.exists():
        logger.warning("Corpus semilla no encontrado: %s", path)
        return 0
    if only_if_empty and len(index) > 0:
        logger.info("Índice no vacío (%d); se omite la siembra.", len(index))
        return 0

    count = 0
    with path.open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                rec = json.loads(line)
                instruction = rec["instruction"]
                command = rec["command"]
            except (json.JSONDecodeError, KeyError):
                logger.warning("Línea de semilla inválida ignorada: %s", line[:80])
                continue
            tier, req_flags, req_nse = classify_requirements(command)
            example = CorrectionExample(
                instruction=instruction,
                command=command,
                timestamp=datetime.now(timezone.utc),
                tier=tier,
                requires_flags=req_flags,
                requires_nse=req_nse,
            )
            try:
                index.index(example)
                count += 1
            except Exception as e:  # noqa: BLE001
                logger.warning("No se pudo indexar semilla (%s): %s", e, instruction[:60])

    logger.info("Corpus semilla cargado: %d ejemplos desde %s", count, path)
    return count
