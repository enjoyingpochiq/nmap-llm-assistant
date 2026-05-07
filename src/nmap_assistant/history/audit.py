"""Persistencia del historial como log de auditoría.

Cumple RS-04 (registro estructurado de operaciones) escribiendo cada
entrada del historial como una línea JSON en un fichero JSONL. El
formato es append-only y se sincroniza tras cada escritura para no
perder datos ante un cierre brusco del proceso.

Cumple RNF-09 mediante un mecanismo simple de enmascaramiento de datos
sensibles que se aplica al output de Nmap antes de persistirlo.
"""

from __future__ import annotations

import json
import logging
import re
from pathlib import Path

from nmap_assistant.history.model import HistoryEntry

logger = logging.getLogger(__name__)


# ─── Enmascaramiento de datos sensibles (RNF-09) ─────────────
# Patrones que se aplican a la salida de Nmap antes de escribirla en el
# log. Los scripts NSE pueden volcar credenciales en distintos formatos;
# los siguientes patrones cubren los casos más comunes. La lista no es
# exhaustiva: la primera línea de defensa es no usar scripts NSE de
# credenciales sin necesidad.
_REDACTION_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # password=... / pass=... / passwd=...  (formato key=value)
    (re.compile(r"(?i)(pass(?:word|wd)?\s*[=:]\s*)\S+"), r"\1[REDACTED]"),
    # NSE smb/auth: lineas con "valid credentials" o "Login was successful"
    (
        re.compile(
            r"(?i)(login|user(?:name)?|account)\s*[=:]\s*(\S+)\s+"
            r"(?:and\s+)?(pass(?:word|wd)?)\s*[=:]\s*\S+"
        ),
        r"\1=\2 \3=[REDACTED]",
    ),
    # Authorization headers
    (re.compile(r"(?i)(authorization\s*:\s*\S+\s+)\S+"), r"\1[REDACTED]"),
    # Bearer tokens / API keys
    (re.compile(r"(?i)(bearer\s+)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(api[_-]?key\s*[=:]\s*)\S+"), r"\1[REDACTED]"),
    # Hashes NTLM/MD5/SHA visibles que NSE puede volcar
    (re.compile(r"\b[A-Fa-f0-9]{32,128}\b"), "[REDACTED-HASH]"),
    # Cookies y tokens de sesión
    (re.compile(r"(?i)(set-cookie\s*:\s*[^=]+=)\S+"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(session[_-]?(?:id|token)\s*[=:]\s*)\S+"), r"\1[REDACTED]"),
    # NTLM auth strings (formato común DOMAIN\user:hash)
    (
        re.compile(r"(\S+\\\S+:)([A-Fa-f0-9:]{20,})"),
        r"\1[REDACTED-NTLM]",
    ),
    # Private keys
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----.*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED-PRIVATE-KEY]",
    ),
]


def redact_sensitive(text: str) -> str:
    """Aplica los patrones de enmascaramiento al texto."""
    if not text:
        return text
    for pattern, replacement in _REDACTION_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


class JsonlAuditLog:
    """Log estructurado en formato JSON Lines.

    Args:
        path: Ruta del fichero. Se crea si no existe.
        redact: Si True, aplica enmascaramiento a la salida de Nmap antes
            de persistirla. Por defecto True (RNF-09).
    """

    def __init__(self, path: Path, redact: bool = True) -> None:
        self.path = path
        self.redact = redact
        # Crea el fichero y los directorios padre si no existen
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if not self.path.exists():
            self.path.touch()

    def append(self, entry: HistoryEntry) -> None:
        """Añade una entrada al log.

        En caso de error de E/S se registra y se continúa: la
        imposibilidad de auditar no debe bloquear la operación principal.
        """
        record = entry.to_dict()
        if self.redact:
            record["nmap_output"] = redact_sensitive(record.get("nmap_output", ""))
            record["summary"] = redact_sensitive(record.get("summary", ""))

        try:
            with self.path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as e:
            logger.warning("No se pudo escribir en el log de auditoría: %s", e)
