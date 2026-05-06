"""Ejecutor Nmap.

Lanza el comando validado contra el objetivo de red y captura su salida.
También expone un parser ligero (parser.py) que extrae información
estructurada de la salida estándar para enriquecer el contexto
conversacional.
"""

from nmap_assistant.executor.executor import (
    ExecutionError,
    ExecutionResult,
    NmapExecutor,
)
from nmap_assistant.executor.parser import (
    HostInfo,
    NmapParsedOutput,
    PortInfo,
    parse_nmap_output,
)

__all__ = [
    "ExecutionError",
    "ExecutionResult",
    "HostInfo",
    "NmapExecutor",
    "NmapParsedOutput",
    "PortInfo",
    "parse_nmap_output",
]
