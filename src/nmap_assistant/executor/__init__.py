"""Ejecutor Nmap.

Lanza el comando validado contra el objetivo de red. En la iteración 2
implementa la ejecución básica con captura estructurada de la salida. En la
iteración 6 se completará el manejo robusto de la interrupción segura del
escaneo (RF-11).
"""

from nmap_assistant.executor.executor import (
    ExecutionError,
    ExecutionResult,
    NmapExecutor,
)

__all__ = ["ExecutionError", "ExecutionResult", "NmapExecutor"]
