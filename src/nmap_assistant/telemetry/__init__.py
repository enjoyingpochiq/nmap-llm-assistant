"""Telemetría agregada de sesión.

Reúne métricas operativas (coste de tokens, latencia agregada,
porcentaje de comandos aceptados, impactos de caché y RAG) en un
único colector accesible desde toda la aplicación.

Se usa para:

- Comando interactivo ``:stats`` que muestra el estado actual al
  usuario.
- Benchmarks experimentales del Capítulo 6, donde se necesita medir
  coste agregado por escenario.
"""

from nmap_assistant.telemetry.collector import (
    InferenceCost,
    TelemetryCollector,
    get_collector,
)

__all__ = ["InferenceCost", "TelemetryCollector", "get_collector"]
