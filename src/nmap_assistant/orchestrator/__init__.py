"""Orquestador central.

Coordina el flujo de operación del sistema. En la iteración 2 implementa el
ciclo básico de CU-01 (instrucción → generación → validación → confirmación
→ ejecución). En iteraciones posteriores se le añadirán el ciclo de
re-generación (RF-02), la interpretación de resultados, el rate limiting
(RS-08) y el contexto conversacional (RF-10).
"""

from nmap_assistant.orchestrator.orchestrator import (
    Orchestrator,
    ScanOutcome,
    ScanRecord,
)

__all__ = ["Orchestrator", "ScanOutcome", "ScanRecord"]
