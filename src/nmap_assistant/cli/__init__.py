"""Interfaz de línea de comandos (CLI).

Punto único de contacto entre el usuario y el sistema. En la iteración 2
implementa el bucle interactivo básico. En iteraciones posteriores se
añadirán el aviso legal (CU-05), modo de configuración (CU-06), modo
dry-run (CU-03), consulta de historial (CU-02) y exportación (CU-04).
"""

from nmap_assistant.cli.interactive import InteractiveCLI

__all__ = ["InteractiveCLI"]
