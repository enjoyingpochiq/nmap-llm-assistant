"""Validador de comandos.

Actúa como capa de seguridad entre la generación del comando por el LLM y su
ejecución. Aplica tres comprobaciones:

- Sintáctica (RS-05): el comando debe ser estructuralmente Nmap.
- De flags (RS-01): todas las opciones deben pertenecer a la lista blanca.
- De rangos (RS-03): la IP objetivo debe estar dentro de los rangos permitidos.

Calcula además el nivel de riesgo estimado (RF-09) y detecta si el comando
requiere privilegios de superusuario (RS-06).

Pendiente de implementación en iteración 3.
"""
