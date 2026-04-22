"""Orquestador central.

Coordina el flujo de operación del sistema: recibe la instrucción desde la CLI,
la envía al módulo LLM para generar el comando Nmap, delega su verificación en
el validador y, tras la confirmación del usuario, ordena su ejecución.
Implementa también el ciclo de re-generación (RF-02) y el mecanismo de
rate limiting (RS-08).

Pendiente de implementación en iteración 2.
"""
