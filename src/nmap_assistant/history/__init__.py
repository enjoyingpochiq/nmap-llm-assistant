"""Gestor de historial.

Mantiene un registro en memoria de todas las operaciones realizadas durante la
sesión: instrucciones introducidas, comandos generados (tanto aceptados como
rechazados por el validador), resultados obtenidos e interpretaciones
producidas (RF-07). Persiste además un log estructurado en disco con los
comandos ejecutados (RS-04), aplicando el enmascaramiento de datos sensibles
establecido en RNF-09.

Pendiente de implementación en iteración 5.
"""
