FROM python:3.11-slim

# Metadatos
LABEL maintainer="Alejandro Juan Hervás Vogt"
LABEL description="Asistente Nmap con LLMs locales — contenedor de la aplicación"

# ─── Dependencias del sistema ────────────────────────────────
# Nmap se instala dentro del mismo contenedor que la aplicación para que
# el ejecutor pueda invocarlo directamente sin redes adicionales.
# libreadline + libncursesw permiten que input() procese correctamente
# Backspace, flechas y el historial dentro de la sesión interactiva.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        ca-certificates \
        libreadline8 \
        libncursesw6 \
    && rm -rf /var/lib/apt/lists/*

# Variables de entorno para que la sesión interactiva funcione bien:
# - PYTHONUNBUFFERED: evita buffering de stdout/stderr.
# - TERM: garantiza un terminal con capacidades suficientes.
# - PYTHONIOENCODING: fuerza UTF-8 en stdin/stdout.
ENV PYTHONUNBUFFERED=1 \
    PYTHONIOENCODING=UTF-8 \
    TERM=xterm-256color

WORKDIR /app

# ─── Instalación de la aplicación ────────────────────────────
# Se copia primero sólo pyproject.toml para aprovechar la caché de Docker
# cuando sólo cambia el código fuente.
COPY pyproject.toml ./
COPY src/ ./src/

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e .

# Directorios persistidos mediante volúmenes
RUN mkdir -p /app/logs /app/exports /app/sessions /app/config

# ─── Decisión de diseño: ejecución como root ─────────────────
# El contenedor corre como root porque varios escaneos de Nmap requieren
# privilegios de superusuario para funcionar plenamente:
#   - Detección de sistema operativo (-O), que utiliza TCP/IP fingerprinting.
#   - Escaneos SYN sigilosos (-sS) y UDP raw (-sU), que necesitan sockets raw.
#   - Modos avanzados de detección de versiones que requieren capacidades de
#     bajo nivel.
#
# Aunque NET_RAW y NET_ADMIN se conceden vía cap_add en docker-compose,
# Nmap comprueba explícitamente getuid() == 0 para algunas funciones, por
# lo que las capacidades por sí solas no son suficientes.
#
# La advertencia al usuario sobre el uso de privilegios elevados (RS-06)
# se gestiona en la capa de la aplicación (validador), informándole antes
# de ejecutar cualquier comando que requiera privilegios.
USER root

# Punto de entrada por defecto: la CLI interactiva
ENTRYPOINT ["nmap-assistant"]
