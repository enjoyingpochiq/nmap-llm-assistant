FROM python:3.11-slim

# Metadatos
LABEL maintainer="Alejandro Juan Hervás Vogt"
LABEL description="Asistente Nmap con LLMs locales — contenedor de la aplicación"

# ─── Dependencias del sistema ────────────────────────────────
# Nmap se instala dentro del mismo contenedor que la aplicación para que
# el ejecutor pueda invocarlo directamente sin redes adicionales.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ─── Usuario no privilegiado ─────────────────────────────────
# Se crea un usuario sin privilegios para la ejecución general.
# Para escaneos que requieran sockets raw (RS-06), se documentará en el
# manual el uso de capacidades específicas.
RUN useradd --create-home --shell /bin/bash appuser

WORKDIR /app

# ─── Instalación de la aplicación ────────────────────────────
# Se copia primero sólo pyproject.toml para aprovechar la caché de Docker
# cuando sólo cambia el código fuente.
COPY pyproject.toml ./
COPY src/ ./src/

RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e .

# Directorios persistidos mediante volúmenes
RUN mkdir -p /app/logs /app/exports /app/sessions /app/config \
    && chown -R appuser:appuser /app

USER appuser

# Punto de entrada por defecto: la CLI interactiva
ENTRYPOINT ["nmap-assistant"]
