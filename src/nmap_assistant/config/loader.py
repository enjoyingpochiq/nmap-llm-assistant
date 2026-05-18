"""Carga y persistencia de la configuración desde YAML.

Si el fichero de configuración no existe, se crea uno con valores por
defecto. El usuario puede editarlo para ampliar la lista blanca de flags,
añadir redes autorizadas, ajustar el rate limiting, etc.

La variable de entorno ``NMAP_ASSISTANT_PROFILE`` puede usarse para
forzar el perfil de despliegue (cpu_only o gpu_accelerated)
independientemente del valor escrito en el YAML. Esto facilita las
pruebas comparativas entre perfiles sin tener que editar la
configuración cada vez.
"""

from __future__ import annotations

import logging
import os
from pathlib import Path

import yaml

from nmap_assistant.config.model import DeploymentProfile, SecurityConfig

_DEFAULT_CONFIG_PATH = Path("/app/config/security.yaml")


def _resolve_config_path(explicit: Path | None) -> Path:
    """Resuelve la ruta del fichero de configuración con prioridades:

    1. ``explicit`` si se pasa como argumento a ``load_config``.
    2. Variable de entorno ``NMAP_ASSISTANT_CONFIG``.
    3. ``./config/security.yaml`` relativo al directorio de trabajo.
    4. ``<repo_root>/config/security.yaml`` (subiendo desde este fichero
       hasta encontrar un directorio ``config`` hermano).
    5. ``/app/config/security.yaml`` (ruta usada dentro del contenedor
       Docker, donde el directorio del proyecto se monta en /app).

    Esto permite que tanto la ejecución por Docker (donde la ruta
    "canónica" es ``/app/config/security.yaml``) como la ejecución
    directa fuera de Docker (donde el operador edita el YAML del
    repositorio clonado) usen el mismo fichero que el operador
    espera, sin que el sistema autocree silenciosamente uno nuevo
    bajo ``/app/``.

    Para escenarios complejos (CI, benchmarks con múltiples configs),
    la variable de entorno ``NMAP_ASSISTANT_CONFIG`` permite forzar
    la ruta sin depender del cwd.
    """
    if explicit is not None:
        return explicit

    env_path = os.environ.get("NMAP_ASSISTANT_CONFIG")
    if env_path:
        return Path(env_path)

    # cwd-relative
    cwd_candidate = Path.cwd() / "config" / "security.yaml"
    if cwd_candidate.exists():
        return cwd_candidate

    # repo-relative: este fichero vive en
    # <repo>/src/nmap_assistant/config/loader.py, así que el repo root
    # está cuatro niveles por encima.
    here = Path(__file__).resolve()
    repo_candidate = here.parents[3] / "config" / "security.yaml"
    if repo_candidate.exists():
        return repo_candidate

    return _DEFAULT_CONFIG_PATH

_DEFAULT_YAML_TEMPLATE = """\
# Configuración de seguridad de nmap-llm-assistant.
# Edita este fichero para personalizar las restricciones del sistema.
# Tras modificarlo, reinicia la aplicación para que los cambios surtan efecto.

# Flags adicionales que se permiten más allá de la lista blanca por defecto.
# La lista por defecto cubre los escaneos más comunes (-sS, -sV, -O, -A,
# -F, -p-, etc.). Añade aquí flags adicionales si necesitas funcionalidad
# avanzada. Ten en cuenta los riesgos de cada flag antes de añadirlo.
extra_allowed_flags: []

# Redes adicionales (en formato CIDR) que se autorizan a escanear, además
# de las redes privadas RFC 1918, loopback y link-local que están
# permitidas por defecto.
# Ejemplo:
#   - "203.0.113.0/24"   # Tu rango público asignado
extra_allowed_networks: []

# Si es true, el sistema acepta escaneos contra IPs públicas arbitrarias
# sin pedir confirmación adicional. NO RECOMENDADO: el escaneo no
# autorizado de redes públicas puede ser ilegal.
allow_public_targets: false

# Categorías adicionales de scripts NSE permitidas. Por defecto se
# permiten safe, default, discovery, version y auth. Las categorías
# intrusive, exploit, vuln, dos y brute deben habilitarse aquí
# explícitamente si las necesitas.
extra_allowed_nse_categories: []

# Intervalo mínimo en segundos entre dos escaneos consecutivos (RS-08).
# 0 desactiva el rate limiting.
rate_limit_seconds: 5.0

# Número máximo de intentos de re-generación cuando el validador rechaza
# un comando generado por el LLM (RF-02).
max_regeneration_attempts: 3

# ─── Perfil de despliegue ────────────────────────────────────
# Define las optimizaciones y módulos opcionales activos al arranque
# según el hardware disponible.
#
#   cpu_only          - Inferencia 100% en CPU. Sin RAG semántico.
#                       Compatible con cualquier equipo que cumpla los
#                       requisitos mínimos. Modo por defecto.
#
#   gpu_accelerated   - Asume GPU CUDA con VRAM suficiente para cargar
#                       simultáneamente el modelo de generación y un
#                       modelo de embeddings. Activa el RAG semántico
#                       y permite modelos más grandes por defecto.
#
# Para forzar el modo desde la línea de comandos:
#   NMAP_ASSISTANT_PROFILE=gpu_accelerated  (variable de entorno)
profile: cpu_only

# ─── Caché y feedback (optimizaciones de latencia) ───────────
# La caché exacta evita llamadas al LLM cuando el usuario repite una
# instrucción que ya generó un comando válido en la sesión.
cache_enabled: true

# El bucle de feedback permite al usuario marcar comandos como
# incorrectos o aportar la versión correcta. Las correcciones se
# inyectan como ejemplos few-shot en futuras generaciones (no requiere
# reentrenamiento del modelo).
feedback_enabled: true

# ─── Modelos por perfil ──────────────────────────────────────
# El sistema elige qué modelo cargar en función del perfil activo
# (cpu_only o gpu_accelerated). Esto permite definir las preferencias
# de modelo de cada despliegue una sola vez y dejar que el sistema las
# aplique automáticamente al cambiar de perfil.
#
# Recomendaciones:
#   cpu_only:        llama3.2:3b      (3B Q4, ágil en CPU)
#   gpu_accelerated: qwen2.5:14b-instruct-q8_0   (14B Q8, alta calidad y
#                                                 muy bueno con JSON
#                                                 estructurado; ~16 GB VRAM)
#
# Alternativas para GPU:
#   llama3.1:8b-instruct-q5_K_M    (8B Q5, más ligero, ~6 GB VRAM)
#   qwen2.5:14b-instruct-q4_K_M    (14B Q4, ~9 GB VRAM si la 4090 está saturada)
#   mistral-nemo:12b-instruct-q4_K_M
model_cpu: llama3.2:3b
model_gpu: qwen2.5:14b-instruct-q8_0

# Modelo de embeddings utilizado por el RAG semántico. Sólo se carga en
# perfil gpu_accelerated. Debe descargarse aparte con `ollama pull`.
embedding_model: nomic-embed-text

# Activa el RAG semántico (recuperación por similitud sobre el feedback
# del usuario). Sólo tiene efecto en perfil gpu_accelerated.
rag_enabled: true

# ─── Timeouts del LLM por perfil ─────────────────────────────
# Tupla [generación, interpretación] en segundos. En CPU las inferencias
# son largas; en GPU bajan a unos pocos segundos.
cpu_timeouts: [180, 600]
gpu_timeouts: [45, 90]
"""


logger = logging.getLogger(__name__)


def load_config(path: Path | None = None) -> SecurityConfig:
    """Carga la configuración desde un fichero YAML.

    Si el fichero no existe en la ruta resuelta, se genera uno con los
    valores por defecto y se devuelve la configuración por defecto.

    La ruta del fichero se resuelve siguiendo las prioridades descritas
    en ``_resolve_config_path``: argumento explícito, variable de
    entorno ``NMAP_ASSISTANT_CONFIG``, fichero relativo al cwd, fichero
    relativo al repositorio, o ruta por defecto del contenedor Docker.

    Args:
        path: Ruta al fichero de configuración. Si es None, se aplica
            la resolución automática.

    Returns:
        Instancia de SecurityConfig con los valores cargados o por defecto.
    """
    config_path = _resolve_config_path(path)
    logger.debug("Cargando configuración desde %s", config_path)

    if not config_path.exists():
        _write_default_config(config_path)
        logger.info("Generado fichero de configuración por defecto en %s", config_path)
        config = SecurityConfig()
        # Aplicar override por variable de entorno
        env_profile = os.environ.get("NMAP_ASSISTANT_PROFILE")
        if env_profile:
            try:
                config.profile = DeploymentProfile(env_profile.lower())
            except ValueError:
                pass
        return config

    try:
        with config_path.open("r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
    except (OSError, yaml.YAMLError) as e:
        logger.warning("No se ha podido leer %s: %s. Usando valores por defecto.",
                       config_path, e)
        return SecurityConfig()

    config = _parse_config(data)

    # Override del perfil por variable de entorno (útil para tests
    # comparativos sin editar el YAML).
    env_profile = os.environ.get("NMAP_ASSISTANT_PROFILE")
    if env_profile:
        try:
            override = DeploymentProfile(env_profile.lower())
            if override != config.profile:
                logger.info(
                    "Perfil sobrescrito por variable de entorno: %s → %s",
                    config.profile.value, override.value,
                )
            config.profile = override
        except ValueError:
            logger.warning(
                "NMAP_ASSISTANT_PROFILE='%s' no es un perfil válido. Ignorado.",
                env_profile,
            )

    return config


def _parse_config(data: dict) -> SecurityConfig:
    """Construye SecurityConfig a partir del diccionario cargado del YAML.

    Tolera campos ausentes o erróneos; en ese caso aplica el valor por
    defecto y registra un aviso.
    """
    # Perfil de despliegue: cpu_only por defecto, con fallback seguro
    # si el valor no es válido.
    profile_raw = str(data.get("profile", "cpu_only")).lower()
    try:
        profile = DeploymentProfile(profile_raw)
    except ValueError:
        logger.warning(
            "Perfil de despliegue desconocido '%s'. Usando 'cpu_only'.",
            profile_raw,
        )
        profile = DeploymentProfile.CPU_ONLY

    return SecurityConfig(
        extra_allowed_flags=frozenset(data.get("extra_allowed_flags") or []),
        extra_allowed_networks=tuple(data.get("extra_allowed_networks") or []),
        allow_public_targets=bool(data.get("allow_public_targets", False)),
        extra_allowed_nse_categories=frozenset(
            data.get("extra_allowed_nse_categories") or []
        ),
        rate_limit_seconds=float(data.get("rate_limit_seconds", 5.0)),
        max_regeneration_attempts=int(data.get("max_regeneration_attempts", 3)),
        profile=profile,
        cache_enabled=bool(data.get("cache_enabled", True)),
        feedback_enabled=bool(data.get("feedback_enabled", True)),
        model_cpu=str(data.get("model_cpu", "llama3.2:3b")),
        model_gpu=str(data.get("model_gpu", "qwen2.5:14b-instruct-q8_0")),
        embedding_model=str(data.get("embedding_model", "nomic-embed-text")),
        rag_enabled=bool(data.get("rag_enabled", True)),
        cpu_timeouts=_parse_timeouts(data.get("cpu_timeouts"), (180.0, 600.0)),
        gpu_timeouts=_parse_timeouts(data.get("gpu_timeouts"), (45.0, 90.0)),
    )


def _parse_timeouts(value, default: tuple[float, float]) -> tuple[float, float]:
    """Parsea un par [generación, interpretación] desde YAML.

    Acepta listas de 2 elementos o dict con claves 'generation' /
    'interpretation'. Si el formato no se reconoce, devuelve el valor
    por defecto.
    """
    if value is None:
        return default
    if isinstance(value, (list, tuple)) and len(value) == 2:
        try:
            return (float(value[0]), float(value[1]))
        except (TypeError, ValueError):
            return default
    if isinstance(value, dict):
        try:
            return (
                float(value.get("generation", default[0])),
                float(value.get("interpretation", default[1])),
            )
        except (TypeError, ValueError):
            return default
    return default


def _write_default_config(path: Path) -> None:
    """Escribe el fichero de configuración por defecto.

    Crea los directorios padre si no existen.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(_DEFAULT_YAML_TEMPLATE, encoding="utf-8")
