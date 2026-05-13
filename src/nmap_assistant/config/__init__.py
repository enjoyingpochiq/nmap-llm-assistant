"""Módulo de configuración.

Gestiona los parámetros de seguridad del sistema: lista blanca de flags
(RS-01), rangos de direcciones IP autorizados (RS-03), categorías NSE
permitidas y rate limiting (RS-08). Los parámetros se cargan desde un
fichero YAML al inicio de cada sesión; si no existe, se genera con
valores por defecto.

En la iteración 6 se incorporará la posibilidad de modificar la
configuración desde la propia CLI (CU-06).
"""

from nmap_assistant.config.loader import load_config
from nmap_assistant.config.model import (
    DEFAULT_ALLOWED_FLAGS,
    DEFAULT_ALLOWED_NETWORKS,
    DEFAULT_ALLOWED_NSE_CATEGORIES,
    INTRUSIVE_FLAGS,
    PRIVILEGED_FLAGS,
    DeploymentProfile,
    SecurityConfig,
)

__all__ = [
    "DEFAULT_ALLOWED_FLAGS",
    "DEFAULT_ALLOWED_NETWORKS",
    "DEFAULT_ALLOWED_NSE_CATEGORIES",
    "INTRUSIVE_FLAGS",
    "PRIVILEGED_FLAGS",
    "DeploymentProfile",
    "SecurityConfig",
    "load_config",
]
