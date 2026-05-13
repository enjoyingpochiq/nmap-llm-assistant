"""Modelo de configuración del sistema.

Define las estructuras de datos de configuración y los valores por defecto.
La carga desde fichero y la persistencia se gestionan en ``loader.py``.

Cubre los requisitos de seguridad configurables:
- RS-01: lista blanca de flags permitidos.
- RS-03: rangos de IP autorizados (RFC 1918 por defecto).
- RS-08: límite de frecuencia de escaneos (rate limiting).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

# ─── Listas blancas por defecto ──────────────────────────────
# Selección conservadora orientada a escaneos legítimos. Excluye flags que
# permiten suplantación (-D, -S, --spoof-mac), lectura de ficheros (-iL,
# --excludefile), envío de payloads arbitrarios (--data, --data-string) y
# escritura de ficheros con rutas arbitrarias (-oA). La salida estándar a
# disco se permite mediante -oN/-oX, pero el ejecutor restringirá las
# rutas (iteración futura).

DEFAULT_ALLOWED_FLAGS: frozenset[str] = frozenset(
    {
        # ─── Tipos de escaneo ───
        "-sS",  # SYN stealth scan
        "-sT",  # TCP connect scan
        "-sU",  # UDP scan
        "-sN",  # Null scan
        "-sF",  # FIN scan
        "-sX",  # Xmas scan
        "-sA",  # ACK scan
        "-sn",  # Ping scan (sin escaneo de puertos)
        "-Pn",  # Sin ping previo (asume host activo)
        # ─── Detección ───
        "-sV",  # Version detection
        "-O",   # OS detection
        "-A",   # Aggressive (combinación de varios)
        # ─── Selección de puertos ───
        "-F",   # Fast (top 100 puertos)
        "-p",   # Especificación de puertos (-p 80,443 / -p 1-1000)
        "-p-",  # Todos los puertos
        "--top-ports",
        "--port-ratio",
        # ─── Timing ───
        "-T0", "-T1", "-T2", "-T3", "-T4", "-T5",
        "--max-retries",
        "--max-rtt-timeout",
        "--min-rtt-timeout",
        "--initial-rtt-timeout",
        "--host-timeout",
        "--scan-delay",
        # ─── Resolución ───
        "-n",   # No DNS
        "-R",   # DNS para todos los hosts
        # ─── Verbosidad y output ───
        "-v",
        "-vv",
        "-vvv",
        "-d",
        "-oN",  # Output normal
        "-oX",  # Output XML
        "-oG",  # Output grepable
        "--open",
        "--reason",
        # ─── Scripts NSE ───
        "-sC",  # Scripts por defecto (categoría 'default' y 'safe')
        "--script",
        "--script-args",
        # ─── Otros ───
        "--max-parallelism",
        "--min-parallelism",
        "--min-rate",
        "--max-rate",
    }
)

# Categorías NSE permitidas por defecto. Las categorías intrusive, exploit,
# vuln, dos y brute requieren habilitación explícita por el usuario.
DEFAULT_ALLOWED_NSE_CATEGORIES: frozenset[str] = frozenset(
    {"safe", "default", "discovery", "version", "auth"}
)

# Flags que requieren privilegios de superusuario para funcionar plenamente.
# El validador los detecta para emitir el aviso correspondiente (RS-06).
PRIVILEGED_FLAGS: frozenset[str] = frozenset(
    {
        "-sS",  # SYN scan: sockets raw
        "-sU",  # UDP scan: sockets raw
        "-sN", "-sF", "-sX", "-sA",  # Stealth scans variados
        "-O",   # OS fingerprinting: requiere getuid()==0
        "-A",   # Incluye -O
    }
)

# Flags que producen tráfico considerado intrusivo o detectable, y por
# tanto incrementan el nivel de riesgo del escaneo.
INTRUSIVE_FLAGS: frozenset[str] = frozenset(
    {
        "-A",            # Aggressive
        "-T4", "-T5",    # Timing agresivo
        "--script",      # Cualquier script (depende de la categoría)
    }
)

# Rangos de red privada definidos en RFC 1918. Por defecto, el sistema
# sólo autoriza escaneos contra estos rangos, además de loopback (127/8)
# y link-local (169.254/16).
DEFAULT_ALLOWED_NETWORKS: tuple[str, ...] = (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)


# ─── Perfil de despliegue ────────────────────────────────────
class DeploymentProfile(str, Enum):
    """Perfil de despliegue del sistema.

    Define el conjunto de optimizaciones y módulos opcionales que el
    sistema activa al arranque en función del hardware disponible.

    - ``cpu_only``: ejecución sin aceleración hardware. Inferencia en CPU,
      no se activa el RAG semántico (los embeddings serían un cuello de
      botella). Es el perfil de referencia y el que se usa durante el
      desarrollo. Compatible con cualquier máquina que cumpla los
      requisitos mínimos.

    - ``gpu_accelerated``: ejecución con GPU dedicada (CUDA). Se asume
      VRAM suficiente para cargar simultáneamente el modelo de
      generación y un modelo de embeddings. Activa el RAG semántico,
      permite usar modelos más grandes por defecto, y reduce los
      timeouts.

    El perfil NO se detecta automáticamente: es una decisión explícita
    del operador, declarada en ``profile`` dentro de ``security.yaml`` o
    en la variable de entorno ``NMAP_ASSISTANT_PROFILE``. Esta decisión
    de diseño favorece la transparencia y permite forzar el modo
    ``cpu_only`` aun cuando exista GPU disponible (útil para pruebas
    comparativas, validación y reproducibilidad).
    """

    CPU_ONLY = "cpu_only"
    GPU_ACCELERATED = "gpu_accelerated"


# ─── Estructura de configuración ─────────────────────────────
@dataclass
class SecurityConfig:
    """Configuración de las restricciones de seguridad.

    Attributes:
        allowed_flags: Flags permitidos. Si None, se usan los DEFAULT_ALLOWED_FLAGS.
        extra_allowed_flags: Flags adicionales que el usuario quiere
            habilitar más allá de los por defecto.
        allowed_networks: Rangos CIDR permitidos. Si None, se usan los
            DEFAULT_ALLOWED_NETWORKS (RFC 1918 + loopback + link-local).
        allow_public_targets: Si True, el validador acepta IPs públicas sin
            confirmación adicional (no recomendado).
        allowed_nse_categories: Categorías de scripts NSE permitidas.
        rate_limit_seconds: Intervalo mínimo entre escaneos consecutivos
            (RS-08). 0 desactiva el rate limiting.
        max_regeneration_attempts: Número máximo de re-intentos cuando el
            validador rechaza un comando generado por el LLM (RF-02).
        profile: Perfil de despliegue (CPU-only o con GPU).
        cache_enabled: Habilita la caché exacta de generaciones.
        feedback_enabled: Habilita el feedback loop con few-shot dinámico.
    """

    extra_allowed_flags: frozenset[str] = field(default_factory=frozenset)
    extra_allowed_networks: tuple[str, ...] = field(default_factory=tuple)
    allow_public_targets: bool = False
    extra_allowed_nse_categories: frozenset[str] = field(default_factory=frozenset)
    rate_limit_seconds: float = 5.0
    max_regeneration_attempts: int = 3
    profile: DeploymentProfile = DeploymentProfile.CPU_ONLY
    cache_enabled: bool = True
    feedback_enabled: bool = True

    # ── Selección de modelo por perfil ──
    # El sistema usa model_cpu o model_gpu en función del perfil activo
    # (resuelto por la propiedad ``active_model``). Esto refleja la
    # decisión de diseño de "el sistema se adapta al hardware
    # disponible" sin obligar al operador a cambiar la configuración
    # cada vez que conmuta de perfil.
    model_cpu: str = "llama3.2:3b"
    model_gpu: str = "llama3.1:8b-instruct-q5_K_M"

    # Modelo de embeddings para el RAG semántico (sólo activo en
    # perfil GPU). Se descarga aparte con `ollama pull`.
    embedding_model: str = "nomic-embed-text"

    # Activa el RAG semántico (recuperación por similitud sobre el
    # feedback). Sólo tiene efecto si el perfil es gpu_accelerated.
    rag_enabled: bool = True

    # ── Timeouts por perfil ──
    # En CPU las inferencias son largas (decenas de segundos a varios
    # minutos); en GPU bajan a unos pocos segundos. Definimos valores
    # razonables por perfil y la propiedad ``timeouts`` resuelve el
    # par efectivo según el perfil activo.
    cpu_timeouts: tuple[float, float] = (180.0, 600.0)  # generación, interpretación
    gpu_timeouts: tuple[float, float] = (45.0, 90.0)

    @property
    def active_model(self) -> str:
        """Modelo de generación efectivo según el perfil activo."""
        if self.profile == DeploymentProfile.GPU_ACCELERATED:
            return self.model_gpu
        return self.model_cpu

    @property
    def active_timeouts(self) -> tuple[float, float]:
        """(generation_timeout, interpretation_timeout) según perfil."""
        if self.profile == DeploymentProfile.GPU_ACCELERATED:
            return self.gpu_timeouts
        return self.cpu_timeouts

    @property
    def rag_active(self) -> bool:
        """True si el RAG semántico debe estar operativo."""
        return (
            self.profile == DeploymentProfile.GPU_ACCELERATED
            and self.rag_enabled
            and self.feedback_enabled
        )

    @property
    def allowed_flags(self) -> frozenset[str]:
        """Conjunto efectivo de flags permitidos."""
        return DEFAULT_ALLOWED_FLAGS | self.extra_allowed_flags

    @property
    def allowed_networks(self) -> tuple[str, ...]:
        """Tupla efectiva de redes permitidas."""
        return DEFAULT_ALLOWED_NETWORKS + self.extra_allowed_networks

    @property
    def allowed_nse_categories(self) -> frozenset[str]:
        """Conjunto efectivo de categorías NSE permitidas."""
        return DEFAULT_ALLOWED_NSE_CATEGORIES | self.extra_allowed_nse_categories
