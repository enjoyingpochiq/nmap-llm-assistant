"""Parser ligero de la salida estándar de Nmap.

Extrae información estructurada (hosts, puertos abiertos con servicio y
versión) y semi-estructurada (sección "Host script results" en bruto).
Ambas se utilizan para enriquecer el contexto conversacional pasado al
LLM en turnos posteriores (RF-10).

Decisiones de diseño:
- Se parsea el informe legible (stdout), no el XML (-oX). El parser
  regex es más simple y suficiente para los datos estructurados básicos;
  la sección de scripts NSE se conserva en bruto porque su contenido
  varía mucho de un script a otro y el LLM la interpreta mejor que un
  parseo dedicado.
- Si en el futuro se necesitase mayor riqueza estructural (RIDs,
  certificados desglosados, subdominios), una evolución natural sería
  migrar a -oX. Documentado como línea futura.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True)
class PortInfo:
    """Información estructurada de un puerto descubierto."""

    number: int
    protocol: str  # "tcp" o "udp"
    state: str  # "open", "open|filtered", etc.
    service: str = ""
    version: str = ""


@dataclass(frozen=True)
class HostInfo:
    """Información estructurada de un host escaneado."""

    address: str
    hostname: str = ""
    is_up: bool = True
    ports: list[PortInfo] = field(default_factory=list)


@dataclass(frozen=True)
class NmapParsedOutput:
    """Resultado del parseo de la salida de Nmap.

    Attributes:
        hosts: Lista de hosts con sus puertos.
        host_script_output: Bloque "Host script results" en bruto, sin
            modificaciones, salvo recorte máximo de longitud. Es donde
            los scripts NSE escriben información variada (usuarios SMB,
            certificados SSL, hashes, banners, etc.).
        had_output: True si el parser encontró información significativa.
    """

    hosts: list[HostInfo] = field(default_factory=list)
    host_script_output: str = ""
    had_output: bool = False


# ─── Patrones ────────────────────────────────────────────────
# Cabecera del informe de un host.
# Ej: "Nmap scan report for example.local (192.168.1.10)"
#     "Nmap scan report for 192.168.1.10"
_HEADER_RE = re.compile(
    r"^Nmap scan report for (?:(?P<hostname>\S+) \((?P<ip1>[\d.:a-fA-F]+)\)|(?P<ip2>[\d.:a-fA-F]+))",
    re.MULTILINE,
)

# Estado del host.
_HOST_UP_RE = re.compile(r"^Host is up", re.MULTILINE)

# Línea de puerto.
# Formato: "<port>/<proto>  <state>  <service>  [<version...>]"
# Sin re.MULTILINE: lo aplicamos línea a línea para evitar que el motor
# de regex consuma a través de saltos de línea con .+ glotón.
_PORT_RE = re.compile(
    r"^(?P<port>\d+)/(?P<proto>tcp|udp)\s+"
    r"(?P<state>open|open\|filtered|filtered|closed|closed\|filtered|unfiltered)\s+"
    r"(?P<service>\S+)"
    r"(?:\s+(?P<version>.+))?$"
)

# Bloque "Host script results:" hasta la siguiente sección o fin del informe.
_HOST_SCRIPT_RE = re.compile(
    r"Host script results:\s*\n(?P<body>(?:^[|\s].*\n?)+)",
    re.MULTILINE,
)

# Máximo de caracteres que se conservan de la sección de scripts.
# Mantiene el contexto del LLM acotado para no comerse la ventana.
MAX_HOST_SCRIPT_CHARS = 1500


def parse_nmap_output(stdout: str) -> NmapParsedOutput:
    """Parsea la salida estándar de Nmap.

    Args:
        stdout: Salida tal como la devuelve Nmap por stdout.

    Returns:
        NmapParsedOutput con hosts, puertos y bloque NSE.
    """
    if not stdout or not stdout.strip():
        return NmapParsedOutput()

    hosts = _parse_hosts(stdout)
    nse_block = _extract_host_script_block(stdout)

    return NmapParsedOutput(
        hosts=hosts,
        host_script_output=nse_block,
        had_output=bool(hosts) or bool(nse_block),
    )


# ─── Helpers internos ────────────────────────────────────────
def _parse_hosts(stdout: str) -> list[HostInfo]:
    """Extrae los hosts y sus puertos.

    Estrategia: dividir el stdout por "Nmap scan report for" y procesar
    cada bloque por separado. Es más robusto que un único barrido.
    """
    headers = list(_HEADER_RE.finditer(stdout))
    if not headers:
        return []

    hosts: list[HostInfo] = []
    for idx, match in enumerate(headers):
        # Determinar el rango de texto que pertenece a este host
        block_start = match.end()
        block_end = headers[idx + 1].start() if idx + 1 < len(headers) else len(stdout)
        block = stdout[block_start:block_end]

        ip = match.group("ip1") or match.group("ip2") or ""
        hostname = match.group("hostname") or ""
        is_up = bool(_HOST_UP_RE.search(block))

        ports: list[PortInfo] = []
        for line in block.splitlines():
            line = line.rstrip()
            port_match = _PORT_RE.match(line)
            if not port_match:
                continue
            try:
                port_number = int(port_match.group("port"))
            except ValueError:
                continue
            state = port_match.group("state")
            # Sólo registramos puertos no cerrados; los cerrados son
            # ruido para el contexto.
            if state.startswith("closed"):
                continue
            ports.append(
                PortInfo(
                    number=port_number,
                    protocol=port_match.group("proto"),
                    state=state,
                    service=port_match.group("service") or "",
                    version=(port_match.group("version") or "").strip(),
                )
            )

        hosts.append(
            HostInfo(
                address=ip,
                hostname=hostname,
                is_up=is_up,
                ports=ports,
            )
        )

    return hosts


def _extract_host_script_block(stdout: str) -> str:
    """Extrae el bloque 'Host script results' tal cual aparece.

    Si excede MAX_HOST_SCRIPT_CHARS, se trunca con un marcador.
    """
    match = _HOST_SCRIPT_RE.search(stdout)
    if not match:
        return ""

    body = match.group("body").strip()
    if len(body) > MAX_HOST_SCRIPT_CHARS:
        body = body[:MAX_HOST_SCRIPT_CHARS] + "\n[... output truncado ...]"
    return body
