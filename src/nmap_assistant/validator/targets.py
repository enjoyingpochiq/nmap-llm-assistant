"""Validación de objetivos (IPs, hostnames, CIDR).

Determina si un token del comando es un objetivo Nmap válido y si está
dentro de los rangos permitidos por la configuración (RS-03).

Decisiones de diseño:
- Se aceptan IPs (v4 y v6), redes CIDR y hostnames.
- Los hostnames se aceptan sin resolverlos: la resolución la hace Nmap
  en el momento de la ejecución. Esto evita depender de DNS durante la
  validación y resulta coherente con el comportamiento de Nmap.
- Los rangos del estilo Nmap (192.168.1.1-50, 192.168.1.0/24,
  scanme.nmap.org) se reconocen por reglas específicas.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class TargetClassification:
    """Clasificación de un objetivo Nmap.

    Attributes:
        raw: El token original tal como apareció en el comando.
        is_valid_target: True si el token es un formato de objetivo
            reconocible (IP, CIDR, rango, hostname).
        is_public: True si todos los hosts representados son públicos
            (no privados, no loopback, no link-local). Para hostnames
            sin resolver, es None (desconocido).
        is_in_allowed_networks: True si el objetivo está dentro de los
            rangos permitidos por la configuración. Para hostnames, es None.
    """

    raw: str
    is_valid_target: bool
    is_public: bool | None = None
    is_in_allowed_networks: bool | None = None


# ─── Patrones reconocedores ───────────────────────────────────
# Hostname según RFC 1123 (relajado): segmentos alfanuméricos con guiones,
# separados por puntos. No se hace lookup DNS.
_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-zA-Z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[a-zA-Z0-9-]{1,63}(?<!-))*$"
)

# Rango Nmap del tipo 192.168.1.1-50 o 10.0.0-5.1
_NMAP_RANGE_RE = re.compile(
    r"^(?:\d{1,3}|\d{1,3}-\d{1,3})(?:\.(?:\d{1,3}|\d{1,3}-\d{1,3})){3}$"
)


class TargetValidator:
    """Valida objetivos individuales contra la configuración de seguridad."""

    def __init__(self, allowed_networks: tuple[str, ...]) -> None:
        self._allowed_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in allowed_networks:
            try:
                self._allowed_networks.append(ipaddress.ip_network(cidr, strict=False))
            except ValueError:  # noqa: PERF203
                # Ignorar entradas malformadas; el usuario será notificado en
                # la carga de configuración (iteración 6).
                continue

    def classify(self, token: str) -> TargetClassification:
        """Clasifica un token como objetivo Nmap.

        Args:
            token: Cadena a clasificar.

        Returns:
            TargetClassification describiendo el tipo y la elegibilidad.
        """
        # ── ¿Es una red CIDR? ──
        cidr = self._try_parse_cidr(token)
        if cidr is not None:
            return TargetClassification(
                raw=token,
                is_valid_target=True,
                is_public=self._is_network_public(cidr),
                is_in_allowed_networks=self._is_network_allowed(cidr),
            )

        # ── ¿Es una IP individual? ──
        try:
            ip = ipaddress.ip_address(token)
        except ValueError:
            ip = None

        if ip is not None:
            return TargetClassification(
                raw=token,
                is_valid_target=True,
                is_public=self._is_ip_public(ip),
                is_in_allowed_networks=self._is_ip_allowed(ip),
            )

        # ── ¿Es un rango de Nmap? ──
        if _NMAP_RANGE_RE.match(token):
            # Para rangos no se calcula la pertenencia exacta; se asume el
            # comportamiento conservador de no permitirlos por defecto si no
            # están explícitamente cubiertos por una IP equivalente.
            return TargetClassification(
                raw=token,
                is_valid_target=True,
                is_public=None,
                is_in_allowed_networks=None,
            )

        # ── ¿Es un hostname? ──
        if _HOSTNAME_RE.match(token):
            # Sin resolución DNS no podemos saber si es público ni si está
            # en los rangos permitidos. Se acepta como válido y se deja la
            # decisión final al orquestador (que puede pedir confirmación).
            return TargetClassification(
                raw=token,
                is_valid_target=True,
                is_public=None,
                is_in_allowed_networks=None,
            )

        # ── No reconocido ──
        return TargetClassification(raw=token, is_valid_target=False)

    # ─── Utilidades internas ─────────────────────────────────
    @staticmethod
    def _try_parse_cidr(
        token: str,
    ) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
        if "/" not in token:
            return None
        try:
            return ipaddress.ip_network(token, strict=False)
        except ValueError:
            return None

    def _is_ip_allowed(
        self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address
    ) -> bool:
        return any(ip in net for net in self._allowed_networks)

    def _is_network_allowed(
        self, net: ipaddress.IPv4Network | ipaddress.IPv6Network
    ) -> bool:
        # Una red está permitida si está completamente contenida en alguna
        # de las redes permitidas.
        return any(net.subnet_of(allowed) for allowed in self._allowed_networks
                   if allowed.version == net.version)

    @staticmethod
    def _is_ip_public(
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        # ip.is_global cubre lo "no privado, no loopback, no link-local,
        # no reservado, no multicast", que es lo que nos interesa.
        return bool(ip.is_global)

    @staticmethod
    def _is_network_public(
        net: ipaddress.IPv4Network | ipaddress.IPv6Network,
    ) -> bool:
        # Una red se considera pública si su dirección de red es pública.
        # Es una aproximación pragmática: una /16 que empieza en un rango
        # privado se considera privada aunque incluya direcciones públicas
        # (caso patológico).
        return bool(net.network_address.is_global)
