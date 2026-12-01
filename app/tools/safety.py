"""Comprobaciones de seguridad compartidas por las herramientas.

Control de salida (egress): evita que la IA, por ejemplo manipulada con texto malicioso dentro de la
salida de un equipo (prompt injection), use las herramientas para sacar datos de tu red hacia un servidor
ajeno (HTTP, DNS, ping) o para leer servicios internos sensibles (SSRF, metadatos de nube).
"""

import ipaddress
import socket
from dataclasses import dataclass

from app.config import ALLOWED_NETWORKS, EGRESS_ALLOWLIST

# Destinos que nunca se permiten: metadatos de nube (credenciales de la VM), link-local, multicast...
_BLOCKED_NETS = [
    ipaddress.ip_network(n)
    for n in ("169.254.0.0/16", "100.100.100.200/32", "fe80::/10", "fd00:ec2::254/128", "224.0.0.0/4",
              "ff00::/8", "0.0.0.0/8", "240.0.0.0/4")
]
_BLOCKED_NAMES = ("metadata.google.internal", "metadata.azure.com", "metadata", "instance-data")
# Nombres que se resuelven dentro de tu red (no salen a un DNS público)
_LOCAL_SUFFIXES = (".local", ".lan", ".home", ".home.arpa", ".internal", ".localdomain", ".corp")


def resolve(host: str) -> str:
    """Devuelve la IP de un host (nombre o IP)."""
    return socket.gethostbyname(host)


def _ip(value: str):
    try:
        return ipaddress.ip_address(value.strip("[]"))
    except ValueError:
        return None


def _blocked_ip(ip, allow_loopback: bool = True) -> str | None:
    if any(ip in net for net in _BLOCKED_NETS if net.version == ip.version):
        return "dirección de metadatos de nube, link-local, multicast o reservada"
    if not allow_loopback and ip.is_loopback:
        return "loopback (servicios locales de la VM)"
    return None


def _in_allowed_networks(ip) -> bool:
    return any(ip in net for net in ALLOWED_NETWORKS if net.version == ip.version)


def _allowlisted(value: str) -> bool:
    ip = _ip(value)
    for entry in EGRESS_ALLOWLIST:
        if ip is not None:
            try:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        elif value == entry or value.endswith("." + entry):
            return True
    return False


@dataclass
class Destination:
    value: str  # lo que se pidió (IP o nombre)
    status: str  # "internal" | "allowlisted" | "external" | "blocked"
    reason: str = ""


def classify(value: str, inventory_hosts: set[str] = frozenset(), allow_loopback: bool = True) -> Destination:
    """Clasifica un destino SIN resolver nombres externos (resolverlos ya sería una fuga por DNS)."""
    value = value.strip().lower().rstrip(".")
    ip = _ip(value)
    if ip is not None:
        if reason := _blocked_ip(ip, allow_loopback):
            return Destination(value, "blocked", reason)
        if _in_allowed_networks(ip) or value in inventory_hosts:
            return Destination(value, "internal")
        if _allowlisted(value):
            return Destination(value, "allowlisted")
        if not ip.is_global:
            return Destination(value, "internal")  # privada/CGNAT fuera de ALLOWED_NETWORKS: queda en tu red
        return Destination(value, "external", "IP pública fuera de tus redes y de la lista permitida")

    if any(value == n or value.startswith(n + ".") for n in _BLOCKED_NAMES):
        return Destination(value, "blocked", "nombre de servicio de metadatos de nube")
    if value in inventory_hosts or "." not in value or value.endswith(_LOCAL_SUFFIXES):
        return Destination(value, "internal")
    if _allowlisted(value):
        return Destination(value, "allowlisted")
    return Destination(value, "external", "dominio externo fuera de la lista permitida")


def ensure_resolved_ip_safe(host: str, allow_loopback: bool = True) -> str:
    """Después de autorizar un nombre, comprueba también la IP a la que resuelve (evita DNS rebinding a metadatos)."""
    ip = ipaddress.ip_address(resolve(host))
    if reason := _blocked_ip(ip, allow_loopback):
        raise PermissionError(f"{host} resuelve a {ip}: {reason}. Bloqueado.")
    return str(ip)


def ensure_allowed_host(host: str) -> str:
    """Lanza ValueError si el host no está en ALLOWED_NETWORKS. Devuelve su IP."""
    ip = ipaddress.ip_address(resolve(host))
    if reason := _blocked_ip(ip):
        raise PermissionError(f"{host} ({ip}): {reason}. Bloqueado.")
    if not _in_allowed_networks(ip):
        allowed = ", ".join(str(n) for n in ALLOWED_NETWORKS)
        raise ValueError(
            f"{host} ({ip}) no está en las redes permitidas ({allowed}). "
            "Agrega la red a ALLOWED_NETWORKS en .env si es tuya."
        )
    return str(ip)


def ensure_allowed_network(network: str, max_hosts: int = 256) -> ipaddress.IPv4Network:
    """Valida que una red CIDR esté dentro de ALLOWED_NETWORKS y no sea demasiado grande."""
    net = ipaddress.ip_network(network, strict=False)
    if not any(net.subnet_of(allowed) for allowed in ALLOWED_NETWORKS if allowed.version == net.version):
        allowed = ", ".join(str(n) for n in ALLOWED_NETWORKS)
        raise ValueError(f"{net} no está dentro de las redes permitidas ({allowed}).")
    if net.num_addresses > max_hosts:
        raise ValueError(f"{net} tiene {net.num_addresses} direcciones; el máximo es {max_hosts} (/24).")
    return net
