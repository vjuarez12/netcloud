"""Herramientas de diagnóstico de red que el agente puede usar.

Cada función con @beta_tool se convierte en una herramienta para Claude: el SDK
genera el esquema a partir de la firma y de la sección Args del docstring.
Si una herramienta lanza una excepción, el SDK se la devuelve a Claude como error.
"""

import concurrent.futures
import platform
import socket
import ssl
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

import dns.resolver
import dns.reversename
import psutil
import truststore
from anthropic import beta_tool

# Usa el almacén de certificados del sistema operativo (Windows/macOS/Linux) para verificar TLS.
truststore.inject_into_ssl()

from .safety import ensure_allowed_host, ensure_allowed_network, ensure_resolved_ip_safe

IS_WINDOWS = platform.system() == "Windows"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # urllib devuelve la respuesta 3xx como HTTPError en vez de seguirla
MAX_OUTPUT = 8000  # caracteres máximos devueltos al modelo por herramienta


def _run(cmd: list[str], timeout: int) -> str:
    """Ejecuta un comando del sistema (sin shell) y devuelve su salida recortada."""
    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            timeout=timeout,
            text=True,
            encoding="oem" if IS_WINDOWS else "utf-8",
            errors="replace",
        )
        output = (result.stdout + result.stderr).strip()
    except subprocess.TimeoutExpired:
        output = f"El comando excedió el tiempo límite de {timeout}s."
    except FileNotFoundError:
        output = f"El comando '{cmd[0]}' no está instalado en este sistema."
    return output[:MAX_OUTPUT]


def _validate_hostname(host: str) -> str:
    """Evita que un 'host' se interprete como opción de un comando (ej. '-f')."""
    host = host.strip()
    if not host or host.startswith("-") or any(c.isspace() for c in host):
        raise ValueError(f"Host inválido: {host!r}")
    return host


@beta_tool
def get_network_interfaces() -> str:
    """Lista las interfaces de red de esta máquina con sus IPs, máscaras, estado y velocidad."""
    stats = psutil.net_if_stats()
    lines = []
    for name, addrs in psutil.net_if_addrs().items():
        st = stats.get(name)
        state = "UP" if st and st.isup else "DOWN"
        speed = f"{st.speed} Mbps" if st and st.speed else "?"
        lines.append(f"{name} [{state}, {speed}]")
        for a in addrs:
            if a.family == socket.AF_INET:
                lines.append(f"  IPv4 {a.address} / {a.netmask}")
            elif a.family == socket.AF_INET6:
                lines.append(f"  IPv6 {a.address}")
            elif a.family == psutil.AF_LINK:
                lines.append(f"  MAC  {a.address}")
    return "\n".join(lines)


@beta_tool
def ping_host(host: str, count: int = 4) -> str:
    """Hace ping a un host para comprobar si responde y medir la latencia.

    Args:
        host: Nombre o dirección IP del destino, por ejemplo 8.8.8.8 o router.local.
        count: Número de paquetes a enviar (1 a 20).
    """
    host = _validate_hostname(host)
    count = max(1, min(count, 20))
    flag = "-n" if IS_WINDOWS else "-c"
    return _run(["ping", flag, str(count), host], timeout=count * 3 + 5)


@beta_tool
def traceroute(host: str, max_hops: int = 20) -> str:
    """Muestra la ruta (saltos) que siguen los paquetes hasta un destino.

    Args:
        host: Nombre o dirección IP del destino.
        max_hops: Número máximo de saltos (1 a 30).
    """
    host = _validate_hostname(host)
    max_hops = max(1, min(max_hops, 30))
    if IS_WINDOWS:
        cmd = ["tracert", "-d", "-w", "1000", "-h", str(max_hops), host]
    else:
        cmd = ["traceroute", "-n", "-w", "1", "-m", str(max_hops), host]
    return _run(cmd, timeout=max_hops * 6 + 10)


@beta_tool
def dns_lookup(name: str, record_type: str = "A", nameserver: str = "") -> str:
    """Consulta registros DNS de un dominio, o el nombre de una IP (PTR).

    Args:
        name: Dominio a consultar (ej. google.com) o una IP si record_type es PTR.
        record_type: Tipo de registro: A, AAAA, MX, NS, TXT, CNAME, SOA o PTR.
        nameserver: IP de un servidor DNS concreto a usar (opcional; por defecto el del sistema).
    """
    record_type = record_type.upper()
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5
    if nameserver:
        resolver.nameservers = [nameserver]
    query = dns.reversename.from_address(name) if record_type == "PTR" else name
    start = time.perf_counter()
    try:
        answer = resolver.resolve(query, record_type)
    except dns.resolver.NXDOMAIN:
        return f"{name}: el dominio no existe (NXDOMAIN)."
    except dns.resolver.NoAnswer:
        return f"{name}: no hay registros {record_type}."
    ms = (time.perf_counter() - start) * 1000
    records = "\n".join(f"  {r.to_text()}" for r in answer)
    return f"{record_type} de {name} (servidor {resolver.nameservers[0]}, {ms:.0f} ms, TTL {answer.rrset.ttl}):\n{records}"


def _parse_ports(ports: str) -> list[int]:
    result: set[int] = set()
    for part in ports.split(","):
        part = part.strip()
        if "-" in part:
            lo, hi = (int(x) for x in part.split("-", 1))
            result.update(range(lo, hi + 1))
        elif part:
            result.add(int(part))
    valid = sorted(p for p in result if 1 <= p <= 65535)
    if len(valid) > 1024:
        raise ValueError("Máximo 1024 puertos por escaneo.")
    return valid


COMMON_PORTS = "21,22,23,25,53,80,110,135,139,143,161,389,443,445,993,995,1433,3306,3389,5432,5900,8080,8443"


@beta_tool
def scan_ports(host: str, ports: str = COMMON_PORTS) -> str:
    """Escanea puertos TCP de un host para ver cuáles están abiertos. Solo funciona en las redes permitidas.

    Args:
        host: Nombre o IP del host a escanear (debe estar en ALLOWED_NETWORKS).
        ports: Lista de puertos y rangos, ej. "22,80,443" o "1-1024". Por defecto, los puertos más comunes.
    """
    ip = ensure_allowed_host(host)
    port_list = _parse_ports(ports)

    def check(port: int) -> int | None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.8)
            return port if s.connect_ex((ip, port)) == 0 else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as pool:
        open_ports = [p for p in pool.map(check, port_list) if p]

    def service(p: int) -> str:
        try:
            return socket.getservbyport(p, "tcp")
        except OSError:
            return "?"

    if not open_ports:
        return f"{host} ({ip}): ninguno de los {len(port_list)} puertos está abierto."
    lines = [f"  {p}/tcp abierto ({service(p)})" for p in open_ports]
    return f"{host} ({ip}): {len(open_ports)} de {len(port_list)} puertos abiertos:\n" + "\n".join(lines)


@beta_tool
def ping_sweep(network: str) -> str:
    """Descubre qué hosts están activos en una subred haciendo ping a cada dirección. Solo redes permitidas, máximo /24.

    Args:
        network: Subred en notación CIDR, ej. 192.168.1.0/24.
    """
    net = ensure_allowed_network(network)
    # Un solo paquete, espera máxima ~1 segundo.
    opts = ["-n", "1", "-w", "800"] if IS_WINDOWS else ["-c", "1", "-W", "1"]

    def alive(ip) -> str | None:
        try:
            r = subprocess.run(["ping", *opts, str(ip)], capture_output=True, timeout=5)
        except subprocess.TimeoutExpired:
            return None
        # En Windows, ping devuelve 0 incluso con "host inalcanzable"; se revisa el TTL en la salida.
        ok = r.returncode == 0 and b"TTL=" in r.stdout.upper()
        return str(ip) if ok else None

    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as pool:
        hosts = [h for h in pool.map(alive, net.hosts()) if h]

    if not hosts:
        return f"Ningún host respondió al ping en {net} (algunos equipos bloquean ICMP)."
    return f"{len(hosts)} hosts activos en {net}:\n" + "\n".join(f"  {h}" for h in hosts)


@beta_tool
def check_http(url: str) -> str:
    """Comprueba un sitio o servicio web: código HTTP, tiempo de respuesta, servidor y vencimiento del certificado TLS.

    Args:
        url: URL completa, ej. https://example.com o http://192.168.1.1.
    """
    if "://" not in url:
        url = "https://" + url
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError("Solo se permiten URLs http:// o https:// con un host.")
    if parsed.username or parsed.password:
        raise ValueError("No se permiten credenciales dentro de la URL.")
    # Bloquea metadatos de nube, link-local y servicios locales de la VM (SSRF).
    ensure_resolved_ip_safe(parsed.hostname, allow_loopback=False)
    req = urllib.request.Request(url, method="GET", headers={"User-Agent": "network-agent/1.0"})
    lines = []

    def fetch(context=None):
        # Sin seguir redirecciones: una redirección podría llevar a un destino bloqueado o no aprobado.
        handlers = [_NoRedirect()]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        opener = urllib.request.build_opener(*handlers)
        start = time.perf_counter()
        try:
            with opener.open(req, timeout=10) as resp:
                status, headers = resp.status, resp.headers
        except urllib.error.HTTPError as e:
            status, headers = e.code, e.headers
        return status, headers, (time.perf_counter() - start) * 1000

    try:
        status, headers, ms = fetch()
    except urllib.error.URLError as e:
        if not isinstance(e.reason, ssl.SSLCertVerificationError):
            return f"No se pudo conectar a {url}: {e.reason}"
        # Certificado inválido: se informa y se reintenta sin verificar solo para obtener el estado HTTP.
        lines.append(f"⚠ Certificado TLS NO válido: {e.reason.verify_message}")
        status, headers, ms = fetch(ssl._create_unverified_context())
    lines[:0] = [f"{url} -> HTTP {status} en {ms:.0f} ms", f"Servidor: {headers.get('Server', '?')}"]
    if 300 <= status < 400 and headers.get("Location"):
        lines.append(f"Redirige a: {headers['Location']} (no se siguió automáticamente)")

    if url.startswith("https://"):
        host = urllib.parse.urlparse(url).hostname
        port = urllib.parse.urlparse(url).port or 443
        try:
            ctx = ssl.create_default_context()
            with socket.create_connection((host, port), timeout=5) as sock:
                with ctx.wrap_socket(sock, server_hostname=host) as tls:
                    cert = tls.getpeercert()
                    lines.append(f"TLS: {tls.version()}, certificado válido hasta {cert.get('notAfter')}")
        except ssl.SSLCertVerificationError as e:
            lines.append(f"TLS: certificado NO válido ({e.verify_message})")
        except OSError as e:
            lines.append(f"TLS: no se pudo revisar el certificado ({e})")
    return "\n".join(lines)


@beta_tool
def get_arp_table() -> str:
    """Muestra la tabla ARP de esta máquina (IPs y MACs de equipos vistos recientemente en la red local)."""
    return _run(["arp", "-a"], timeout=10)


@beta_tool
def get_active_connections(state: str = "ESTABLISHED") -> str:
    """Lista las conexiones TCP/UDP de esta máquina con el proceso que las usa.

    Args:
        state: Filtrar por estado: ESTABLISHED, LISTEN, TIME_WAIT, etc., o ALL para todas.
    """
    state = state.upper()
    rows = []
    for c in psutil.net_connections(kind="inet"):
        if state != "ALL" and c.status != state:
            continue
        try:
            proc = psutil.Process(c.pid).name() if c.pid else "?"
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            proc = "?"
        laddr = f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else "-"
        raddr = f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else "-"
        rows.append(f"{c.status:<12} {laddr:<28} {raddr:<28} {proc}")
    if not rows:
        return f"No hay conexiones en estado {state}."
    header = f"{'ESTADO':<12} {'LOCAL':<28} {'REMOTO':<28} PROCESO"
    return (header + "\n" + "\n".join(rows[:200]))[:MAX_OUTPUT]


ALL_TOOLS = [
    get_network_interfaces,
    ping_host,
    traceroute,
    dns_lookup,
    scan_ports,
    ping_sweep,
    check_http,
    get_arp_table,
    get_active_connections,
]
