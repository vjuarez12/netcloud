"""Foto del estado operativo de un equipo y comparación antes/después de un cambio.

Mide lo que un ingeniero revisa tras cada cambio, en la tabla global y en cada VRF:
  - interfaces up/up
  - vecinos OSPF en FULL, vecinos EIGRP, vecinos BGP establecidos
  - MPLS: sesiones LDP operativas y vecinos BGP VPNv4
  - total de rutas (global y por VRF)
Si algo que funcionaba deja de funcionar y las líneas del cambio no lo explican, es una REGRESIÓN.

La extracción usa expresiones fijas sobre la salida estándar de cada plataforma: la decisión de revertir no
depende de la IA ni de una plantilla que pueda faltar.
"""

import ipaddress
import re

_IP = r"\d{1,3}(?:\.\d{1,3}){3}"
READ_TIMEOUT = 60  # segundos por comando
MAX_VRFS = 20  # VRF que se revisan una por una en IOS/IOS-XE
_GLOBAL = {"", "default", "global", "**nvSatelliteMgmt"}

NEIGHBOR_METRICS = ("ospf", "eigrp", "bgp", "vpnv4", "ldp")
METRIC_LABELS = {"interfaces": "interfaces up", "ospf": "vecinos OSPF (FULL)", "eigrp": "vecinos EIGRP",
                 "bgp": "vecinos BGP", "vpnv4": "vecinos BGP VPNv4", "ldp": "vecinos LDP (MPLS)", "routes": "rutas"}


# ---------- extractores ----------
# Los de vecinos devuelven {identidad: {"ip": set, "via": set de interfaces}}


def _interfaces(pattern: str):
    rx = re.compile(pattern, re.M | re.I)
    return lambda text: {m.group(1): {} for m in rx.finditer(text)}


def _scoped(ip: str, vrf: str, via: str = "") -> str:
    return ip + (f" vía {via}" if via else "") + (f" (VRF {vrf})" if vrf not in _GLOBAL else "")


def _ospf(text: str, vrf: str = "") -> dict:
    """ID  Pri  FULL/DR  Dead|Uptime  Dirección  Interfaz  (IOS, NX-OS e IOS-XR)."""
    out = {}
    for line in text.splitlines():
        if re.match(rf"^\s*{_IP}\s+\d+\s+FULL", line, re.I):
            tok = line.split()
            out[_scoped(tok[0], vrf, tok[-1])] = {"ip": {tok[0], *re.findall(_IP, line)}, "via": {tok[-1]}}
    return out


def _ospf_junos(text: str) -> dict:
    return {_scoped(m[3], "", m[2]): {"ip": {m[1], m[3]}, "via": {m[2]}}
            for m in re.finditer(rf"^({_IP})\s+(\S+)\s+Full\s+({_IP})", text, re.M)}


def _eigrp(text: str, vrf: str = "") -> dict:
    """H  Dirección  Interfaz  Hold  Uptime  SRTT  RTO  Q  Seq"""
    return {_scoped(m[1], vrf, m[2]): {"ip": {m[1]}, "via": {m[2]}}
            for m in re.finditer(rf"^\s*\d+\s+({_IP})\s+([A-Za-z]\S*)\s+\d+\s+\S+", text, re.M)}


def _bgp(text: str, vrf: str = "") -> dict:
    """Establecido = la línea termina en número (prefijos recibidos), dice Establ o termina en x/y/z/w (Junos)."""
    out = {}
    for line in text.splitlines():
        m = re.match(rf"^\s*({_IP}|[0-9a-fA-F]*:[0-9a-fA-F:]+)\s+\d", line)
        if not m:
            continue
        last = line.split()[-1]
        if last.isdigit() or "Establ" in line or re.fullmatch(r"\d+/\d+/\d+/\d+", last):
            out[_scoped(m[1], vrf)] = {"ip": {m[1]}, "via": set()}
    return out


def _ldp(text: str) -> dict:
    """show mpls ldp neighbor (IOS / NX-OS): un bloque por vecino, con su estado e interfaces de descubrimiento."""
    out = {}
    for block in re.split(r"(?=Peer LDP Ident(?:ifier)?:)", text)[1:]:
        ident = re.search(rf"Peer LDP Ident(?:ifier)?:\s*({_IP})", block)
        if ident and re.search(r"State:\s*Oper", block, re.I):
            via = set(re.findall(r"^\s+([A-Za-z][\w\-]*\d[\w/.:]*),\s*Src IP", block, re.M))
            out[ident[1]] = {"ip": {ident[1]}, "via": via}
    return out


def _ldp_list(pattern: str):
    rx = re.compile(pattern, re.M)
    return lambda text: {m[1]: {"ip": {m[1]}, "via": set()} for m in rx.finditer(text)}


def _total(pattern: str):
    rx = re.compile(pattern, re.M | re.I)

    def extract(text: str) -> int | None:
        m = rx.search(text)
        return sum(int(g) for g in m.groups() if g) if m else None
    return extract


def _sections(header: str, text: str) -> list[tuple[str, str]]:
    """Divide una salida 'vrf all' en [(vrf, texto)]. Lo que hay antes del primer encabezado es la tabla global."""
    parts = re.split(header, text, flags=re.M)
    return [("", parts[0]), *zip(parts[1::2], parts[2::2])]


def _per_vrf(header: str, extract):
    """Aplica un extractor de vecinos a cada sección VRF y une los resultados."""
    def run(text: str) -> dict:
        out = {}
        for vrf, body in _sections(header, text):
            out.update(extract(body, vrf))
        return out
    return run


def _routes_per_vrf(header: str, total):
    """{vrf: total de rutas} sin la tabla global (que va en 'routes')."""
    def run(text: str) -> dict:
        return {vrf: n for vrf, body in _sections(header, text) if vrf not in _GLOBAL and (n := total(body)) is not None}
    return run


# ---------- comandos por plataforma: (métrica, comando, extractor) ----------

_IOS_TOTAL = _total(r"^Total\s+(\d+)\s+(\d+)")
_IOS_BRIEF = _interfaces(r"^(\S+)\s+\S+\s+(?:YES|NO)\s+\S+\s+up\s+up\s*$")
_IOS = [
    ("interfaces", "show ip interface brief", _IOS_BRIEF),
    ("ospf", "show ip ospf neighbor", _ospf),
    ("eigrp", "show ip eigrp neighbors", _eigrp),
    ("bgp", "show ip bgp summary", _bgp),
    ("vpnv4", "show ip bgp vpnv4 all summary", _bgp),
    ("ldp", "show mpls ldp neighbor", _ldp),
    ("routes", "show ip route summary", _IOS_TOTAL),
]
_NX_VRF = r"^.*?\bVRF\s+\"?([\w.\-]+)\"?.*$"
_NX_TOTAL = _total(r"Total number of routes:\s*(\d+)")
_XR_VRF = r"^\s*VRF:?\s+([\w.\-]+).*$"
_XR_TOTAL = _total(r"^Total\s+(\d+)")

STATE_CHECKS = {
    "cisco_ios": _IOS,
    "cisco_xe": _IOS,
    "cisco_asa": [("interfaces", "show interface ip brief", _IOS_BRIEF)],
    "cisco_nxos": [
        ("interfaces", "show ip interface brief vrf all",
         _interfaces(rf"^(\S+)\s+{_IP}\s+protocol-up/link-up/admin-up")),
        ("ospf", "show ip ospf neighbors vrf all", _per_vrf(_NX_VRF, _ospf)),
        ("eigrp", "show ip eigrp neighbors vrf all", _per_vrf(_NX_VRF, _eigrp)),
        ("bgp", "show ip bgp summary vrf all", _per_vrf(_NX_VRF, _bgp)),
        ("vpnv4", "show bgp vpnv4 unicast summary", _bgp),
        ("ldp", "show mpls ldp neighbor", _ldp),
        ("routes", "show ip route summary", _NX_TOTAL),
        ("vrf_routes", "show ip route summary vrf all", _routes_per_vrf(_NX_VRF, _NX_TOTAL)),
    ],
    "cisco_xr": [
        ("interfaces", "show ipv4 interface brief", _interfaces(r"^(\S+)\s+\S+\s+Up\s+Up\b")),
        ("ospf", "show ospf neighbor", _ospf),
        ("eigrp", "show eigrp neighbors", _eigrp),
        ("bgp", "show bgp summary", _bgp),
        ("bgp", "show bgp vrf all summary", _per_vrf(_XR_VRF, _bgp)),
        ("vpnv4", "show bgp vpnv4 unicast summary", _bgp),
        ("ldp", "show mpls ldp neighbor brief", _ldp_list(rf"^({_IP}):\d+\s")),
        ("routes", "show route summary", _XR_TOTAL),
        ("vrf_routes", "show route vrf all summary", _routes_per_vrf(_XR_VRF, _XR_TOTAL)),
    ],
    "juniper_junos": [
        ("interfaces", "show interfaces terse", _interfaces(r"^(\S+)\s+up\s+up\b")),
        ("ospf", "show ospf neighbor", _ospf_junos),
        ("bgp", "show bgp summary", _bgp),  # incluye los vecinos de las VRF y los de l3vpn
        ("ldp", "show ldp session", _ldp_list(rf"^\s*({_IP})\s+Operational")),
        ("routes", "show route summary", _total(r"^inet\.0:\s*(\d+)\s+destinations")),
        ("vrf_routes", "show route summary",
         lambda t: {m[1]: int(m[2]) for m in re.finditer(r"^([\w\-]+)\.inet\.0:\s*(\d+)\s+destinations", t, re.M)}),
    ],
}

# El protocolo no está en uso o el equipo no conoce el comando: no hay nada que comparar.
_NOT_IN_USE = re.compile(r"% ?Invalid|not (?:enabled|running|active)|syntax error|unknown command|% ?Incomplete", re.I)


def supported(vendor: str) -> bool:
    return vendor in STATE_CHECKS


def _vrf_names(show_vrf: str) -> list[str]:
    """Nombres de VRF en 'show vrf'. Solo caracteres seguros: el nombre se usa después en otros comandos."""
    return re.findall(r"^\s{1,4}([\w.\-]{1,32})\s+(?:\S+:\d+|<not set>)(?:\s|$)", show_vrf, re.M)


def snapshot(conn, vendor: str, baseline: dict | None = None) -> dict:
    """Ejecuta los comandos de estado (solo lectura) y devuelve {métrica: valor}.

    Foto previa (baseline=None): un comando que falla se anota y no se compara.
    Foto posterior (baseline=foto previa): si falla un comando que antes funcionaba se lanza la excepción. No poder
    volver a medir NO es "sin regresiones"; suele significar que el cambio cortó el acceso.
    """
    state: dict = {"failed": set(), "notes": []}
    skip = baseline["failed"] if baseline else set()

    def run(command: str) -> str | None:
        if command in skip:
            return None
        try:
            out = conn.send_command(command, read_timeout=READ_TIMEOUT)
        except Exception:
            if baseline is not None:
                raise
            state["failed"].add(command)
            return None
        return "" if _NOT_IN_USE.search(out[:300]) else out

    def add(metric: str, command: str, extract) -> None:
        out = run(command)
        if out is None:
            return
        value = extract(out)
        if isinstance(value, dict):
            state.setdefault(metric, {}).update(value)
        else:
            state[metric] = value

    for metric, command, extract in STATE_CHECKS.get(vendor, []):
        add(metric, command, extract)

    if vendor in ("cisco_ios", "cisco_xe"):
        vrfs = _vrf_names(run("show vrf") or "")
        if baseline:  # también las que existían antes, para detectar que desaparecieron
            vrfs = [*baseline.get("vrfs", []), *(v for v in vrfs if v not in baseline.get("vrfs", []))]
        if len(vrfs) > MAX_VRFS and not baseline:
            state["notes"].append(f"⚠ El equipo tiene {len(vrfs)} VRF: solo se verificaron las primeras {MAX_VRFS}.")
        state["vrfs"] = vrfs = vrfs[:MAX_VRFS]
        for vrf in vrfs:
            add("eigrp", f"show ip eigrp vrf {vrf} neighbors", lambda t, v=vrf: _eigrp(t, v))
            add("bgp", f"show ip bgp vpnv4 vrf {vrf} summary", lambda t, v=vrf: _bgp(t, v))
            add("vrf_routes", f"show ip route vrf {vrf} summary",
                lambda t, v=vrf: {v: n} if (n := _IOS_TOTAL(t)) is not None else {})
        # 'vpnv4 all' también lista los vecinos de las VRF: aquí se dejan solo los PE/RR, para no contarlos dos veces
        # (cuentan también los de la foto previa: uno que acaba de caer no pasa a ser un PE)
        in_vrf = {ip for s in (state, baseline or {}) for item, d in s.get("bgp", {}).items() if "(VRF " in item
                  for ip in d["ip"]}
        state["vpnv4"] = {k: v for k, v in state.get("vpnv4", {}).items() if k not in in_vrf}
    return state


# ---------- qué explica el propio cambio ----------


def _split_iface(name: str) -> tuple[str, str]:
    m = re.match(r"([a-z\-]+?)-?(\d.*)$", name.lower().replace(" ", ""))
    return (m[1], m[2]) if m else (name.lower(), "")


def _same_iface(shown: str, typed: str) -> bool:
    """'Gi0/1' = 'GigabitEthernet0/1'. Una subinterfaz (Gi0/1.10) depende de su interfaz (Gi0/1)."""
    (p1, n1), (p2, n2) = _split_iface(shown), _split_iface(typed)
    return (p1.startswith(p2) or p2.startswith(p1)) and (n1 == n2 or n1.startswith(n2 + "."))


def _expand_range(spec: str) -> list[str]:
    """'range Gi0/1 - 3 , Gi0/5' -> [Gi0/1, Gi0/2, Gi0/3, Gi0/5]"""
    out = []
    for part in spec.split(","):
        m = re.match(r"\s*([A-Za-z\-]+\s*(?:\d+/)*)(\d+)\s*-\s*(\d+)\s*$", part)
        if m and 0 <= int(m[3]) - int(m[2]) <= 128:
            out += [f"{m[1]}{i}" for i in range(int(m[2]), int(m[3]) + 1)]
        elif part.strip():
            out.append(part.strip())
    return [i.replace(" ", "") for i in out]


def intent(config_lines: list[str]) -> dict:
    """Lo que el cambio quita A PROPÓSITO: interfaces que apaga, IP que nombra y VRF que elimina.

    Tocar una interfaz (MTU, timers, autenticación) NO explica perder su vecino: eso es justo lo que hay que detectar.
    """
    downed, ips, vrfs, current = set(), set(), set(), []
    for line in config_lines:
        ips.update(re.findall(_IP, line))
        if m := re.match(r"^\s*no\s+interface\s+(.+)$", line, re.I):
            downed.update(_expand_range(m[1]))
        elif m := re.match(r"^\s*int(?:erface)?\s+(range\s+)?(.+)$", line, re.I):
            current = _expand_range(m[2])
        elif m := re.match(r"^(set|delete|deactivate)\s+interfaces\s+(\S+)(.*)$", line, re.I):  # Junos
            if m[1].lower() != "set" or m[3].strip() == "disable":
                downed.add(m[2])
        elif current and re.match(r"^\s*(?:shut(?:down)?|no\s+ip(?:v4)?\s+address|switchport)\s*$", line, re.I):
            downed.update(current)
        elif current and re.match(r"^\s*no\s+shut(?:down)?\s*$", line, re.I):
            downed.difference_update(current)  # apagar y encender: al final debe quedar arriba
        elif re.match(r"^\S", line) and not re.match(r"^(?:no\s+)?(?:ip|ipv4|mpls|description|shut|switchport)", line, re.I):
            current = []
        if m := re.match(r"^\s*no\s+(?:ip\s+vrf|vrf(?:\s+(?:definition|context))?|"
                         r"address-family\s+ipv4\s+(?:unicast\s+)?vrf)\s+(\S+)", line, re.I):
            vrfs.add(m[1])
    return {"downed": downed, "ips": ips, "vrfs": vrfs}


def _networks_of(running_config: str, downed: set[str]) -> list:
    """Subredes conectadas de las interfaces que el cambio apaga (para explicar la caída de un eBGP directo)."""
    nets, inside = [], False
    for line in running_config.splitlines():
        if m := re.match(r"^interface\s+(\S+)", line, re.I):
            inside = any(_same_iface(m[1], d) for d in downed)
        elif inside and (m := re.match(rf"^\s+ip(?:v4)?\s+address\s+({_IP})(?:/(\d+)|\s+({_IP}))", line, re.I)):
            try:
                nets.append(ipaddress.ip_interface(f"{m[1]}/{m[2] or m[3]}").network)
            except ValueError:
                pass
        elif re.match(r"^\S", line):
            inside = False
    return nets


def _vrf_turned_off(running_config: str, vrf: str, downed: set[str]) -> bool:
    """¿El cambio apaga TODAS las interfaces de la VRF? Entonces es normal que se quede sin rutas."""
    members, current = [], ""
    for line in running_config.splitlines():
        if m := re.match(r"^interface\s+(\S+)", line, re.I):
            current = m[1]
        elif re.match(rf"^\s+(?:ip\s+)?vrf\s+(?:forwarding\s+|member\s+)?{re.escape(vrf)}\s*$", line, re.I) and current:
            members.append(current)
        elif re.match(r"^\S", line):
            current = ""
    return bool(members) and all(any(_same_iface(i, d) for d in downed) for i in members)


def compare(before: dict, after: dict, config_lines: list[str], running_config: str = "") -> dict:
    """Compara el estado antes/después. Devuelve regresiones (inesperadas) y cambios esperados."""
    want = intent(config_lines)
    nets = _networks_of(running_config, want["downed"])
    regressions, expected, summary, checked = [], [], [], []

    def is_down(iface: str) -> bool:
        return any(_same_iface(iface, d) for d in want["downed"])

    def explained(metric: str, item: str, data: dict, gained: set[str]) -> bool:
        if metric == "interfaces":
            return is_down(item)
        if data["ip"] & want["ips"]:
            return True  # el cambio nombra a este vecino
        if data["via"] and all(is_down(i) for i in data["via"]):
            return True  # el único camino hacia el vecino se apagó a propósito
        if any(f"(VRF {v})" in item for v in want["vrfs"]):
            return True
        if any(g.split()[0] == item.split()[0] for g in gained):
            return True  # el mismo vecino reapareció por otra interfaz o en otra VRF
        return metric == "bgp" and any(ipaddress.ip_address(ip) in n for ip in data["ip"] for n in nets)

    for metric in ("interfaces", *NEIGHBOR_METRICS):
        b, a = before.get(metric), after.get(metric)
        if b is None or a is None or not (b or a):
            continue  # sin datos, o el protocolo no está en uso
        checked.append(metric)
        label = METRIC_LABELS[metric]
        summary.append(f"{label}: {len(b)} → {len(a)}")
        gained = set(a) - set(b)
        for item in sorted(set(b) - set(a)):
            (expected if explained(metric, item, b[item], gained) else regressions).append(f"{label}: perdido {item}")
        expected += [f"{label}: nuevo {item}" for item in sorted(gained)]

    def big_drop(b: int, a: int) -> bool:
        return b - a >= 5 and a < b * 0.8

    b, a = before.get("routes"), after.get("routes")
    if isinstance(b, int):
        a = a if isinstance(a, int) else 0
        checked.append("routes")
        summary.append(f"rutas: {b} → {a}")
        if big_drop(b, a):
            regressions.append(f"rutas: bajaron de {b} a {a} (más del 20 %)")

    vb, va = before.get("vrf_routes") or {}, after.get("vrf_routes") or {}
    if vb:
        checked.append("vrf_routes")
    for vrf, b in sorted(vb.items()):
        a = va.get(vrf)
        summary.append(f"rutas VRF {vrf}: {b} → {a if a is not None else 'sin VRF'}")
        if a is None:
            (expected if vrf in want["vrfs"] else regressions).append(f"VRF {vrf}: ya no existe")
        elif big_drop(b, a) or (b > 0 and a == 0):
            ok = vrf in want["vrfs"] or _vrf_turned_off(running_config, vrf, want["downed"])
            (expected if ok else regressions).append(f"rutas VRF {vrf}: bajaron de {b} a {a}")
    return {"regressions": regressions, "expected": expected, "summary": summary, "checked": checked,
            "notes": before.get("notes", [])}
