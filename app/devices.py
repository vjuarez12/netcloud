"""Acceso SSH multimarca a equipos de red (Netmiko), con modo solo lectura y auditoría.

Seguridad:
- Los comandos de consulta se validan contra una lista de prefijos de solo lectura por marca.
- Los cambios de configuración van por apply_config(), que el panel web obliga a aprobar.
- La clave de host SSH de cada equipo se verifica (TOFU por defecto) en la conexión real, para evitar suplantaciones.
- Antes y después de cada cambio se guarda un respaldo cifrado de la configuración (data/backups).
- Cada acción queda registrada en data/audit.log.
"""

import difflib
import json
import os
import re
import secrets
import socket
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import paramiko
from netmiko import ConnectHandler
from netmiko.exceptions import NetmikoAuthenticationException, NetmikoTimeoutException

from app import audit as audit_log
from app import db, netstate
from app.config import DATA_DIR, SSH_HOST_KEY_POLICY

KNOWN_HOSTS = DATA_DIR / "known_hosts"
MAX_OUTPUT = 12000

# Prefijos de comandos de solo lectura, por familia de sistema operativo.
_SHOW = r"^(show|ping|traceroute|dir|more)\b"
_RULES = {
    "show": _SHOW,
    "display": r"^(display|ping|tracert)\b",
    "fortinet": r"^(get|show|execute (ping|traceroute)|diagnose (sys (status|session list|ha status)|ip arp list|hardware deviceinfo))\b",
    "mikrotik": r"^/?([\w-]+[ /])*(print|export)(\s+[\w=.:/-]+)*\s*$|^/?ping\s.*\bcount=\d+",
}
# En RouterOS el verbo puede ir en medio de la ruta: estos verbos nunca se permiten en modo lectura.
_MIKROTIK_DENY = re.compile(
    r"\b(add|set|remove|unset|enable|disable|reset|reboot|shutdown|import|run|execute|upgrade|install|move)\b",
    re.IGNORECASE,
)

# Marca/plataforma -> (nombre visible, tipo de Netmiko, familia de reglas, requiere commit)
VENDORS = {
    "cisco_ios": ("Cisco IOS", "show", False),
    "cisco_xe": ("Cisco IOS-XE", "show", False),
    "cisco_nxos": ("Cisco NX-OS (Nexus)", "show", False),
    "cisco_asa": ("Cisco ASA", "show", False),
    "cisco_ftd": ("Cisco Firepower (FTD)", "show", False),
    "cisco_xr": ("Cisco IOS-XR", "show", True),
    "mikrotik_routeros": ("MikroTik RouterOS", "mikrotik", False),
    "ubiquiti_edgerouter": ("Ubiquiti EdgeRouter", "show", True),
    "ubiquiti_edgeswitch": ("Ubiquiti EdgeSwitch", "show", False),
    "ubiquiti_unifiswitch": ("Ubiquiti UniFi Switch", "show", False),
    "fortinet": ("Fortinet FortiGate", "fortinet", False),
    "paloalto_panos": ("Palo Alto PAN-OS", "show", True),
    "juniper_junos": ("Juniper JunOS", "show", True),
    "aruba_aoscx": ("Aruba AOS-CX", "show", False),
    "aruba_os": ("Aruba OS (controladora)", "show", False),
    "hp_procurve": ("HP / Aruba ProCurve", "show", False),
    "hp_comware": ("HP Comware / H3C", "display", False),
}

# Fragmentos prohibidos incluso en comandos de lectura (encadenar comandos o escribir archivos).
_FORBIDDEN = re.compile(r"[;\n\r`]|\|\s*(redirect|tee|append|save)\b|\bfile=", re.IGNORECASE)


def vendor_list() -> list[dict]:
    return [{"id": k, "name": v[0]} for k, v in VENDORS.items()]


def audit(user: str, device: str, action: str, commands: list[str], ok: bool, detail: str = "",
          backup: str | None = None) -> None:
    """Registra en la bitácora firmada (ver app/audit.py)."""
    audit_log.record(user, action, device, commands, ok, detail, backup=backup)


def read_audit(limit: int = 300) -> list[dict]:
    return audit_log.read(limit)


def _abbrev(*words: str) -> str:
    """Acepta abreviaturas de CLI: 'include' -> i, in, inc, incl... (como hace IOS)."""
    return "|".join(w[:i] for w in words for i in range(1, len(w) + 1))


# LISTA BLANCA de modificadores después de "|", por plataforma. Todo lo demás (redirect, tee, append,
# save, email, scp, bash, python...) queda bloqueado aunque una plataforma lo soporte.
_PIPE_RULES = {
    "cisco": re.compile(
        r"^(?:" + _abbrev("include", "exclude", "begin", "section", "count") + r"|grep|egrep|head|last|tail|wc|"
        r"no-more|json|json-pretty|xml|sort|uniq|utility (?:egrep|grep|head|tail|wc))(?:\s|$)", re.IGNORECASE),
    "juniper": re.compile(r"^(?:match|except|count|last|no-more|find|trim|display(?: (?:set|xml|json|inheritance))?)(?:\s|$)",
                          re.IGNORECASE),
    "paloalto": re.compile(r"^(?:match|except)(?:\s|$)", re.IGNORECASE),
    "display": re.compile(r"^(?:" + _abbrev("include", "exclude", "begin") + r"|count|by-linenum)(?:\s|$)", re.IGNORECASE),
    "fortinet": re.compile(r"^grep(?:\s|$)", re.IGNORECASE),
    "generic-show": re.compile(r"^(?:" + _abbrev("include", "exclude", "begin") + r")(?:\s|$)", re.IGNORECASE),
}


def _pipe_rule(vendor: str) -> re.Pattern | None:
    if vendor.startswith("cisco_"):
        return _PIPE_RULES["cisco"]
    if vendor == "juniper_junos":
        return _PIPE_RULES["juniper"]
    if vendor == "paloalto_panos":
        return _PIPE_RULES["paloalto"]
    if vendor == "fortinet":
        return _PIPE_RULES["fortinet"]
    if VENDORS[vendor][1] == "display":
        return _PIPE_RULES["display"]
    if VENDORS[vendor][1] == "mikrotik":
        return None  # RouterOS no usa "|": cualquier "|" se rechaza
    return _PIPE_RULES["generic-show"]


def _split_pipes(vendor: str, cmd: str) -> list[str]:
    """Separa el comando de sus modificadores "|", sin confundirlos con la alternancia de una expresión (A|B).

    - Entre comillas ("OSPF|BGP") la barra es texto en todas las plataformas.
    - Sin comillas solo se acepta en IOS/IOS-XE/ASA, pegada a ambos lados y detrás de include/exclude/begin/section:
      ahí todo lo que sigue es la expresión. En NX-OS y Junos sería otra tubería, así que se valida como tal.
    """
    if '\\' not in cmd:  # con barras invertidas el equipo podría cerrar las comillas en otro sitio
        cmd = re.sub(r'"[^"]*"', lambda m: m.group(0).replace("|", "\0"), cmd)
    if vendor in ("cisco_ios", "cisco_xe", "cisco_asa"):
        m = re.match(r"^([^|]*\|\s*(?:" + _abbrev("include", "exclude", "begin", "section") + r")\s+)(.*)$", cmd, re.I)
        if m:
            cmd = m.group(1) + re.sub(r"(?<=\S)\|(?=\S)", "\0", m.group(2))
    return [part.replace("\0", "|") for part in cmd.split("|")]


def validate_read_only(vendor: str, command: str) -> None:
    family = VENDORS[vendor][1]
    cmd = command.strip()
    base, *pipes = _split_pipes(vendor, cmd)
    base = base.strip()

    def reject(why: str = ""):
        raise PermissionError(
            f"'{cmd}' no es un comando de solo lectura permitido para {VENDORS[vendor][0]}{why}. "
            "Para cambiar la configuración usa apply_config (requiere aprobación del usuario)."
        )

    if _FORBIDDEN.search(cmd) or re.search(r"[<>]", cmd):
        reject(" (contiene caracteres o redirecciones no permitidas)")
    if family == "mikrotik" and _MIKROTIK_DENY.search(cmd):
        reject()
    if not re.match(_RULES[family], base, re.IGNORECASE):
        reject()
    rule = _pipe_rule(vendor)
    for pipe in pipes:
        modifier = pipe.strip()
        if rule is None or not modifier or not rule.match(modifier):
            reject(f" (el modificador '| {modifier.split(' ')[0] if modifier else ''}' no está en la lista permitida)")


def _verify_host_key(host: str, port: int) -> None:
    """Comprueba la clave SSH del equipo contra data/known_hosts (TOFU o estricto)."""
    if SSH_HOST_KEY_POLICY == "off":
        return
    known = paramiko.HostKeys()
    if KNOWN_HOSTS.exists():
        known.load(str(KNOWN_HOSTS))
    entry = host if port == 22 else f"[{host}]:{port}"

    with socket.create_connection((host, port), timeout=10) as sock:
        transport = paramiko.Transport(sock)
        try:
            transport.start_client(timeout=10)
            key = transport.get_remote_server_key()
        finally:
            transport.close()

    stored = known.lookup(entry)
    if stored is None:
        if SSH_HOST_KEY_POLICY == "strict":
            raise PermissionError(f"La clave SSH de {host} no está en known_hosts (modo estricto).")
        known.add(entry, key.get_name(), key)
        known.save(str(KNOWN_HOSTS))
    elif key.get_name() in stored and stored[key.get_name()] != key:
        raise PermissionError(
            f"⚠ La clave SSH de {host} CAMBIÓ desde la última conexión. Puede ser un ataque de suplantación "
            "o un equipo reemplazado. Si es legítimo, borra su línea en data/known_hosts."
        )


def _connect(device: dict):
    verify = SSH_HOST_KEY_POLICY != "off"
    if verify:
        # TOFU: la primera vez aprende la clave y la guarda en data/known_hosts;
        # después detecta si cambió con un mensaje claro.
        _verify_host_key(device["host"], device["port"])
    params = {
        "device_type": device["vendor"],
        "host": device["host"],
        "port": device["port"],
        "username": device["username"],
        "password": device["password"],
        "secret": device["secret"] or device["password"],
        "conn_timeout": 15,
        "auth_timeout": 20,
        # La clave se verifica OTRA VEZ en la conexión real: si un atacante en medio deja pasar la
        # comprobación previa e intercepta esta conexión (otra clave u otro tipo de clave), se rechaza.
        "ssh_strict": verify,
        "system_host_keys": False,
        "alt_host_keys": verify,
        "alt_key_file": str(KNOWN_HOSTS),
        "allow_agent": False,
        "use_keys": False,
    }
    return ConnectHandler(**params)


def _get(name: str) -> dict:
    device = db.get_device(name, with_credentials=True)
    if device is None:
        names = ", ".join(d["name"] for d in db.list_devices()) or "(inventario vacío)"
        raise ValueError(f"No existe el equipo '{name}'. Equipos disponibles: {names}")
    return device


def _friendly_error(e: Exception) -> str:
    text = str(e)
    if isinstance(e, paramiko.BadHostKeyException) or "not found in known_hosts" in text or "does not match" in text:
        return (
            "⚠ Conexión RECHAZADA: la clave SSH que presentó el equipo no coincide con la registrada. "
            "Puede ser un ataque de suplantación (man-in-the-middle) o un equipo reemplazado. "
            "Si es legítimo, borra su línea en data/known_hosts."
        )
    if isinstance(e, NetmikoAuthenticationException):
        return "Autenticación fallida: revisa usuario y contraseña del equipo en el inventario."
    if isinstance(e, ConnectionRefusedError):
        return "Conexión rechazada: el equipo está en la red pero el puerto SSH está cerrado (¿SSH deshabilitado o puerto incorrecto?)."
    if isinstance(e, (NetmikoTimeoutException, TimeoutError, socket.timeout)):
        return "Tiempo de espera agotado: el equipo no responde por SSH (¿apagado, firewall o puerto incorrecto?)."
    if isinstance(e, PermissionError):
        return str(e)
    if type(e).__name__ in ("ReadTimeout", "EOFError", "OSError") or "Socket is closed" in text:
        return "El equipo dejó de responder durante la operación (¿el cambio cortó la conexión de gestión?)."
    return f"{type(e).__name__}: {e}"


def _as_table(rows: list[dict]) -> str:
    """Salida estructurada (TextFSM) en una tabla compacta: más precisa y con menos tokens que el texto crudo."""
    if not rows:
        return "(sin resultados)"
    keys = [k for k in rows[0] if any(r.get(k) not in ("", [], None) for r in rows)]  # quita columnas vacías
    fmt = lambda v: ",".join(v) if isinstance(v, list) else str(v)  # noqa: E731
    lines = [" | ".join(keys)] + [" | ".join(fmt(r.get(k, "")) for k in keys) for r in rows]
    return "\n".join(lines)


def _send_read(conn, device: dict, cmd: str, structured: bool) -> str:
    out = conn.send_command(cmd, read_timeout=60, use_textfsm=structured)
    # Mínimo privilegio: solo se entra a modo enable si el comando lo necesita.
    if isinstance(out, str) and _needs_privilege(out) and device["secret"] and hasattr(conn, "enable") \
            and not _in_enable(conn):
        try:
            conn.enable()
            out = conn.send_command(cmd, read_timeout=60, use_textfsm=structured)
        except Exception:
            pass  # algunos equipos no tienen modo enable
    if isinstance(out, list):
        return f"[estructurado, {len(out)} filas]\n" + _as_table(out)
    return out.strip()


def run_show_commands(name: str, commands: list[str], user: str, structured: bool = True) -> str:
    """Comandos de lectura. Con structured=True, las salidas con plantilla TextFSM (ntc-templates) llegan como tabla."""
    device = _get(name)
    for cmd in commands:
        validate_read_only(device["vendor"], cmd)
    try:
        with _connect(device) as conn:
            parts = [f"### {device['name']}# {cmd}\n{_send_read(conn, device, cmd, structured)}" for cmd in commands]
    except Exception as e:
        audit(user, device["name"], "show", commands, False, str(e))
        raise RuntimeError(_friendly_error(e)) from e
    audit(user, device["name"], "show", commands, True)
    return "\n\n".join(parts)[:MAX_OUTPUT]


# ---------- cambios: validación antes/después y reversión automática ----------

REVERT_MINUTES = int(os.getenv("CHANGE_REVERT_MINUTES", "5"))
# Cuánto esperar la respuesta del equipo al aplicar configuración (segundos)
CONFIG_READ_TIMEOUT = int(os.getenv("CHANGE_READ_TIMEOUT", "120"))
# Espera antes de verificar. Un vecino no cae al instante: EIGRP tarda 15 s y OSPF 40 s con los timers normales
# (BGP, 180 s, no se alcanza a cubrir). Si tras la espera hay regresiones, se espera una vez más por si el
# protocolo está reconvergiendo. Nunca usa más de la mitad del temporizador de reversión.
CHANGE_SETTLE_SECONDS = min(int(os.getenv("CHANGE_SETTLE_SECONDS", "45")), REVERT_MINUTES * 60 // 4)
# Mecanismo nativo de reversión por plataforma:
#   "revert_timer"      IOS / IOS-XE: configure terminal revert timer N + configure confirm (requiere 'archive')
#   "commit_confirmed"  Junos / IOS-XR: commit confirmed N + commit
#   "checkpoint"        NX-OS: checkpoint + rollback running-config checkpoint
REVERT_MODE = {
    "cisco_ios": "revert_timer", "cisco_xe": "revert_timer",
    "juniper_junos": "commit_confirmed", "cisco_xr": "commit_confirmed",
    "cisco_nxos": "checkpoint",
}


def revert_description(vendor: str) -> str:
    mode = REVERT_MODE.get(vendor)
    if mode == "revert_timer":
        return (f"Reversión automática: el equipo vuelve solo a la configuración anterior en {REVERT_MINUTES} min si no se "
                "confirma (configure terminal revert timer; requiere 'archive' configurado en el equipo).")
    if mode == "commit_confirmed":
        return f"Reversión automática: commit confirmed de {REVERT_MINUTES} min; si no se confirma, el equipo revierte solo."
    if mode == "checkpoint":
        return "Reversión automática: checkpoint previo; si la verificación falla se hace rollback al checkpoint."
    return "Esta plataforma no tiene reversión automática: si algo falla, se revierte manualmente con el respaldo previo."


def _revert_now(conn, mode: str, checkpoint: str) -> str:
    if mode == "revert_timer":
        return conn.send_command_timing("configure revert now")
    if mode == "commit_confirmed":
        out = conn.send_config_set(["rollback 1"] if conn.device_type == "juniper_junos"
                                   else ["rollback configuration last 1"], exit_config_mode=False)
        if conn.device_type == "juniper_junos":
            out += conn.commit()
        conn.exit_config_mode()
        return out
    if mode == "checkpoint":
        return conn.send_command(f"rollback running-config checkpoint {checkpoint}", read_timeout=180)
    return ""


def _confirm(conn, mode: str, checkpoint: str) -> str:
    if mode == "revert_timer":
        return conn.send_command_timing("configure confirm")
    if mode == "commit_confirmed":
        conn.config_mode()
        out = conn.commit()  # un commit normal confirma el commit confirmed pendiente
        conn.exit_config_mode()
        return out
    if mode == "checkpoint":
        return conn.send_command(f"no checkpoint {checkpoint}")
    return ""


def _verify_change(conn, vendor: str, before: dict, lines: list[str], running: str) -> dict:
    """Espera la convergencia, vuelve a medir y compara. Con regresiones, da una segunda oportunidad."""
    time.sleep(CHANGE_SETTLE_SECONDS)
    report = netstate.compare(before, netstate.snapshot(conn, vendor, before), lines, running)
    if report["regressions"]:
        time.sleep(CHANGE_SETTLE_SECONDS)
        report = netstate.compare(before, netstate.snapshot(conn, vendor, before), lines, running)
    return report


def apply_config(name: str, lines: list[str], save: bool, user: str, audit_lines: list[str] | None = None,
                 approved_by: str = "") -> str:
    """Aplica un cambio como lo haría un ingeniero cuidadoso:

    1. Respaldo previo cifrado (sin él, NO se aplica nada).
    2. Foto del estado: interfaces, vecinos OSPF/EIGRP/BGP/VPNv4/LDP y rutas, también por VRF.
    3. Aplica con el mecanismo nativo de reversión (revert timer / commit confirmed / checkpoint).
    4. Espera la convergencia, toma otra foto y compara. Si algo que funcionaba dejó de funcionar y el cambio
       no lo explica -> REVIERTE. Si todo está bien -> confirma.
    5. Respaldo posterior y diff.
    Si la conexión se pierde a mitad (p. ej. el cambio cortó el acceso), el equipo revierte solo al vencer
    el temporizador.
    """
    device = _get(name)
    vendor = device["vendor"]
    logged = audit_lines if audit_lines is not None else lines
    commit_needed = VENDORS[vendor][2]
    backup_cmd = BACKUP_COMMANDS[vendor]
    mode = REVERT_MODE.get(vendor)
    checkpoint = f"netagent_{secrets.token_hex(4)}"
    backup_id, timer_armed, armed_at, applied, notes = None, False, 0.0, False, []
    report = {"regressions": [], "expected": [], "summary": [], "checked": [], "notes": []}
    rolled_back = False
    try:
        with _connect(device) as conn:
            if device["secret"] and hasattr(conn, "enable"):
                try:
                    conn.enable()
                except Exception:
                    pass
            # 1) Respaldo previo
            before = conn.send_command(backup_cmd, read_timeout=180)
            if len(before.strip()) < 20 or _looks_like_cli_error(before):
                raise RuntimeError(
                    f"No se pudo obtener el respaldo previo con '{backup_cmd}'. Por seguridad no se aplicó el cambio."
                )
            backup_id = save_backup(device["name"], "antes", before)
            # 2) Estado previo
            state_before = netstate.snapshot(conn, vendor) if netstate.supported(vendor) else {}
            # 3) Cambio con reversión nativa
            if mode == "revert_timer":
                archive = conn.send_command("show archive")
                if re.search(r"not enabled|Invalid input", archive, re.I):
                    mode = None
                    notes.append("⚠ Sin reversión automática: el equipo no tiene 'archive' configurado "
                                 "(sugerencia: 'archive' + 'path flash:archive' para habilitar revert timer).")
            if mode == "checkpoint":
                conn.send_command(f"checkpoint {checkpoint}", read_timeout=CONFIG_READ_TIMEOUT)
            if mode == "revert_timer":
                timer_armed, armed_at = True, time.monotonic()  # se arma en el equipo al entrar a configuración
                out = conn.send_config_set(lines, read_timeout=CONFIG_READ_TIMEOUT,
                                           config_mode_command=f"configure terminal revert timer {REVERT_MINUTES}")
            elif mode == "commit_confirmed":
                out = conn.send_config_set(lines, read_timeout=CONFIG_READ_TIMEOUT, exit_config_mode=False)
                delay = REVERT_MINUTES if vendor == "juniper_junos" else REVERT_MINUTES * 60  # Junos: min, XR: s
                timer_armed, armed_at = True, time.monotonic()  # el commit confirmed arma la reversión en el equipo
                out += "\n" + conn.commit(confirm=True, confirm_delay=delay)
                conn.exit_config_mode()
            else:
                out = conn.send_config_set(lines, read_timeout=CONFIG_READ_TIMEOUT)
                if commit_needed:
                    out += "\n" + conn.commit()
            # 4) Verificación
            applied = True
            if state_before:
                report = _verify_change(conn, vendor, state_before, lines, before)
            if timer_armed and time.monotonic() - armed_at > REVERT_MINUTES * 60 - 20:
                raise RuntimeError("La verificación tardó más que el temporizador de reversión. Sube CHANGE_REVERT_MINUTES.")
            if report["regressions"] and mode:
                out += "\n" + _revert_now(conn, mode, checkpoint)
                rolled_back = True
            elif mode:
                out += "\n" + _confirm(conn, mode, checkpoint)
            timer_armed = False
            if save and not commit_needed and not report["regressions"]:  # nunca guardar un cambio con regresión
                out += "\n" + conn.save_config()
            # 5) Respaldo posterior
            after = conn.send_command(backup_cmd, read_timeout=180)
            save_backup(device["name"], "despues", after, backup_id)
    except Exception as e:
        detail = str(e)
        msg = _friendly_error(e)
        if timer_armed:
            msg += (f" ⚠ El cambio quedó sin confirmar: el equipo volverá SOLO a la configuración anterior en "
                    f"{REVERT_MINUTES} minutos (reversión automática).")
        elif applied:
            msg += (" ⚠ El cambio YA SE APLICÓ, pero no se pudo completar la verificación. Revisa el equipo y, si hace "
                    "falta, revierte con el respaldo previo.")
        audit_log.record(user, "config", device["name"], logged, False, detail, backup=backup_id,
                         approved_by=approved_by or None)
        raise RuntimeError(msg + (f" Respaldo previo: {backup_id}" if backup_id else "")) from e

    action = "config-revertido" if rolled_back else "config"
    audit_log.record(user, action, device["name"], logged, not report["regressions"],
                     "; ".join(report["regressions"]) if report["regressions"] else ("guardado" if save else ""),
                     backup=backup_id, approved_by=approved_by or None)
    diff = "\n".join(
        difflib.unified_diff(normalize_config(before).splitlines(), normalize_config(after).splitlines(),
                             "antes", "después", lineterm="", n=1)
    ) or "(sin diferencias en la configuración)"
    if rolled_back:
        verdict = "❌ REGRESIÓN DETECTADA: el cambio se REVIRTIÓ automáticamente.\n- " + "\n- ".join(report["regressions"])
    elif report["regressions"]:
        verdict = ("⚠ REGRESIÓN DETECTADA y esta plataforma no revierte sola. Revisa ya y, si hace falta, revierte con "
                   "el respaldo previo:\n- " + "\n- ".join(report["regressions"]))
    elif report["checked"]:
        verdict = "✅ Verificación posterior sin regresiones."
    else:
        verdict = "ℹ Sin verificación automática del estado para esta plataforma."
    parts = [
        f"Respaldo previo guardado: {backup_id}",
        verdict,
        *(["Cambios esperados: " + "; ".join(report["expected"])] if report["expected"] else []),
        *(["Estado antes → después: " + "; ".join(report["summary"])] if report["summary"] else []),
        *notes,
        *report["notes"],
        f"--- Cambios en la configuración ---\n{diff}",
        f"--- Salida del equipo ---\n{out.strip()}",
    ]
    return "\n\n".join(parts)[:MAX_OUTPUT]


# ---------- respaldos de configuración (cifrados) ----------

# Comando que muestra la configuración completa, por plataforma.
BACKUP_COMMANDS = {
    "cisco_ios": "show running-config",
    "cisco_xe": "show running-config",
    "cisco_nxos": "show running-config",
    "cisco_asa": "show running-config",
    "cisco_ftd": "show running-config",
    "cisco_xr": "show running-config",
    "mikrotik_routeros": "/export",
    "ubiquiti_edgerouter": "show configuration commands",
    "ubiquiti_edgeswitch": "show running-config",
    "ubiquiti_unifiswitch": "show running-config",
    "fortinet": "show",
    "paloalto_panos": "show config running",
    "juniper_junos": "show configuration | display set",
    "aruba_aoscx": "show running-config",
    "aruba_os": "show running-config",
    "hp_procurve": "show running-config",
    "hp_comware": "display current-configuration",
}
BACKUP_DIR = DATA_DIR / "backups"
_BACKUP_ID = re.compile(r"^[\w.\-]+_\d{8}T\d{6}Z_[0-9a-f]{6}$")
BACKUP_KINDS = ("antes", "despues", "programado")

# Configuración guardada (la que carga al reiniciar), en plataformas donde puede diferir de la activa.
# Junos, IOS-XR y PAN-OS usan modelo de commit; FortiGate y MikroTik guardan automáticamente.
STARTUP_COMMANDS = {
    "cisco_ios": "show startup-config", "cisco_xe": "show startup-config", "cisco_nxos": "show startup-config",
    "cisco_asa": "show startup-config", "aruba_os": "show startup-config", "aruba_aoscx": "show startup-config",
    "hp_procurve": "show config", "hp_comware": "display saved-configuration",
    "ubiquiti_edgeswitch": "show startup-config",
}

# Líneas que cambian solas (marcas de tiempo, contadores) y no son cambios de configuración.
_VOLATILE = re.compile(
    r"^\s*(Building configuration|Current configuration|Using \d+ out of|! Last configuration change|"
    r"! NVRAM config last updated|! No configuration change since|!Time:|!Running configuration last done|"
    r"!Startup config saved|ntp clock-period|## Last commit|# \w{3} \w{3} +\d+ \d|"
    r"# (?:20\d\d|software id)|#config-version|#conf_file_ver|#buildno)",
    re.I,
)


def normalize_config(text: str) -> str:
    lines = [ln.rstrip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln.strip() and ln.strip() != "!" and not _VOLATILE.match(ln))


def config_diff(old: str, new: str, old_label: str, new_label: str) -> list[str]:
    """Diferencias reales entre dos configuraciones (sin marcas de tiempo)."""
    return [ln for ln in difflib.unified_diff(normalize_config(old).splitlines(), normalize_config(new).splitlines(),
                                              old_label, new_label, lineterm="", n=0)
            if ln[:1] in "+-" and not ln.startswith(("+++", "---"))]


BACKUP_RETENTION_DAYS = int(os.getenv("BACKUP_RETENTION_DAYS", "90"))


def prune_scheduled_backups() -> int:
    """Borra respaldos PROGRAMADOS más viejos que BACKUP_RETENTION_DAYS (los de cambios se conservan siempre),
    pero nunca el más reciente de cada equipo."""
    if not BACKUP_DIR.exists() or BACKUP_RETENTION_DAYS <= 0:
        return 0
    cutoff = datetime.now(timezone.utc).timestamp() - BACKUP_RETENTION_DAYS * 86400
    newest: dict[str, str] = {}
    files = []
    for p in BACKUP_DIR.glob("*_programado.cfg.enc"):
        bid = p.name[: -len("_programado.cfg.enc")]
        device, stamp, _ = bid.rsplit("_", 2)
        files.append((p, device, stamp))
        newest[device] = max(newest.get(device, ""), stamp)
    removed = 0
    for p, device, stamp in files:
        ts = datetime.strptime(stamp, "%Y%m%dT%H%M%SZ").replace(tzinfo=timezone.utc).timestamp()
        if ts < cutoff and stamp != newest[device]:
            p.unlink()
            removed += 1
    return removed


def latest_backup(device_name: str) -> tuple[str, str] | None:
    """(id, tipo) del respaldo más reciente de un equipo que refleja su configuración final (después/programado)."""
    if not BACKUP_DIR.exists():
        return None
    candidates = []
    for p in BACKUP_DIR.glob(f"{device_name}_*.cfg.enc"):
        bid, kind = p.name[: -len(".cfg.enc")].rsplit("_", 1)
        if kind in ("despues", "programado") and bid.rsplit("_", 2)[0] == device_name:
            # Se ordena por la fecha real del archivo (la marca del id solo tiene resolución de segundos)
            candidates.append((p.stat().st_mtime_ns, bid, kind))
    if not candidates:
        return None
    _, bid, kind = max(candidates)
    return bid, kind


def _parse_facts(vendor: str, show_version: str) -> dict:
    """Versión, modelo, serie y tiempo encendido (uptime) desde 'show version' (TextFSM, con respaldo por regex)."""
    facts = {"version": None, "model": None, "serial": None, "uptime": None}
    try:
        from netmiko.utilities import get_structured_data
        parsed = get_structured_data(show_version, platform=vendor, command="show version")
    except Exception:
        parsed = None
    if isinstance(parsed, list) and parsed:
        row = parsed[0]
        first = lambda *keys: next(  # noqa: E731
            (", ".join(row[k]) if isinstance(row[k], list) else row[k] for k in keys if row.get(k)), None)
        facts.update(version=first("version", "os", "junos_version"), model=first("hardware", "model", "platform"),
                     serial=first("serial", "serial_number"), uptime=first("uptime"))
    if not facts["uptime"]:
        m = re.search(r"uptime is (.+)", show_version, re.I)
        facts["uptime"] = m.group(1).strip() if m else None
    if not facts["version"]:
        m = re.search(r"Version\s+([\w.()\-]+)", show_version)
        facts["version"] = m.group(1) if m else None
    return facts


FACTS_COMMANDS = {v: "show version" for v in VENDORS}
FACTS_COMMANDS.update({"fortinet": "get system status", "mikrotik_routeros": "/system resource print",
                       "hp_comware": "display version", "paloalto_panos": "show system info"})


def collect_health(name: str) -> dict:
    """Revisión de solo lectura de un equipo: configuración activa (respaldo), guardada, versión y uptime."""
    device = _get(name)
    vendor = device["vendor"]
    with _connect(device) as conn:
        if device["secret"] and hasattr(conn, "enable"):
            try:
                conn.enable()
            except Exception:
                pass
        running = conn.send_command(BACKUP_COMMANDS[vendor], read_timeout=180)
        if len(running.strip()) < 20 or _looks_like_cli_error(running):
            raise RuntimeError(f"No se pudo leer la configuración con '{BACKUP_COMMANDS[vendor]}'.")
        startup = conn.send_command(STARTUP_COMMANDS[vendor], read_timeout=180) if vendor in STARTUP_COMMANDS else None
        version_out = conn.send_command(FACTS_COMMANDS[vendor], read_timeout=60)
    return {"device": device, "running": running, "startup": startup, "facts": _parse_facts(vendor, version_out)}


def _needs_privilege(output: str) -> bool:
    head = output.strip()[:300].lower()
    return any(m in head for m in ("% invalid input", "privilege", "not authorized", "access denied",
                                   "% authorization failed", "permission denied"))


def _in_enable(conn) -> bool:
    try:
        return bool(conn.check_enable_mode())
    except Exception:
        return True  # plataformas sin modo enable


def _looks_like_cli_error(text: str) -> bool:
    head = text.strip()[:200].lower()
    return any(m in head for m in ("% invalid", "invalid input", "unknown command", "syntax error", "bad command"))


def save_backup(device_name: str, kind: str, config_text: str, backup_id: str | None = None) -> str:
    """Guarda la configuración cifrada en data/backups/<id>_<antes|despues>.cfg.enc y devuelve el id."""
    BACKUP_DIR.mkdir(parents=True, exist_ok=True)
    if backup_id is None:
        stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"{device_name}_{stamp}_{secrets.token_hex(3)}"
    (BACKUP_DIR / f"{backup_id}_{kind}.cfg.enc").write_text(db.encrypt(config_text), encoding="utf-8")
    return backup_id


def list_backups(limit: int = 100) -> list[dict]:
    if not BACKUP_DIR.exists():
        return []
    ids = sorted({p.name.rsplit("_", 1)[0] for p in BACKUP_DIR.glob("*.cfg.enc")}, reverse=True)[:limit]
    out = []
    for bid in ids:
        device, stamp, _ = bid.rsplit("_", 2)
        kinds = [k for k in BACKUP_KINDS if (BACKUP_DIR / f"{bid}_{k}.cfg.enc").exists()]
        out.append({"id": bid, "device": device, "time": datetime.strptime(stamp, "%Y%m%dT%H%M%SZ")
                    .replace(tzinfo=timezone.utc).isoformat(), "kinds": kinds})
    return out


def read_backup(backup_id: str, kind: str) -> str:
    """Descifra un respaldo. Valida el id para evitar acceso a otros archivos (path traversal)."""
    if not _BACKUP_ID.match(backup_id) or kind not in BACKUP_KINDS:
        raise ValueError("Respaldo inválido.")
    path = BACKUP_DIR / f"{backup_id}_{kind}.cfg.enc"
    if not path.exists():
        raise FileNotFoundError("Respaldo no encontrado.")
    return db.decrypt(path.read_text(encoding="utf-8"))


def _icmp(host: str) -> bool:
    import platform
    import subprocess
    win = platform.system() == "Windows"
    opts = ["-n", "1", "-w", "1000"] if win else ["-c", "1", "-W", "1"]
    try:
        r = subprocess.run(["ping", *opts, host], capture_output=True, timeout=4)
        return r.returncode == 0 and b"ttl=" in r.stdout.lower()
    except (OSError, subprocess.TimeoutExpired):
        return False


def check_reachability(devices: list[dict] | None = None) -> dict[int, dict]:
    """Prueba en paralelo SSH (TCP) e ICMP de cada equipo.
    online = SSH responde; icmp = responde ping. "Ping sí, SSH no" suele ser SSH caído o una ACL en las VTY."""
    devices = devices if devices is not None else db.list_devices()

    def probe(d: dict):
        icmp = _icmp(d["host"]) if not d["host"].startswith("-") else False
        start = time.perf_counter()
        try:
            with socket.create_connection((d["host"], d["port"]), timeout=3):
                return d["id"], {"online": True, "icmp": icmp,
                                 "latency_ms": round((time.perf_counter() - start) * 1000)}
        except OSError:
            return d["id"], {"online": False, "icmp": icmp, "latency_ms": None}

    if not devices:
        return {}
    with ThreadPoolExecutor(max_workers=32) as pool:
        return dict(pool.map(probe, devices))
