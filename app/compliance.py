"""Auditoría de endurecimiento (hardening) de la configuración, con reglas fijas (sin IA).

Basada en buenas prácticas de Cisco (guía de hardening de IOS/NX-OS) y CIS. Se evalúa sobre la
configuración activa en tu VM; la evidencia que se guarda o se muestra pasa por el filtro de privacidad.
"""

import re
from dataclasses import dataclass
from typing import Callable

from app.privacy import Redactor


@dataclass
class Rule:
    id: str
    title: str
    severity: str  # "alta" | "media" | "baja"
    check: Callable[[str], tuple[bool, str]]  # config -> (cumple, evidencia)
    fix: str


def _blocks(config: str, header: str) -> list[tuple[str, str]]:
    """Bloques de configuración estilo IOS: [(línea de encabezado, cuerpo indentado)]."""
    out, current, body = [], None, []
    for line in config.splitlines():
        if re.match(header, line):
            if current is not None:
                out.append((current, "\n".join(body)))
            current, body = line.strip(), []
        elif current is not None and line.startswith((" ", "\t")):
            body.append(line)
        elif current is not None:
            out.append((current, "\n".join(body)))
            current, body = None, []
    if current is not None:
        out.append((current, "\n".join(body)))
    return out


def _has(pattern: str) -> Callable[[str], tuple[bool, str]]:
    def check(cfg: str):
        m = re.search(pattern, cfg, re.M | re.I)
        return (bool(m), m.group(0).strip() if m else "no está configurado")
    return check


def _lacks(pattern: str) -> Callable[[str], tuple[bool, str]]:
    def check(cfg: str):
        found = [m.group(0).strip() for m in re.finditer(pattern, cfg, re.M | re.I)]
        return (not found, "; ".join(found[:5]) if found else "")
    return check


def _vty_all(test: Callable[[str], bool], what: str) -> Callable[[str], tuple[bool, str]]:
    def check(cfg: str):
        vtys = _blocks(cfg, r"^line vty")
        if not vtys:
            return False, "no se encontraron líneas VTY"
        bad = [h for h, body in vtys if not test(body)]
        return (not bad, f"{what}: {', '.join(bad)}" if bad else f"{len(vtys)} bloques VTY correctos")
    return check


def _ssh_only(body: str) -> bool:
    m = re.search(r"^\s*transport input (.+)$", body, re.M)
    return bool(m) and m.group(1).strip() in ("ssh", "none")


def _exec_timeout_ok(body: str) -> bool:
    m = re.search(r"^\s*exec-timeout (\d+)(?:\s+(\d+))?", body, re.M)
    return bool(m) and not (m.group(1) == "0" and (m.group(2) or "0") == "0") and int(m.group(1)) <= 15


def _user_secrets(cfg: str) -> tuple[bool, str]:
    weak = [m.group(1) for m in re.finditer(r"^username (\S+) .*?password (?:0|7)? ?\S+", cfg, re.M)]
    md5 = re.findall(r"^(?:username \S+ .*secret 5|enable secret 5) ", cfg, re.M)
    # Nota: los textos propios evitan la forma "palabra-clave valor" (p. ej. "secret configurado"),
    # que el filtro de privacidad confundiría con un secreto real.
    if weak:
        return False, "usuarios con contraseña en texto plano o tipo 7 (reversible): " + "; ".join(weak[:5])
    if md5:
        return False, "hashes tipo 5 (MD5) en lugar de tipo 8/9"
    return True, "usuarios con hash tipo 8/9"


def _enable_secret(cfg: str) -> tuple[bool, str]:
    if re.search(r"^enable password", cfg, re.M):
        return False, "usa enable con contraseña débil (enable password); usar hash (enable secret tipo 8/9)"
    present = bool(re.search(r"^enable (?:secret|algorithm-type)", cfg, re.M))
    return present, "enable con hash: presente" if present else "enable con hash: ausente"


def _snmp(cfg: str) -> tuple[bool, str]:
    rw = re.findall(r"^snmp-server community \S+ RW", cfg, re.M | re.I)
    any_v2 = re.findall(r"^snmp-server community \S+", cfg, re.M | re.I)
    if rw:
        return False, f"SNMP v1/v2c de lectura-escritura (RW) en texto plano: {len(rw)}"
    if any_v2:
        return False, f"SNMP v1/v2c sin cifrado: {len(any_v2)} (usar SNMPv3 authPriv)"
    return True, "sin SNMP v1/v2c"


IOS_RULES = [
    Rule("ios-vty-ssh", "VTY solo por SSH (sin telnet)", "alta", _vty_all(_ssh_only, "sin 'transport input ssh'"),
         "line vty 0 15 → transport input ssh"),
    Rule("ios-ssh-v2", "SSH versión 2", "alta", _has(r"^ip ssh version 2"), "ip ssh version 2"),
    Rule("ios-vty-acl", "ACL de acceso en las VTY", "alta",
         _vty_all(lambda b: bool(re.search(r"^\s*access-class \S+ in", b, re.M)), "sin access-class"),
         "line vty 0 15 → access-class <ACL-GESTION> in"),
    Rule("ios-exec-timeout", "Timeout de sesión en VTY (≤15 min, distinto de 0)", "media",
         _vty_all(_exec_timeout_ok, "sin exec-timeout adecuado"), "line vty 0 15 → exec-timeout 10 0"),
    Rule("ios-enable-secret", "enable secret (no enable password)", "alta", _enable_secret,
         "no enable password / enable algorithm-type scrypt secret <clave>"),
    Rule("ios-user-secret", "Usuarios con 'secret' tipo 8/9", "alta", _user_secrets,
         "username <u> privilege 15 algorithm-type scrypt secret <clave>"),
    Rule("ios-pwd-encryption", "service password-encryption", "baja", _has(r"^service password-encryption"),
         "service password-encryption"),
    Rule("ios-aaa", "AAA habilitado", "media", _has(r"^aaa new-model"), "aaa new-model (+ TACACS+/RADIUS)"),
    Rule("ios-http", "Servidor HTTP deshabilitado", "media", _lacks(r"^ip http server\s*$"), "no ip http server"),
    Rule("ios-snmp", "Sin SNMP v1/v2c (solo SNMPv3)", "alta", _snmp,
         "no snmp-server community … / snmp-server group G v3 priv + usuarios v3"),
    Rule("ios-logging", "Logging a un servidor syslog", "media", _has(r"^logging (?:host )?\d{1,3}(?:\.\d{1,3}){3}"),
         "logging host <ip-syslog>"),
    Rule("ios-timestamps", "Marcas de tiempo en logs", "baja", _has(r"^service timestamps log datetime"),
         "service timestamps log datetime msec localtime show-timezone"),
    Rule("ios-ntp", "NTP configurado", "media", _has(r"^ntp server"), "ntp server <ip>"),
    Rule("ios-ntp-auth", "NTP autenticado", "baja", _has(r"^ntp authenticate"),
         "ntp authenticate / ntp authentication-key … / ntp trusted-key …"),
    Rule("ios-login-block", "Bloqueo de intentos de login", "media", _has(r"^login block-for"),
         "login block-for 120 attempts 5 within 60"),
    Rule("ios-source-route", "IP source routing deshabilitado", "baja", _has(r"^no ip source-route"), "no ip source-route"),
    Rule("ios-banner", "Banner de aviso legal", "baja", _has(r"^banner (?:login|motd)"), "banner login ^C Acceso autorizado ^C"),
    Rule("ios-copp", "Control-plane policing (CoPP)", "baja", _has(r"^control-plane\s*\n\s+service-policy input"),
         "control-plane → service-policy input <POLITICA-COPP>"),
]

NXOS_RULES = [
    Rule("nxos-telnet", "Telnet deshabilitado", "alta", _lacks(r"^feature telnet"), "no feature telnet"),
    Rule("nxos-snmp", "Sin SNMP v1/v2c (solo SNMPv3)", "alta", _snmp, "no snmp-server community …"),
    Rule("nxos-pwd-strength", "Validación de contraseñas fuertes", "media", _lacks(r"^no password strength-check"),
         "password strength-check"),
    Rule("nxos-aaa", "AAA con TACACS+ o RADIUS", "media", _has(r"^aaa authentication login default group"),
         "aaa authentication login default group <TACACS>"),
    Rule("nxos-logging", "Logging a un servidor syslog", "media", _has(r"^logging server"), "logging server <ip>"),
    Rule("nxos-ntp", "NTP configurado", "media", _has(r"^ntp server"), "ntp server <ip> use-vrf management"),
    Rule("nxos-exec-timeout", "Timeout de sesión en VTY", "media",
         _vty_all(_exec_timeout_ok, "sin exec-timeout adecuado"), "line vty → exec-timeout 10"),
    Rule("nxos-banner", "Banner de aviso legal", "baja", _has(r"^banner motd"), "banner motd #Acceso autorizado#"),
]

ASA_RULES = [
    Rule("asa-telnet", "Sin acceso telnet", "alta", _lacks(r"^telnet \d"), "no telnet …"),
    Rule("asa-ssh-v2", "SSH versión 2", "alta", _has(r"^ssh version 2"), "ssh version 2"),
    Rule("asa-snmp", "Sin SNMP v1/v2c", "alta", _lacks(r"^snmp-server host .* community"), "usar snmp-server host … version 3"),
    Rule("asa-logging", "Logging a un servidor syslog", "media", _has(r"^logging host"), "logging host <if> <ip>"),
    Rule("asa-ntp", "NTP configurado", "media", _has(r"^ntp server"), "ntp server <ip>"),
    Rule("asa-timeout", "Timeout de SSH", "media", _has(r"^ssh timeout \d"), "ssh timeout 10"),
]

JUNOS_RULES = [
    Rule("junos-telnet", "Telnet deshabilitado", "alta", _lacks(r"^set system services telnet"),
         "delete system services telnet"),
    Rule("junos-root-ssh", "Sin login de root por SSH", "alta",
         lambda c: (bool(re.search(r"root-login deny", c)), "root-login deny" if re.search(r"root-login deny", c)
                    else "ssh permite login de root"), "set system services ssh root-login deny"),
    Rule("junos-snmp", "Sin SNMP v1/v2c", "alta", _lacks(r"^set snmp community"), "usar set snmp v3 …"),
    Rule("junos-syslog", "Syslog a un servidor", "media", _has(r"^set system syslog host"), "set system syslog host <ip> any notice"),
    Rule("junos-ntp", "NTP configurado", "media", _has(r"^set system ntp server"), "set system ntp server <ip>"),
    Rule("junos-banner", "Banner de aviso legal", "baja", _has(r"^set system login message"),
         'set system login message "Acceso autorizado"'),
]

RULES = {"cisco_ios": IOS_RULES, "cisco_xe": IOS_RULES, "cisco_nxos": NXOS_RULES, "cisco_asa": ASA_RULES,
         "juniper_junos": JUNOS_RULES}
_SEVERITY_ORDER = {"alta": 0, "media": 1, "baja": 2}


def evaluate(vendor: str, config: str) -> dict:
    rules = RULES.get(vendor)
    if not rules:
        return {"supported": False, "passed": 0, "total": 0, "findings": []}
    redactor = Redactor("secrets")  # la evidencia nunca muestra secretos
    findings = []
    for rule in rules:
        try:
            ok, evidence = rule.check(config)
        except Exception as e:  # una regla rota no debe tumbar la revisión
            ok, evidence = False, f"error al evaluar: {e}"
        findings.append({"id": rule.id, "title": rule.title, "severity": rule.severity, "ok": ok,
                         "evidence": redactor.redact(evidence, vendor)[:300], "fix": rule.fix})
    findings.sort(key=lambda f: (f["ok"], _SEVERITY_ORDER[f["severity"]]))
    passed = sum(f["ok"] for f in findings)
    return {"supported": True, "passed": passed, "total": len(findings), "findings": findings}
