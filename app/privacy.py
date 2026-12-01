"""Filtro de privacidad: oculta datos sensibles ANTES de que lleguen a la IA, sin quitarle objetividad.

Principios:
1. Los secretos (contraseñas, hashes, llaves, communities SNMP, PSK de VPN/WiFi, llaves privadas)
   se reemplazan por marcadores como  [SECRETO#3: texto plano, 6 caracteres, valor por defecto/débil].
   La IA nunca ve el valor, pero sí lo que necesita para opinar con objetividad:
   - que el secreto existe y de qué tipo es,
   - qué tan fuerte es su protección (texto plano, tipo 7 reversible, MD5, scrypt...),
   - si es un valor por defecto o débil (public, private, cisco, admin...),
   - si se repite: el mismo valor siempre recibe el mismo número, en todos los equipos.
2. En modo "strict" también se seudonimizan las IP públicas (IP-PUBLICA-1...) y los nombres de usuario
   (USUARIO-1...). Las IP privadas se dejan tal cual porque son necesarias para diagnosticar.
3. El mapeo vive solo en la memoria de la sesión, en tu VM. Cuando la IA usa un marcador en una
   herramienta (ej. ping IP-PUBLICA-2), se restaura el valor real localmente antes de ejecutar.
   Los secretos solo se restauran dentro de cambios de configuración que tú apruebas.
"""

import ipaddress
import re
import threading

WEAK_VALUES = {
    "public", "private", "cisco", "cisco123", "admin", "administrator", "password", "passw0rd", "secret",
    "123456", "12345678", "1234", "default", "root", "toor", "manager", "letmein", "changeme", "test",
    "mikrotik", "ubnt", "fortinet", "juniper", "enable", "class", "community", "snmp", "write", "read",
}

_TYPE_HINTS = {
    "0": "texto plano",
    "simple": "texto plano",
    "7": "tipo 7 (cifrado reversible, débil)",
    "5": "tipo 5 (hash MD5)",
    "4": "tipo 4 (SHA-256 sin sal, débil)",
    "6": "tipo 6 (cifrado AES)",
    "8": "tipo 8 (hash PBKDF2, fuerte)",
    "9": "tipo 9 (hash scrypt, fuerte)",
    "cipher": "cifrado",
    "enc": "cifrado",
    "encrypted": "cifrado",
    "hash": "hash",
}

_S = r"[ \t]+"  # espacio dentro de la misma línea (las reglas nunca saltan de línea)
_V = r"(?P<val>\"[^\"\n]*\"|[^\s\"\x00]+)"  # valor: entre comillas o una palabra
# Indicador de tipo opcional antes del valor (Cisco 0/5/7/8/9, HP cipher/simple, Aruba plaintext...)
_T = r"(?:(?P<type>[0-9]|cipher|simple|hash|encrypted|plaintext|ENC)[ \t]+)?"

# Palabras que pueden seguir a "password", "key", etc. sin ser un secreto.
_NOT_A_VALUE = (
    r"(?!(?:encryption|policy|required|history|min-length|minimum-length|max-length|lifetime|expire|change|"
    r"management|aging|reuse|level|privilege|view|ro|rw|add|set|print|read|write|read-only|read-write|"
    r"md5|sha\S*|aes\S*|des|3des|cipher|simple|hash|encrypted|enc|plaintext|ascii|hex|chain|config-key|"
    r"generate|zeroize|string|export|import|label|storage|exchange|type|none|\d)(?:\b|$))"
)
_VS = r"(?P<val>\"[^\"\n]*\"|" + _NOT_A_VALUE + r"[^\s\"\x00]+)"  # valor "estricto" para los barridos

# PASADA 1 — reglas específicas. Línea por línea, la PRIMERA regla que coincide gana
# (re.sub reemplaza todas sus coincidencias en esa línea). Dan la mejor etiqueta.
_RULES = [
    (r"\bcrypto isakmp key" + _S + _T + _V, "PSK de VPN"),
    (r"\bascii-text" + _S + _V, "PSK de VPN"),
    (r"\bpre-shared-key" + _S + r"(?!address\b|hostname\b)(?:local" + _S + r"|remote" + _S + r")?" + _T + _V, "PSK de VPN"),
    (r"\bset-key" + _S + r"(?:ascii|hex)" + _S + _T + _V, "clave WiFi"),
    (r"\bconfig-key" + _S + r"password-encrypt" + _S + _V, "llave maestra"),
    # Community SNMP en la línea de destino de traps:  snmp-server host 10.1.1.9 version 2c MiCommunity
    (
        r"\bsnmp-server host" + _S + r"\S+(?:" + _S + r"(?:informs|traps))?(?:" + _S + r"version" + _S
        + r"(?:1|2c))?" + _S + r"(?!version\b|informs\b|traps\b|vrf\b)" + _V,
        "community SNMP",
    ),
    (r"\bmessage-digest-key" + _S + r"\d+" + _S + r"md5" + _S + _T + _V, "llave OSPF"),
    (r"\bauthentication-key" + _S + r"\d+" + _S + r"md5" + _S + _T + _V, "llave NTP"),
    (r"\bwpa-psk" + _S + r"ascii" + _S + _T + _V, "clave WiFi"),
    (r"\b(?:auth" + _S + r"(?:md5|sha\S*)|priv" + _S + r"(?:des\S*|3des|aes(?:" + _S + r"\d+)?))" + _S + _V, "llave SNMPv3"),
    (r"\bsnmp-agent community" + _S + r"(?:read|write)" + _S + _T + _V, "community SNMP"),
    (r"\bcommunity name:[ \t]*" + _V, "community SNMP"),
    (r"/snmp community\b.*?\bname=" + _V, "community SNMP"),
    (r"\bsnmp(?:-server)? community" + _S + _V, "community SNMP"),
    (r"^[ \t]*key" + _S + r"(?P<type>[0-9])" + _S + _V, "llave TACACS/RADIUS"),
    (r"\b(?:tacacs|radius)(?:-server)?\b.*?\bkey" + _S + _T + _V, "llave TACACS/RADIUS"),
    # Fortinet:  set password ENC xxxx  /  set psksecret ENC xxxx
    (r"^[ \t]*set" + _S + r"\S*(?:password|passwd|secret|psk|passphrase)\S*" + _S + _T + _V, "secreto"),
    # MikroTik:  password=xxx  secret=xxx  wpa2-pre-shared-key=xxx
    (r"\b(?:password|secret|wpa-pre-shared-key|wpa2-pre-shared-key|pre-shared-key|authentication-key|"
     r"passphrase|private-key)=" + _V, "secreto"),
    # Juniper:  encrypted-password "$6$..."  /  key "$9$..."  /  secret "$9$..."
    (r"\bencrypted-password" + _S + _V, "secreto"),
    (r"\b(?:key|secret|password|passphrase)" + _S + r"(?P<val>\"[^\"\n]+\")", "secreto"),
    # Palo Alto XML
    (r"<(?:phash|password|secret|key|auth-password|priv-password)>(?P<val>[^<]+)</", "secreto"),
    # Genérica: palabra clave + (tipo) + valor
    (
        r"\b(?:enable" + _S + r")?(?:secret|password|passwd|passphrase|key-string|authentication-key|psk|"
        r"shared-secret|community)" + _S + r"(?!(?:encryption|policy|required|history|min-length|"
        r"minimum-length|max-length|lifetime|expire|change|management|aging|reuse|level|privilege|view|"
        r"ro|rw|add|set|print|\{)\b)" + _T + _V,
        "secreto",
    ),
]
_COMPILED = [(re.compile(rx, re.IGNORECASE), label) for rx, label in _RULES]

# PASADA 2 — barridos "seguros por defecto". Se aplican a TODAS las líneas, también a las ya tratadas,
# para que un formato que no conocemos tienda a quedar oculto en vez de filtrarse.
_SWEEPS = [
    # Credenciales dentro de URLs:  ftp://usuario:clave@host
    (r"\b[a-z][a-z0-9+.-]*://[^\s:/@]+:(?P<val>[^\s@/]+)@", "credencial en URL"),
    # Hashes en formato crypt en cualquier parte:  $1$...  $6$...  $9$...
    (r"(?<![\w$])(?P<val>\$(?:1|5|6|8|9|y|2[aby]|sha1|h|c)\$[^\s\"'<>]+)", "hash"),
    # Fortinet:  ENC <valor>
    (r"\bENC" + _S + r"(?P<val>[A-Za-z0-9+/=]{12,})", "secreto"),
    # "key" seguido de un valor (ASA aaa-server, Aruba "key plaintext X", radius server-private...).
    # Se excluyen ids numéricos cortos (key chain "key 1") y palabras como chain/generate/config-key.
    (r"(?<![\w-])key" + _S + _T + r"(?!\d{1,3}(?:\s|$))" + _VS, "llave"),
    # Palabras clave genéricas + (tipo) + valor
    (
        r"\b(?:secret|password|passwd|passphrase|key-string|authentication-key|psk|shared-secret|community)"
        + _S + _T + _VS,
        "secreto",
    ),
]
_SWEEPS_COMPILED = [(re.compile(rx, re.IGNORECASE), label) for rx, label in _SWEEPS]

# Bloques multilínea que se tratan antes que las líneas.
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
_FORTI_SNMP = re.compile(r"(config system snmp community\b[\s\S]*?(?:\n[ \t]*end\b|\Z))", re.IGNORECASE)
_FORTI_NAME = re.compile(r"^([ \t]*set[ \t]+name[ \t]+)" + _V, re.IGNORECASE | re.MULTILINE)
_TOKEN = re.compile(r"\x00(\d+)\x00")

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
_USER = re.compile(r"\b(?P<kw>username|user)\s+(?P<val>(?!USUARIO-)[A-Za-z0-9._@-]+)", re.IGNORECASE)
_SECRET_MARK = re.compile(r"\[SECRETO#(\d+)[^\]]*\]")
_SECRET_MARK_ID = re.compile(r"\[SECRETO#(\d+)")
_PSEUDO_MARK = re.compile(r"\b(?:IP-PUBLICA|USUARIO)-\d+\b")


def _unquote(raw: str) -> str:
    return raw[1:-1] if len(raw) >= 2 and raw[0] == raw[-1] == '"' else raw


class Redactor:
    def __init__(self, level: str = "secrets"):
        self.level = level  # "secrets" | "strict" | "off"
        self._lock = threading.Lock()
        self._secret_ids: dict[str, int] = {}
        self._secret_values: dict[int, str] = {}
        self._pseudo: dict[str, str] = {}  # valor real -> seudónimo
        self._pseudo_rev: dict[str, str] = {}  # seudónimo -> valor real

    # ---------- ocultar ----------

    def redact(self, text: str, vendor: str = "") -> str:
        if self.level == "off" or not text:
            return text
        marks: list[str] = []  # token temporal (posición) -> marcador final

        def token(value: str, label: str, type_: str = "") -> str:
            sid = self._secret_id(value)
            marks.append(f"[SECRETO#{sid}: {label}, {self._hint(type_.lower(), value, vendor)}]")
            return f"\x00{len(marks) - 1}\x00"

        # 1) Bloques multilínea
        text = _PEM.sub(lambda m: token(m.group(0), "llave privada"), text)
        text = _FORTI_SNMP.sub(
            lambda b: _FORTI_NAME.sub(lambda m: m.group(1) + token(_unquote(m.group("val")), "community SNMP"), b.group(1)),
            text,
        )

        # 2) Línea por línea: la primera regla que coincide gana
        def replace_val(m: re.Match, label: str) -> str:
            whole, s, e = m.group(0), m.start("val") - m.start(0), m.end("val") - m.start(0)
            return whole[:s] + token(_unquote(m.group("val")), label, m.groupdict().get("type") or "") + whole[e:]

        lines = text.split("\n")
        for i, line in enumerate(lines):
            if "\x00" not in line:
                for rx, label in _COMPILED:
                    if rx.search(line):
                        line = rx.sub(lambda m, label=label: replace_val(m, label), line)
                        break
            # Pasada 2: barridos sobre todas las líneas (los valores ya ocultos no vuelven a coincidir)
            for rx, label in _SWEEPS_COMPILED:
                line = rx.sub(lambda m, label=label: replace_val(m, label), line)
            lines[i] = line
        text = "\n".join(lines)

        # 3) Seudónimos (modo estricto)
        if self.level == "strict":
            text = _IPV4.sub(self._replace_ip, text)
            text = _USER.sub(lambda m: f"{m.group('kw')} {self._pseudonym(m.group('val'), 'USUARIO')}", text)

        return _TOKEN.sub(lambda m: marks[int(m.group(1))], text)

    def _secret_id(self, value: str) -> int:
        with self._lock:
            sid = self._secret_ids.get(value)
            if sid is None:
                sid = len(self._secret_ids) + 1
                self._secret_ids[value] = sid
                self._secret_values[sid] = value
            return sid

    @staticmethod
    def _hint(type_: str, value: str, vendor: str) -> str:
        if "PRIVATE KEY" in value:
            return "presente"
        if type_ in _TYPE_HINTS and type_ not in ("0", "simple"):
            return _TYPE_HINTS[type_]
        for prefix, hint in (
            ("$1$", "hash MD5-crypt"),
            ("$5$", "hash SHA-256"),
            ("$6$", "hash SHA-512, fuerte"),
            ("$8$", "tipo 8 (hash PBKDF2, fuerte)"),
            ("$c$", "cifrado"),
            ("$h$", "hash"),
        ):
            if value.startswith(prefix):
                return hint
        if value.startswith("$9$"):
            return "cifrado reversible $9$, débil" if vendor == "juniper_junos" else "tipo 9 (hash scrypt, fuerte)"
        if type_ == "" and len(value) > 30 and re.fullmatch(r"[A-Za-z0-9+/=$.]+", value):
            return "cifrado o hash"
        # Texto plano: se informa la longitud y si es un valor débil, nunca el valor.
        parts = ["texto plano", f"{len(value)} caracteres"]
        if value.lower() in WEAK_VALUES or len(value) < 8:
            parts.append("valor por defecto/débil")
        return ", ".join(parts)

    def _replace_ip(self, m: re.Match) -> str:
        ip_text = m.group(0)
        try:
            ip = ipaddress.ip_address(ip_text)
        except ValueError:
            return ip_text
        # Se conservan IP privadas, loopback, máscaras, multicast y especiales: son necesarias para diagnosticar.
        if not ip.is_global or ip_text.startswith(("255.", "0.")):
            return ip_text
        return self._pseudonym(ip_text, "IP-PUBLICA")

    def _pseudonym(self, value: str, prefix: str) -> str:
        with self._lock:
            if value not in self._pseudo:
                n = sum(1 for p in self._pseudo_rev if p.startswith(prefix)) + 1
                alias = f"{prefix}-{n}"
                self._pseudo[value] = alias
                self._pseudo_rev[alias] = value
            return self._pseudo[value]

    # ---------- restaurar (solo localmente, antes de ejecutar) ----------

    def restore(self, text: str, allow_secrets: bool = False) -> str:
        if self.level == "off" or not isinstance(text, str):
            return text
        text = _PSEUDO_MARK.sub(lambda m: self._pseudo_rev.get(m.group(0), m.group(0)), text)
        if allow_secrets:
            text = _SECRET_MARK.sub(lambda m: self._secret_values.get(int(m.group(1)), m.group(0)), text)
        return text

    def restore_secrets_safely(self, lines: list[str], vendor: str = "") -> list[str]:
        """Restaura los marcadores [SECRETO#n] de líneas de configuración, pero SOLO si el secreto queda en
        un lugar donde el filtro lo vuelve a ocultar (ej. 'snmp-server community X'). Si quedaría en un campo
        visible (description, hostname, banner...), se bloquea: sería una forma de mostrarle el secreto a la IA.
        """
        result = []
        for line in lines:
            ids = [int(n) for n in _SECRET_MARK_ID.findall(line)]
            if not ids:
                result.append(self.restore(line))
                continue
            unknown = [n for n in ids if n not in self._secret_values]
            if unknown:
                raise PermissionError(f"Marcador de secreto desconocido: SECRETO#{unknown[0]}.")
            real = self.restore(line, allow_secrets=True)
            # Se usa un filtro nuevo para no alterar la numeración de esta sesión.
            check = Redactor("secrets").redact(real, vendor)
            exposed = [n for n in ids if self._secret_values[n] in check]
            if exposed:
                raise PermissionError(
                    f"Bloqueado: la línea '{line.strip()}' dejaría el SECRETO#{exposed[0]} en un campo visible "
                    "(no protegido por el filtro). Los secretos solo pueden reutilizarse en su propio contexto "
                    "(contraseñas, communities, llaves)."
                )
            result.append(real)
        return result

    def restore_args(self, value, allow_secrets: bool = False):
        """Restaura recursivamente los argumentos de una herramienta (str, listas, dicts)."""
        if isinstance(value, str):
            return self.restore(value, allow_secrets)
        if isinstance(value, list):
            return [self.restore_args(v, allow_secrets) for v in value]
        if isinstance(value, dict):
            return {k: self.restore_args(v, allow_secrets) for k, v in value.items()}
        return value
