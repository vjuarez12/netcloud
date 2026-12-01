"""Usuarios, roles, contraseñas, MFA (TOTP) y sesiones del lado del servidor.

Roles (cada uno incluye los permisos del anterior):
  viewer    -> ver equipos, estado y auditoría
  operator  -> chatear con el agente (lecturas, diagnóstico) y proponer cambios
  approver  -> aprobar cambios de configuración de OTROS usuarios; descargar respaldos
  admin     -> administrar usuarios e inventario

Sesiones: la cookie solo lleva un identificador aleatorio; el estado vive en el servidor. Cerrar sesión,
deshabilitar un usuario o cambiar su contraseña invalida sus sesiones al instante. Expiran por
inactividad (SESSION_IDLE_MINUTES) y por duración máxima (SESSION_MAX_HOURS).
"""

import base64
import hashlib
import hmac
import secrets
import struct
import threading
import time
from dataclasses import dataclass, field

import segno

from app import config, db

ROLES = ["viewer", "operator", "approver", "admin"]
ROLE_LABELS = {"viewer": "Lector", "operator": "Operador", "approver": "Aprobador", "admin": "Administrador"}


def role_at_least(role: str, minimum: str) -> bool:
    return ROLES.index(role) >= ROLES.index(minimum)


# ---------- contraseñas (scrypt) ----------

_SCRYPT = {"n": 2**15, "r": 8, "p": 1, "maxmem": 64 * 1024 * 1024}


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode(), salt=salt, **_SCRYPT)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()


def check_password(password: str, stored: str) -> bool:
    try:
        _, salt_b64, digest_b64 = stored.split("$")
        digest = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt_b64), **_SCRYPT)
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False


# Hash ficticio para que un usuario inexistente tarde lo mismo (no revela qué usuarios existen).
_DUMMY_HASH = hash_password(secrets.token_hex(16))


def validate_new_password(password: str, username: str) -> None:
    if len(password) < config.PASSWORD_MIN_LENGTH:
        raise ValueError(f"La contraseña debe tener al menos {config.PASSWORD_MIN_LENGTH} caracteres.")
    if username.lower() in password.lower():
        raise ValueError("La contraseña no puede contener el nombre de usuario.")
    if len(set(password)) < 6:
        raise ValueError("La contraseña es demasiado simple.")


# ---------- TOTP (RFC 6238) ----------

def new_totp_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _totp(secret: str, counter: int) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    h = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    return f"{(struct.unpack('>I', h[o:o + 4])[0] & 0x7FFFFFFF) % 1_000_000:06d}"


def verify_totp(secret: str, code: str, last_counter: int) -> int | None:
    """Devuelve el contador usado si el código es válido (±30 s) y no se usó antes; si no, None."""
    code = code.strip().replace(" ", "")
    if not code.isdigit() or len(code) != 6:
        return None
    now = int(time.time() // 30)
    for counter in (now - 1, now, now + 1):
        if counter > last_counter and hmac.compare_digest(_totp(secret, counter), code):
            return counter
    return None


def totp_uri(username: str, secret: str) -> str:
    return f"otpauth://totp/NetAgent:{username}?secret={secret}&issuer=NetAgent&digits=6&period=30"


def totp_qr_svg(uri: str) -> str:
    return segno.make(uri, error="m").svg_data_uri(scale=5, dark="#000", light="#fff")


# ---------- usuarios (SQLite) ----------

def init_users() -> None:
    with db._conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                totp_secret_enc TEXT NOT NULL DEFAULT '',
                totp_enabled INTEGER NOT NULL DEFAULT 0,
                totp_last_counter INTEGER NOT NULL DEFAULT 0,
                disabled INTEGER NOT NULL DEFAULT 0,
                must_change_password INTEGER NOT NULL DEFAULT 0,
                created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )"""
        )
        count = c.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count == 0:
        if not config.ADMIN_PASSWORD:
            raise SystemExit("❌ No hay usuarios. Define ADMIN_PASSWORD en .env para crear el primer administrador.")
        try:
            validate_new_password(config.ADMIN_PASSWORD, config.ADMIN_USER)
        except ValueError as e:
            raise SystemExit(f"❌ ADMIN_PASSWORD no es válida: {e}")
        create_user(config.ADMIN_USER, config.ADMIN_PASSWORD, "admin", must_change=False)


def _public_user(row) -> dict:
    return {
        "id": row["id"], "username": row["username"], "role": row["role"],
        "mfa": bool(row["totp_enabled"]), "disabled": bool(row["disabled"]),
        "must_change_password": bool(row["must_change_password"]), "created": row["created"],
    }


def get_user(username: str, raw: bool = False):
    with db._conn() as c:
        row = c.execute("SELECT * FROM users WHERE lower(username) = lower(?)", (username,)).fetchone()
    if row is None:
        return None
    return row if raw else _public_user(row)


def list_users() -> list[dict]:
    with db._conn() as c:
        return [_public_user(r) for r in c.execute("SELECT * FROM users ORDER BY username")]


def create_user(username: str, password: str, role: str, must_change: bool = True) -> dict:
    if role not in ROLES:
        raise ValueError("Rol inválido.")
    validate_new_password(password, username)
    if get_user(username):
        raise ValueError(f"El usuario {username} ya existe.")
    with db._conn() as c:
        c.execute(
            "INSERT INTO users (username, password_hash, role, must_change_password) VALUES (?, ?, ?, ?)",
            (username, hash_password(password), role, int(must_change)),
        )
    return get_user(username)


def update_user(username: str, **fields) -> dict:
    allowed = {"role", "disabled", "password_hash", "totp_secret_enc", "totp_enabled", "totp_last_counter",
               "must_change_password"}
    fields = {k: v for k, v in fields.items() if k in allowed}
    if "role" in fields and fields["role"] not in ROLES:
        raise ValueError("Rol inválido.")
    sets = ", ".join(f"{k} = ?" for k in fields)
    with db._conn() as c:
        c.execute(f"UPDATE users SET {sets} WHERE lower(username) = lower(?)", (*fields.values(), username))
    return get_user(username)


def active_admins(excluding: str = "") -> int:
    return sum(1 for u in list_users() if u["role"] == "admin" and not u["disabled"]
               and u["username"].lower() != excluding.lower())


def authenticate(username: str, password: str):
    row = get_user(username, raw=True)
    if row is None:
        check_password(password, _DUMMY_HASH)
        return None
    if not check_password(password, row["password_hash"]) or row["disabled"]:
        return None
    return row


# ---------- sesiones del lado del servidor ----------

@dataclass
class Session:
    sid: str
    username: str
    role: str
    stage: str  # "mfa" (falta código) | "mfa_setup" (falta enrolar) | "password" (debe cambiarla) | "ok"
    ip: str
    created: float = field(default_factory=time.time)
    seen: float = field(default_factory=time.time)
    mfa_failures: int = 0
    pending_totp: str = ""  # secreto durante el enrolamiento


_sessions: dict[str, Session] = {}
_slock = threading.Lock()


def next_stage(row) -> str:
    if config.MFA_REQUIRED or row["totp_enabled"]:
        if row["totp_enabled"]:
            return "mfa"
        return "mfa_setup"
    return "password" if row["must_change_password"] else "ok"


def stage_after_mfa(row) -> str:
    return "password" if row["must_change_password"] else "ok"


def create_session(row, ip: str) -> Session:
    s = Session(secrets.token_urlsafe(32), row["username"], row["role"], next_stage(row), ip)
    with _slock:
        _sessions[s.sid] = s
    return s


def get_session(sid: str | None) -> Session | None:
    if not sid:
        return None
    with _slock:
        s = _sessions.get(sid)
        if s is None:
            return None
        now = time.time()
        if now - s.seen > config.SESSION_IDLE_MINUTES * 60 or now - s.created > config.SESSION_MAX_HOURS * 3600:
            del _sessions[sid]
            return None
        s.seen = now
    # El rol se relee: si un admin lo cambia, aplica al instante.
    user = get_user(s.username)
    if user is None or user["disabled"]:
        drop_session(sid)
        return None
    s.role = user["role"]
    return s


def drop_session(sid: str) -> None:
    with _slock:
        _sessions.pop(sid, None)


def drop_user_sessions(username: str, keep: str = "") -> int:
    with _slock:
        victims = [sid for sid, s in _sessions.items() if s.username.lower() == username.lower() and sid != keep]
        for sid in victims:
            del _sessions[sid]
    return len(victims)


def rotate_session(s: Session) -> Session:
    """Nuevo identificador tras subir de nivel (evita fijación de sesión)."""
    with _slock:
        _sessions.pop(s.sid, None)
        s.sid = secrets.token_urlsafe(32)
        _sessions[s.sid] = s
    return s
