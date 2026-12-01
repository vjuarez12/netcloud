"""Inventario de equipos en SQLite, con contraseñas cifradas (Fernet / AES).

La llave de cifrado vive SEPARADA de los datos (data/), para que una copia de data/ (respaldo, USB,
otra VM) no permita descifrar las contraseñas. Orden de búsqueda:
  1. SECRET_KEY_FILE  -> archivo (en Docker, un "secret" montado en /run/secrets/netagent_key)
  2. SECRET_KEY       -> variable de entorno
  3. <proyecto>/secrets/netagent.key  (desarrollo local; se genera si no existe)
  4. data/secret.key  -> ubicación antigua: funciona, pero se advierte al iniciar.
Las contraseñas nunca salen de este módulo hacia la API web ni hacia el modelo.
"""

import hashlib
import hmac
import os
import sqlite3
import sys
import threading
from contextlib import contextmanager
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from app.config import DATA_DIR

DB_PATH = DATA_DIR / "inventory.db"
DEV_KEY_FILE = Path(__file__).resolve().parent.parent / "secrets" / "netagent.key"
LEGACY_KEY_FILE = DATA_DIR / "secret.key"
_lock = threading.Lock()


def _load_key() -> bytes:
    explicit = os.getenv("SECRET_KEY_FILE")
    if explicit:
        path = Path(explicit)
        if not path.exists():
            sys.exit(
                f"❌ No se encontró la llave de cifrado en {path}. Créala con: "
                "./scripts/init-secrets.sh  (ver README, sección Instalación)."
            )
        return path.read_bytes().strip()
    if os.getenv("SECRET_KEY"):
        return os.environ["SECRET_KEY"].encode()
    if DEV_KEY_FILE.exists():
        return DEV_KEY_FILE.read_bytes().strip()
    if LEGACY_KEY_FILE.exists():
        print(
            f"⚠ La llave de cifrado está en {LEGACY_KEY_FILE}, junto a los datos. Quien copie data/ puede "
            f"descifrar las contraseñas. Muévela a {DEV_KEY_FILE} o a un Docker secret (ver README).",
            file=sys.stderr,
        )
        return LEGACY_KEY_FILE.read_bytes().strip()
    # Primera ejecución en desarrollo: se genera fuera de data/.
    DEV_KEY_FILE.parent.mkdir(parents=True, exist_ok=True)
    DEV_KEY_FILE.write_bytes(Fernet.generate_key())
    try:
        DEV_KEY_FILE.chmod(0o600)
    except OSError:
        pass
    print(f"🔑 Llave de cifrado nueva creada en {DEV_KEY_FILE}. Respáldala por separado de data/.", file=sys.stderr)
    return DEV_KEY_FILE.read_bytes().strip()


_KEY = _load_key()
try:
    _fernet = Fernet(_KEY)
except ValueError:
    sys.exit("❌ La llave de cifrado no es válida (debe ser una llave Fernet de 44 caracteres en base64).")


def derive_key(purpose: bytes) -> bytes:
    """Llave derivada de la llave maestra para un propósito concreto (firma de auditoría, cookies...).
    Así ninguna llave guardada en data/ permite falsificar la bitácora ni las sesiones."""
    return hmac.new(_KEY, b"netagent:" + purpose, hashlib.sha256).digest()


def encrypt(value: str) -> str:
    return _fernet.encrypt(value.encode()).decode() if value else ""


def decrypt(value: str) -> str:
    return _fernet.decrypt(value.encode()).decode() if value else ""


@contextmanager
def _conn():
    with _lock:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def init_db() -> None:
    with _conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS devices (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT UNIQUE NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL DEFAULT 22,
                vendor TEXT NOT NULL,
                username TEXT NOT NULL,
                password_enc TEXT NOT NULL DEFAULT '',
                secret_enc TEXT NOT NULL DEFAULT '',
                site TEXT NOT NULL DEFAULT '',
                notes TEXT NOT NULL DEFAULT ''
            )"""
        )
        # Comprueba que la llave corresponde al inventario existente (evita errores confusos más adelante).
        row = c.execute("SELECT password_enc FROM devices WHERE password_enc != '' LIMIT 1").fetchone()
    if row:
        try:
            decrypt(row["password_enc"])
        except InvalidToken:
            sys.exit(
                "❌ La llave de cifrado no corresponde a este inventario: no se pueden descifrar las contraseñas. "
                "¿Usaste otra llave o falta restaurar la original?"
            )


PUBLIC_FIELDS = ("id", "name", "host", "port", "vendor", "username", "site", "notes")


def _public(row: sqlite3.Row) -> dict:
    d = {k: row[k] for k in PUBLIC_FIELDS}
    d["has_password"] = bool(row["password_enc"])
    d["has_secret"] = bool(row["secret_enc"])
    return d


def list_devices() -> list[dict]:
    with _conn() as c:
        return [_public(r) for r in c.execute("SELECT * FROM devices ORDER BY site, name")]


def get_device(name_or_id: str | int, with_credentials: bool = False) -> dict | None:
    with _conn() as c:
        row = c.execute(
            "SELECT * FROM devices WHERE id = ? OR lower(name) = lower(?)", (name_or_id, str(name_or_id))
        ).fetchone()
    if row is None:
        return None
    d = _public(row)
    if with_credentials:
        d["password"] = decrypt(row["password_enc"])
        d["secret"] = decrypt(row["secret_enc"])
    return d


def save_device(data: dict, device_id: int | None = None) -> dict:
    """Crea o actualiza un equipo. Una contraseña vacía al editar conserva la anterior."""
    fields = {k: data[k] for k in ("name", "host", "port", "vendor", "username", "site", "notes") if k in data}
    if data.get("password"):
        fields["password_enc"] = encrypt(data["password"])
    if data.get("secret"):
        fields["secret_enc"] = encrypt(data["secret"])
    with _conn() as c:
        if device_id is None:
            cols = ", ".join(fields)
            marks = ", ".join("?" for _ in fields)
            cur = c.execute(f"INSERT INTO devices ({cols}) VALUES ({marks})", tuple(fields.values()))
            device_id = cur.lastrowid
        else:
            sets = ", ".join(f"{k} = ?" for k in fields)
            c.execute(f"UPDATE devices SET {sets} WHERE id = ?", (*fields.values(), device_id))
    return get_device(device_id)


def delete_device(device_id: int) -> None:
    with _conn() as c:
        c.execute("DELETE FROM devices WHERE id = ?", (device_id,))
