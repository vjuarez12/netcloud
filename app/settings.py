"""Ajustes sensibles guardados desde el panel (por ahora, la API key de Anthropic).

- Se guardan CIFRADOS con la llave maestra (la misma que protege las contraseñas de los equipos, que vive
  fuera de data/). Una copia de data/ sola no permite leerlos.
- Nunca se devuelven al navegador: solo una versión enmascarada (sk-ant-…abcd).
- La key del panel tiene prioridad sobre ANTHROPIC_API_KEY de .env; si se quita, se vuelve a usar la de .env.
"""

import re
from datetime import datetime, timezone

from app import db

ANTHROPIC_KEY = "anthropic_api_key"
_KEY_FORMAT = re.compile(r"^sk-ant-[A-Za-z0-9_\-]{20,250}$")


def init_settings() -> None:
    with db._conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS settings (
                name TEXT PRIMARY KEY,
                value_enc TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT NOT NULL
            )"""
        )


def valid_anthropic_key_format(value: str) -> bool:
    return bool(_KEY_FORMAT.match(value or ""))


def mask(value: str) -> str:
    return f"{value[:7]}…{value[-4:]}" if value and len(value) > 12 else "…"


def get_secret(name: str) -> str | None:
    try:
        with db._conn() as c:
            row = c.execute("SELECT value_enc FROM settings WHERE name = ?", (name,)).fetchone()
    except Exception:
        return None  # tabla aún no creada (p. ej. en pruebas que no inicializan el panel)
    return db.decrypt(row["value_enc"]) if row else None


def info(name: str) -> dict | None:
    """Metadatos sin el valor: cuándo y quién lo cambió, y la versión enmascarada."""
    try:
        with db._conn() as c:
            row = c.execute("SELECT * FROM settings WHERE name = ?", (name,)).fetchone()
    except Exception:
        return None
    if not row:
        return None
    return {"masked": mask(db.decrypt(row["value_enc"])), "updated_at": row["updated_at"], "updated_by": row["updated_by"]}


def set_secret(name: str, value: str, user: str) -> None:
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db._conn() as c:
        c.execute(
            "INSERT INTO settings (name, value_enc, updated_at, updated_by) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(name) DO UPDATE SET value_enc = excluded.value_enc, updated_at = excluded.updated_at, "
            "updated_by = excluded.updated_by",
            (name, db.encrypt(value), now, user),
        )


def delete_secret(name: str) -> bool:
    with db._conn() as c:
        cur = c.execute("DELETE FROM settings WHERE name = ?", (name,))
        return cur.rowcount > 0
