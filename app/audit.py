"""Bitácora de auditoría a prueba de manipulación.

- Cada entrada lleva un número de secuencia y una firma HMAC-SHA256 encadenada con la anterior:
  mac_n = HMAC(llave, mac_{n-1} + entrada_n). Editar, borrar o reordenar una línea rompe la cadena,
  y sin la llave (que vive fuera de data/) no se puede recalcular.
- Borrar las ÚLTIMAS líneas no rompe la cadena: para eso, las entradas se copian también fuera de la VM
  (syslog/SIEM con SYSLOG_HOST) y a la salida estándar (docker logs).
- Nunca se registran contraseñas ni secretos.
"""

import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import socket
import sys
import threading
from datetime import datetime, timezone

from app import db
from app.config import DATA_DIR

AUDIT_LOG = DATA_DIR / "audit.log"
_KEY = db.derive_key(b"audit-chain")
_lock = threading.Lock()
GENESIS = "0" * 64


def _mac(prev: str, entry: dict) -> str:
    body = json.dumps(entry, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hmac.new(_KEY, (prev + body).encode(), hashlib.sha256).hexdigest()


def _last_state() -> tuple[int, str]:
    """(última secuencia, último mac) leyendo el final del archivo."""
    if not AUDIT_LOG.exists():
        return 0, GENESIS
    with AUDIT_LOG.open("rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 65536))
        lines = f.read().decode("utf-8", errors="ignore").splitlines()
    for line in reversed(lines):
        try:
            e = json.loads(line)
            if "mac" in e:
                return e["seq"], e["mac"]
        except (json.JSONDecodeError, KeyError):
            continue
    return 0, GENESIS


_seq, _prev = _last_state()

# ---------- reenvío fuera de la VM ----------

_forward = logging.getLogger("netagent.audit")
_forward.propagate = False
_forward.setLevel(logging.INFO)
if os.getenv("AUDIT_STDOUT", "true").lower() == "true":
    _h = logging.StreamHandler(sys.stdout)
    _h.setFormatter(logging.Formatter("AUDIT %(message)s"))
    _forward.addHandler(_h)
if os.getenv("SYSLOG_HOST"):
    _proto = socket.SOCK_STREAM if os.getenv("SYSLOG_PROTO", "udp").lower() == "tcp" else socket.SOCK_DGRAM
    try:
        _sh = logging.handlers.SysLogHandler(
            address=(os.environ["SYSLOG_HOST"], int(os.getenv("SYSLOG_PORT", "514"))), socktype=_proto
        )
        _sh.setFormatter(logging.Formatter("netagent: %(message)s"))
        _forward.addHandler(_sh)
    except OSError as e:
        print(f"⚠ No se pudo conectar al syslog {os.environ['SYSLOG_HOST']}: {e}", file=sys.stderr)


def record(user: str, action: str, target: str = "-", commands: list[str] | None = None, ok: bool = True,
           detail: str = "", **extra) -> None:
    """Registra una acción. `target` es el equipo, destino o usuario afectado."""
    global _seq, _prev
    with _lock:
        entry = {
            "seq": _seq + 1,
            "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "user": user,
            "action": action,
            "device": target,
            "commands": commands or [],
            "ok": ok,
            "detail": (detail or "")[:300],
            **{k: v for k, v in extra.items() if v is not None},
            "prev": _prev,
        }
        entry["mac"] = _mac(_prev, entry)
        with AUDIT_LOG.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        _seq, _prev = entry["seq"], entry["mac"]
    try:
        _forward.info(json.dumps(entry, ensure_ascii=False))
    except Exception:
        pass  # un fallo del syslog no debe impedir la operación


def read(limit: int = 300) -> list[dict]:
    if not AUDIT_LOG.exists():
        return []
    lines = AUDIT_LOG.read_text(encoding="utf-8").splitlines()[-limit:]
    entries = []
    for line in reversed(lines):
        try:
            entries.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return entries


def verify() -> dict:
    """Recorre toda la bitácora y comprueba la cadena de firmas."""
    if not AUDIT_LOG.exists():
        return {"ok": True, "entries": 0, "legacy": 0}
    prev, expected_seq, count, legacy = GENESIS, 1, 0, 0
    for n, line in enumerate(AUDIT_LOG.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            return {"ok": False, "entries": count, "line": n, "error": "línea ilegible (posible edición manual)"}
        if "mac" not in entry:
            legacy += 1  # entradas de versiones anteriores, sin firma
            continue
        mac = entry.pop("mac")
        if entry.get("seq") != expected_seq or entry.get("prev") != prev:
            return {"ok": False, "entries": count, "line": n,
                    "error": "falta una entrada o el orden fue alterado (secuencia o encadenamiento roto)"}
        if not hmac.compare_digest(mac, _mac(prev, entry)):
            return {"ok": False, "entries": count, "line": n, "error": "firma inválida: la entrada fue modificada"}
        prev, expected_seq, count = mac, expected_seq + 1, count + 1
    return {"ok": True, "entries": count, "legacy": legacy}
