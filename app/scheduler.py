"""Revisión programada de los equipos (de solo lectura).

Cada noche (HEALTH_CHECK_HOUR, hora UTC) y bajo demanda desde el panel, para cada equipo:
  1. Respaldo cifrado de la configuración activa ("programado").
  2. Cambios FUERA de NetAgent: compara con el último respaldo conocido. Si hay diferencias y NetAgent no
     hizo ningún cambio desde entonces, alguien (o algo) cambió la configuración por fuera -> alerta.
  3. Cambios sin guardar: configuración activa vs guardada (se pierden si el equipo se reinicia).
  4. Versión, modelo, serie y uptime.
  5. Cumplimiento de endurecimiento (app/compliance.py).
Todo queda en la auditoría. No se ejecuta ningún comando de configuración.
"""

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from app import audit, compliance, db, devices

HEALTH_CHECK_HOUR = int(os.getenv("HEALTH_CHECK_HOUR", "2"))  # 02:00 UTC; -1 = desactivado
_state = {"running": False, "last_run": None, "last_error": None}
_lock = threading.Lock()


def init_health() -> None:
    with db._conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS device_health (
                device_id INTEGER PRIMARY KEY,
                checked_at TEXT NOT NULL,
                ok INTEGER NOT NULL,
                error TEXT NOT NULL DEFAULT '',
                version TEXT, model TEXT, serial TEXT, uptime TEXT,
                unsaved INTEGER, unsaved_lines TEXT NOT NULL DEFAULT '[]',
                drift INTEGER NOT NULL DEFAULT 0, drift_lines TEXT NOT NULL DEFAULT '[]', drift_since TEXT,
                backup_id TEXT,
                compliance TEXT NOT NULL DEFAULT '{}'
            )"""
        )
        c.execute("CREATE TABLE IF NOT EXISTS scheduler_state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")


def _redact_lines(lines: list[str], vendor: str) -> list[str]:
    from app.privacy import Redactor
    r = Redactor("secrets")
    return [r.redact(ln, vendor) for ln in lines[:60]]


def check_device(device: dict, user: str = "sistema") -> dict:
    """Revisa un equipo y guarda el resultado. Devuelve el registro de salud."""
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    name, vendor = device["name"], device["vendor"]
    record = {"device_id": device["id"], "checked_at": now, "ok": 0, "error": "", "version": None, "model": None,
              "serial": None, "uptime": None, "unsaved": None, "unsaved_lines": "[]", "drift": 0,
              "drift_lines": "[]", "drift_since": None, "backup_id": None, "compliance": "{}"}
    try:
        previous = devices.latest_backup(name)
        h = devices.collect_health(name)
        running = h["running"]
        backup_id = devices.save_backup(name, "programado", running)
        record.update(ok=1, backup_id=backup_id, **h["facts"])
        # Cambios fuera de NetAgent
        if previous:
            old = devices.read_backup(*previous)
            drift = devices.config_diff(old, running, "conocida", "actual")
            if drift:
                record.update(drift=1, drift_lines=json.dumps(_redact_lines(drift, vendor), ensure_ascii=False),
                              drift_since=previous[0])
                audit.record(user, "cambio-no-autorizado", name, _redact_lines(drift, vendor)[:20], False,
                             f"{len(drift)} líneas distintas al último respaldo ({previous[0]}) sin un cambio de NetAgent",
                             backup=backup_id)
        # Cambios sin guardar
        if h["startup"] is not None:
            unsaved = devices.config_diff(h["startup"], running, "guardada", "activa")
            record.update(unsaved=int(bool(unsaved)),
                          unsaved_lines=json.dumps(_redact_lines(unsaved, vendor), ensure_ascii=False))
        # Cumplimiento
        record["compliance"] = json.dumps(compliance.evaluate(vendor, running), ensure_ascii=False)
    except Exception as e:
        record["error"] = devices._friendly_error(e)[:300]
    with db._conn() as c:
        cols = ", ".join(record)
        c.execute(f"INSERT OR REPLACE INTO device_health ({cols}) VALUES ({', '.join('?' for _ in record)})",
                  tuple(record.values()))
    return device_health(device["id"])


def run_all(user: str = "sistema", device_ids: list[int] | None = None) -> dict:
    """Revisa todos los equipos (o los indicados) en paralelo. Solo una revisión a la vez."""
    with _lock:
        if _state["running"]:
            return {"started": False, "reason": "Ya hay una revisión en curso."}
        _state["running"] = True
    try:
        inventory = [d for d in db.list_devices() if device_ids is None or d["id"] in device_ids]
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda d: check_device(d, user), inventory))
        summary = {
            "equipos": len(results), "con_error": sum(1 for r in results if not r["ok"]),
            "cambios_externos": sum(r["drift"] for r in results),
            "sin_guardar": sum(1 for r in results if r["unsaved"]),
            "respaldos_viejos_borrados": devices.prune_scheduled_backups(),
        }
        audit.record(user, "revision-programada", f"{len(results)} equipos", [], summary["con_error"] == 0,
                     json.dumps(summary, ensure_ascii=False))
        _state["last_run"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with db._conn() as c:
            c.execute("INSERT OR REPLACE INTO scheduler_state (key, value) VALUES ('last_run', ?)", (_state["last_run"],))
        return {"started": True, **summary}
    except Exception as e:
        _state["last_error"] = str(e)
        raise
    finally:
        _state["running"] = False


def run_in_background(user: str, device_ids: list[int] | None = None) -> bool:
    if _state["running"]:
        return False
    threading.Thread(target=run_all, args=(user, device_ids), daemon=True).start()
    return True


def health() -> dict:
    with db._conn() as c:
        rows = c.execute("SELECT * FROM device_health").fetchall()
        last = c.execute("SELECT value FROM scheduler_state WHERE key = 'last_run'").fetchone()
    items = {}
    for r in rows:
        d = dict(r)
        d["unsaved_lines"] = json.loads(d["unsaved_lines"])
        d["drift_lines"] = json.loads(d["drift_lines"])
        d["compliance"] = json.loads(d["compliance"])
        items[d["device_id"]] = d
    return {"running": _state["running"], "last_run": last["value"] if last else None,
            "schedule_hour_utc": HEALTH_CHECK_HOUR, "devices": items}


def device_health(device_id: int) -> dict | None:
    return health()["devices"].get(device_id)


def _loop() -> None:
    """Dispara la revisión una vez al día a HEALTH_CHECK_HOUR (UTC)."""
    while True:
        try:
            now = datetime.now(timezone.utc)
            with db._conn() as c:
                row = c.execute("SELECT value FROM scheduler_state WHERE key = 'last_run'").fetchone()
            last_day = row["value"][:10] if row else None
            if now.hour == HEALTH_CHECK_HOUR and last_day != now.strftime("%Y-%m-%d") and not _state["running"]:
                run_all("sistema")
        except Exception as e:
            _state["last_error"] = str(e)
        time.sleep(60)


def start() -> None:
    if HEALTH_CHECK_HOUR >= 0:
        threading.Thread(target=_loop, daemon=True, name="netagent-scheduler").start()
