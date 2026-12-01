"""Límites de gasto y eficiencia de la API de Claude.

- Cada respuesta del modelo trae cuántos tokens usó; aquí se convierte en un costo estimado en USD y se
  acumula en SQLite por usuario y por día (sobrevive a reinicios), separando la entrada normal, la
  escritura de caché y la lectura de caché, para medir la tasa de aciertos de caché.
- Límites editables desde el panel (sin reiniciar): límite diario por usuario > por rol > valor por
  defecto de .env, y un límite mensual total.
- Presupuesto por pregunta (task budget): el modelo sabe cuántos tokens le quedan y termina con orden,
  en vez de cortarse a la mitad.
- Es una ESTIMACIÓN con precios de lista. El límite definitivo es el de la consola de Anthropic: crea un
  workspace dedicado para NetAgent con su propio límite de gasto (ver README).
"""

import os
from datetime import datetime, timezone

from app import db

# USD por millón de tokens: (entrada, salida, lectura de caché). Escritura de caché = 1.25 × entrada.
PRICES = {
    "claude-opus-5-5": (4.00, 20.00, 0.20),
    "claude-sonnet-5-5": (2.00, 10.00, 0.10),
    "claude-haiku-5-5": (0.10, 0.50, 0.01),
    "claude-fable-5-2": (8.00, 40.00, 0.20),
    "claude-opus-5": (5.00, 25.00, 0.50),
    "claude-opus-4-8": (5.00, 25.00, 0.50),
    "claude-sonnet-5": (2.00, 10.00, 0.20),
}
_DEFAULT_PRICE = (8.00, 40.00, 0.80)  # modelo desconocido: se asume caro (conservador)

DEFAULT_DAILY_USD = float(os.getenv("DAILY_BUDGET_USD_PER_USER", "5"))
DEFAULT_MONTHLY_USD = float(os.getenv("MONTHLY_BUDGET_USD", "100"))
# Tokens máximos por pregunta (lo que el modelo genera + las salidas de herramientas que lee). Mínimo de la API: 20 000.
TASK_BUDGET_TOKENS = int(os.getenv("TASK_BUDGET_TOKENS", "60000"))
TASK_BUDGET_MIN = 20_000
# Modelos que admiten presupuesto por pregunta (beta task-budgets-2026-03-13)
TASK_BUDGET_MODELS = {"claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2",
                      "claude-fable-5-1", "claude-fable-5", "claude-opus-4-8", "claude-opus-4-7"}


class BudgetExceeded(Exception):
    pass


def init_usage() -> None:
    with db._conn() as c:
        c.execute(
            """CREATE TABLE IF NOT EXISTS api_usage (
                day TEXT NOT NULL,
                username TEXT NOT NULL,
                requests INTEGER NOT NULL DEFAULT 0,
                input_tokens INTEGER NOT NULL DEFAULT 0,
                output_tokens INTEGER NOT NULL DEFAULT 0,
                cost_usd REAL NOT NULL DEFAULT 0,
                PRIMARY KEY (day, username)
            )"""
        )
        cols = {r["name"] for r in c.execute("PRAGMA table_info(api_usage)")}
        for col in ("cache_read_tokens", "cache_write_tokens"):
            if col not in cols:  # migración de bases creadas con la versión anterior
                c.execute(f"ALTER TABLE api_usage ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
        # Límites editables desde el panel. key: "monthly" | "role:<rol>" | "user:<usuario>"; value en USD
        c.execute("CREATE TABLE IF NOT EXISTS budget_limits (key TEXT PRIMARY KEY, value REAL NOT NULL)")


def _today() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def _getter(usage):
    if isinstance(usage, dict):
        return lambda k: usage.get(k) or 0
    return lambda k: getattr(usage, k, 0) or 0


def estimate_cost(model: str, usage) -> float:
    price_in, price_out, price_cache = PRICES.get(model, _DEFAULT_PRICE)
    get = _getter(usage)
    return (
        get("input_tokens") * price_in
        + get("cache_creation_input_tokens") * price_in * 1.25
        + get("cache_read_input_tokens") * price_cache
        + get("output_tokens") * price_out
    ) / 1_000_000


def record(username: str, model: str, usage) -> float:
    """Suma el uso de una respuesta y devuelve su costo estimado."""
    cost = estimate_cost(model, usage)
    get = _getter(usage)
    with db._conn() as c:
        c.execute(
            """INSERT INTO api_usage (day, username, requests, input_tokens, output_tokens, cost_usd,
                                      cache_read_tokens, cache_write_tokens)
               VALUES (?, ?, 1, ?, ?, ?, ?, ?)
               ON CONFLICT(day, username) DO UPDATE SET
                 requests = requests + 1, input_tokens = input_tokens + excluded.input_tokens,
                 output_tokens = output_tokens + excluded.output_tokens, cost_usd = cost_usd + excluded.cost_usd,
                 cache_read_tokens = cache_read_tokens + excluded.cache_read_tokens,
                 cache_write_tokens = cache_write_tokens + excluded.cache_write_tokens""",
            (_today(), username, get("input_tokens"), get("output_tokens"), cost,
             get("cache_read_input_tokens"), get("cache_creation_input_tokens")),
        )
    return cost


# ---------- límites ----------

def _limits() -> dict[str, float]:
    with db._conn() as c:
        return {r["key"]: r["value"] for r in c.execute("SELECT key, value FROM budget_limits")}


def _role_of(username: str) -> str:
    from app import auth  # import diferido: evita dependencia circular
    try:
        user = auth.get_user(username)
    except Exception:
        user = None
    return user["role"] if user else "operator"


def daily_limit(username: str, role: str | None = None) -> float:
    """Límite diario efectivo: el del usuario, si no el de su rol, si no el de .env. 0 = sin límite."""
    limits = _limits()
    if f"user:{username.lower()}" in limits:
        return limits[f"user:{username.lower()}"]
    role = role or _role_of(username)
    return limits.get(f"role:{role}", DEFAULT_DAILY_USD)


def monthly_limit() -> float:
    return _limits().get("monthly", DEFAULT_MONTHLY_USD)


def set_limit(key: str, value: float | None) -> None:
    """Fija (o con None, quita) un límite. key: "monthly" | "role:<rol>" | "user:<usuario>"."""
    with db._conn() as c:
        if value is None:
            c.execute("DELETE FROM budget_limits WHERE key = ?", (key,))
        else:
            c.execute("INSERT INTO budget_limits (key, value) VALUES (?, ?) "
                      "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, float(value)))


def spent_today(username: str) -> float:
    with db._conn() as c:
        row = c.execute("SELECT cost_usd FROM api_usage WHERE day = ? AND username = ?", (_today(), username)).fetchone()
    return row["cost_usd"] if row else 0.0


def spent_this_month() -> float:
    with db._conn() as c:
        row = c.execute("SELECT COALESCE(SUM(cost_usd), 0) AS s FROM api_usage WHERE day LIKE ?",
                        (_today()[:7] + "-%",)).fetchone()
    return row["s"]


def check(username: str) -> None:
    """Lanza BudgetExceeded si el usuario o la organización ya alcanzaron su límite."""
    limit = daily_limit(username)
    if limit > 0 and spent_today(username) >= limit:
        raise BudgetExceeded(
            f"Alcanzaste tu límite diario de uso del agente (US${limit:.2f}). "
            "Se restablece a medianoche (UTC) o un administrador puede subirlo en Usuarios."
        )
    month = monthly_limit()
    if month > 0 and spent_this_month() >= month:
        raise BudgetExceeded(f"Se alcanzó el límite mensual de uso del agente para todos (US${month:.2f}).")


def task_budget_tokens(username: str, model: str) -> int | None:
    """Tokens para la próxima pregunta: el valor configurado, reducido si al usuario le queda poco presupuesto.
    Devuelve None si el modelo no admite presupuesto por pregunta."""
    if model not in TASK_BUDGET_MODELS:
        return None
    total = TASK_BUDGET_TOKENS
    remaining = min(
        (daily_limit(username) - spent_today(username)) if daily_limit(username) > 0 else float("inf"),
        (monthly_limit() - spent_this_month()) if monthly_limit() > 0 else float("inf"),
    )
    if remaining != float("inf"):
        price_out = PRICES.get(model, _DEFAULT_PRICE)[1]
        affordable = int(max(0.0, remaining) / price_out * 1_000_000)  # cálculo conservador: todo a precio de salida
        total = min(total, affordable)
    return max(TASK_BUDGET_MIN, total)


# ---------- reportes ----------

def _cache_ratio(read: int, write: int, plain: int) -> float | None:
    total = read + write + plain
    return round(read / total, 3) if total else None


def summary(username: str, include_all: bool = False) -> dict:
    with db._conn() as c:
        mine = c.execute("SELECT * FROM api_usage WHERE day = ? AND username = ?", (_today(), username)).fetchone()
        month = c.execute(
            "SELECT COALESCE(SUM(cache_read_tokens),0) r, COALESCE(SUM(cache_write_tokens),0) w, "
            "COALESCE(SUM(input_tokens),0) i FROM api_usage WHERE day LIKE ?", (_today()[:7] + "-%",)).fetchone()
    data = {
        "today": round(spent_today(username), 4),
        "daily_limit": daily_limit(username),
        "month_total": round(spent_this_month(), 4),
        "monthly_limit": monthly_limit(),
        "cache_hit_today": _cache_ratio(mine["cache_read_tokens"], mine["cache_write_tokens"], mine["input_tokens"]) if mine else None,
        "cache_hit_month": _cache_ratio(month["r"], month["w"], month["i"]),
        "estimate": True,
    }
    if include_all:
        from app import auth
        with db._conn() as c:
            rows = {r["username"]: r for r in c.execute("SELECT * FROM api_usage WHERE day = ?", (_today(),))}
        limits = _limits()
        data["per_user_today"] = {
            u["username"]: {
                "cost": round(rows[u["username"]]["cost_usd"], 4) if u["username"] in rows else 0.0,
                "requests": rows[u["username"]]["requests"] if u["username"] in rows else 0,
                "cache_hit": _cache_ratio(rows[u["username"]]["cache_read_tokens"], rows[u["username"]]["cache_write_tokens"],
                                          rows[u["username"]]["input_tokens"]) if u["username"] in rows else None,
                "limit": daily_limit(u["username"], u["role"]),
                "custom_limit": limits.get(f"user:{u['username'].lower()}"),
            }
            for u in auth.list_users()
        }
        data["role_limits"] = {r: limits.get(f"role:{r}") for r in auth.ROLES}
        data["default_daily"] = DEFAULT_DAILY_USD
        data["custom_monthly"] = limits.get("monthly")
    return data
