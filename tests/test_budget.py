"""Pruebas de límites de gasto y eficiencia de tokens (con una API de Claude simulada).

Ejecutar:  python tests/test_budget.py
"""

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.fernet import Fernet

os.environ.update({
    "DATA_DIR": tempfile.mkdtemp(), "SECRET_KEY": Fernet.generate_key().decode(), "AUDIT_STDOUT": "false",
    "ADMIN_USER": "jefa", "ADMIN_PASSWORD": "Inicial-Root-2026!",
    "DAILY_BUDGET_USD_PER_USER": "0.05", "MONTHLY_BUDGET_USD": "0.12", "TASK_BUDGET_TOKENS": "60000",
    "ANTHROPIC_API_KEY": "test", "ANTHROPIC_BASE_URL": "http://127.0.0.1:8768",
})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import audit, auth, db, usage  # noqa: E402
from app.tools import network  # noqa: E402

db.init_db()
auth.init_users()
usage.init_usage()
for name in ("ana", "beto", "carla"):
    auth.create_user(name, "Temporal-Q7w-2026", "operator")

sent = []  # (headers, body) de cada petición a la API
# Cada respuesta "cuesta" 10.000 tokens de entrada + 1.000 de salida en Opus 5.5 = US$0.06
RESPONSE_USAGE = {"input_tokens": 10_000, "output_tokens": 1_000}


class FakeAPI(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        sent.append((dict(self.headers), body))
        resp = {"id": f"m{len(sent)}", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                "content": [{"type": "text", "text": "Reviso"},
                            {"type": "tool_use", "id": "t1", "name": "ping_host", "input": {"host": "8.8.8.8", "count": 1}}],
                "stop_reason": "tool_use", "stop_sequence": None, "usage": RESPONSE_USAGE}
        data = json.dumps(resp).encode()
        self.send_response(200)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 8768), FakeAPI)
threading.Thread(target=server.serve_forever, daemon=True).start()

pings = []
network.ping_host.func = network.ping_host._func_with_validate = lambda host, count=4: pings.append(host) or "Reply"

from app.agent import ChatSession  # noqa: E402


def test_01_cost_estimate():
    assert abs(usage.estimate_cost("claude-opus-5-5", {"input_tokens": 1_000_000, "output_tokens": 1_000_000}) - 24.0) < 1e-9
    assert abs(usage.estimate_cost("claude-sonnet-5-5", {"input_tokens": 1_000_000}) - 2.0) < 1e-9
    assert abs(usage.estimate_cost("claude-opus-5-5", {"cache_read_input_tokens": 1_000_000}) - 0.20) < 1e-9
    assert usage.estimate_cost("modelo-nuevo", {"input_tokens": 1_000_000}) >= 8.0


def test_02_limit_priority_user_over_role_over_default():
    assert usage.daily_limit("ana") == 0.05  # valor por defecto (.env)
    usage.set_limit("role:operator", 2.0)
    assert usage.daily_limit("ana") == 2.0  # el del rol manda sobre el valor por defecto
    usage.set_limit("user:ana", 0.5)
    assert usage.daily_limit("ana") == 0.5 and usage.daily_limit("beto") == 2.0  # el del usuario manda sobre el rol
    usage.set_limit("user:ana", None)
    usage.set_limit("role:operator", None)
    assert usage.daily_limit("ana") == 0.05  # al quitarlos, vuelve a heredar
    usage.set_limit("monthly", 0.5)
    assert usage.monthly_limit() == 0.5
    usage.set_limit("monthly", None)
    assert usage.monthly_limit() == 0.12


def test_03_task_budget_scales_with_remaining_money():
    assert usage.task_budget_tokens("ana", "claude-opus-5-5") == 20_000  # le quedan US$0.05: el mínimo de la API
    usage.set_limit("user:ana", 10.0)
    usage.set_limit("monthly", 1000.0)
    assert usage.task_budget_tokens("ana", "claude-opus-5-5") == 60_000  # con presupuesto de sobra: el configurado
    assert usage.task_budget_tokens("ana", "claude-sonnet-5") is None  # modelo sin soporte: no se envía
    usage.set_limit("user:ana", None)
    usage.set_limit("monthly", None)


def test_04_request_carries_token_controls():
    s = ChatSession("ana")
    list(s.chat("revisa la red"))
    headers, body = sent[0]
    betas = headers.get("anthropic-beta", "")
    assert body["output_config"]["task_budget"] == {"type": "tokens", "total": 20_000}, body["output_config"]
    assert "task-budgets-2026-03-13" in betas and "context-management-2025-06-27" in betas, betas
    edit = body["context_management"]["edits"][0]
    assert edit["type"] == "clear_tool_uses_20250919" and edit["exclude_tools"] == ["apply_config"], edit
    assert "thread" not in body, "sin message thread (incompatible con la limpieza de contexto)"
    assert body["cache_control"] == {"type": "ephemeral"}


def test_05_stops_mid_turn_and_does_not_run_tools():
    assert len(sent) == 1, "solo debe haberse hecho una llamada a la API"
    assert pings == [], "al superar el límite no se deben ejecutar más herramientas"
    assert usage.spent_today("ana") >= 0.05


def test_06_blocks_new_questions_without_calling_api():
    s = ChatSession("ana")
    before = len(sent)
    events = list(s.chat("otra pregunta"))
    assert len(sent) == before, "con el límite agotado no se debe llamar a la API"
    assert any(e["type"] == "error" and "límite diario" in e["message"] for e in events)


def test_07_admin_can_raise_a_user_limit_without_restart():
    usage.set_limit("user:ana", 1.0)
    usage.set_limit("monthly", 10.0)
    usage.check("ana")  # ya no lanza excepción
    usage.set_limit("user:ana", None)
    usage.set_limit("monthly", None)


def test_08_monthly_limit_is_shared():
    s = ChatSession("beto")
    list(s.chat("revisa"))  # beto gasta 0.06 → total del mes 0.12 = límite mensual
    try:
        usage.check("carla")
        raise AssertionError("debió bloquear por límite mensual")
    except usage.BudgetExceeded as e:
        assert "mensual" in str(e)


def test_09_cache_hit_measurement():
    global RESPONSE_USAGE
    usage.set_limit("user:carla", 100.0)
    usage.set_limit("monthly", 100.0)
    RESPONSE_USAGE = {"input_tokens": 1_000, "cache_read_input_tokens": 8_000, "cache_creation_input_tokens": 1_000,
                      "output_tokens": 200}
    usage.record("carla", "claude-opus-5-5", RESPONSE_USAGE)
    s = usage.summary("carla")
    assert s["cache_hit_today"] == 0.8, s  # 8.000 de 10.000 tokens de entrada salieron de la caché


def test_10_budget_events_audited_and_admin_summary():
    assert any(e["action"] == "presupuesto-agotado" for e in audit.read())
    summary = usage.summary("jefa", include_all=True)
    assert {"ana", "beto", "carla", "jefa"} <= set(summary["per_user_today"])
    assert summary["per_user_today"]["carla"]["custom_limit"] == 100.0
    assert summary["per_user_today"]["carla"]["cache_hit"] == 0.8
    assert "operator" in summary["role_limits"]


def test_11_model_default_and_fallbacks_only_where_supported():
    from app import config
    assert config.MODEL == "claude-sonnet-5-5", "modelo por defecto: Sonnet 5.5"
    usage.set_limit("user:carla", 100.0)
    usage.set_limit("monthly", 100.0)
    before = len(sent)
    list(ChatSession("carla").chat("revisa"))
    headers, body = sent[before]
    assert body["model"] == "claude-sonnet-5-5" and body["fallbacks"] == "default", body.get("fallbacks")
    assert "server-side-fallback-2026-07-01" in headers.get("anthropic-beta", "")
    original = config.MODEL
    config.MODEL = "claude-haiku-5-5"  # Haiku 5.5 no admite fallbacks: no deben enviarse
    try:
        before = len(sent)
        list(ChatSession("carla").chat("revisa"))
        headers, body = sent[before]
        assert body["model"] == "claude-haiku-5-5" and "fallbacks" not in body, body.get("fallbacks")
        assert "server-side-fallback" not in headers.get("anthropic-beta", "")
        assert body["output_config"]["task_budget"]["type"] == "tokens", "Haiku 5.5 sí admite presupuesto por pregunta"
    finally:
        config.MODEL = original


if __name__ == "__main__":
    import traceback

    ok = True
    for name, fn in sorted((n, f) for n, f in globals().items() if n.startswith("test_")):
        try:
            fn()
            print(f"OK    {name}")
        except Exception:
            ok = False
            print(f"FALLA {name}")
            traceback.print_exc()
            break
    sys.exit(0 if ok else 1)
