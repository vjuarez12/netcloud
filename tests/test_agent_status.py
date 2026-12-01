"""Pruebas del estado del agente: sin API key, API key inválida (401) y API key válida.

Ejecutar:  python tests/test_agent_status.py
"""

import json
import os
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.fernet import Fernet

os.environ.update({
    "DATA_DIR": tempfile.mkdtemp(), "SECRET_KEY": Fernet.generate_key().decode(), "COOKIE_SECURE": "false",
    "ADMIN_USER": "jefa", "ADMIN_PASSWORD": "Panel-Prueba-2026!", "MFA_REQUIRED": "false", "AUDIT_STDOUT": "false",
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8769",
})
for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
    os.environ.pop(var, None)
os.environ["HOME"] = os.environ["USERPROFILE"] = tempfile.mkdtemp()  # sin perfil de `ant auth login`
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

calls = []
MODE = {"reply": "401"}


class FakeAPI(BaseHTTPRequestHandler):
    def do_POST(self):
        self.rfile.read(int(self.headers["content-length"]))
        calls.append(1)
        if MODE["reply"] == "401":
            status, body = 401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}}
        else:
            status, body = 200, {"id": "m1", "type": "message", "role": "assistant", "model": "claude-opus-5-5",
                                 "content": [{"type": "text", "text": "Todo en orden."}], "stop_reason": "end_turn",
                                 "stop_sequence": None, "usage": {"input_tokens": 10, "output_tokens": 5}}
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 8769), FakeAPI)
threading.Thread(target=server.serve_forever, daemon=True).start()

from app import audit  # noqa: E402
from app.main import app  # noqa: E402

c = TestClient(app, headers={"X-NetAgent": "1"})
assert c.post("/api/login", json={"username": "jefa", "password": "Panel-Prueba-2026!"}).json()["stage"] == "ok"


def chat(message="hola"):
    return c.post("/api/chat", json={"message": message})


def events(response):
    return [json.loads(line[6:]) for line in response.text.split("\n\n") if line.startswith("data: ")]


def test_1_without_key_panel_works_and_chat_is_disabled():
    me = c.get("/api/me").json()
    assert me["agent"]["status"] == "missing", me["agent"]
    assert c.get("/api/devices").status_code == 200, "el resto del panel funciona"
    assert c.get("/api/audit").status_code == 200
    r = chat()
    assert r.status_code == 503 and "sin configurar" in r.json()["detail"], r.text
    assert calls == [], "sin API key no se debe llamar a la API"


def test_2_empty_key_counts_as_missing():
    os.environ["ANTHROPIC_API_KEY"] = "   "
    assert c.get("/api/agent/status").json()["status"] == "missing"


def test_3_invalid_key_detected_on_first_401():
    os.environ["ANTHROPIC_API_KEY"] = "sk-ant-revocada"
    assert c.get("/api/agent/status").json()["status"] == "ok"  # aún no se sabe que es inválida
    evs = events(chat())
    assert len(calls) == 1
    assert any(e["type"] == "agent_status" and e["status"] == "invalid" for e in evs), evs
    assert any(e["type"] == "error" and "no es válida" in e["message"] for e in evs)
    assert c.get("/api/me").json()["agent"]["status"] == "invalid"
    r = chat()
    assert r.status_code == 503 and len(calls) == 1, "tras un 401 ya no se insiste contra la API"
    assert any(e["action"] == "agente-credencial-invalida" for e in audit.read())


def test_4_valid_key_works():
    import app.agent as agent_module
    agent_module._credential_problem = None  # equivale a reiniciar NetAgent tras corregir .env
    os.environ["ANTHROPIC_API_KEY"] = "sk-ant-valida"
    MODE["reply"] = "ok"
    evs = events(chat())
    assert any(e["type"] == "text" and "Todo en orden" in e["text"] for e in evs), evs
    assert c.get("/api/agent/status").json()["status"] == "ok"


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
