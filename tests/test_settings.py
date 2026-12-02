"""Pruebas de la API key de Anthropic configurada desde el panel (con una API de Anthropic simulada).

Ejecutar:  python tests/test_settings.py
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
    "ANTHROPIC_BASE_URL": "http://127.0.0.1:8770", "NETAGENT_DISABLE_SCHEDULER": "1",
})
for var in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"):
    os.environ.pop(var, None)
os.environ["HOME"] = os.environ["USERPROFILE"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

VALID = "sk-ant-api03-" + "A" * 40 + "abcd"
REVOKED = "sk-ant-api03-" + "R" * 40 + "zzzz"
keys_seen = []  # x-api-key de cada petición recibida


class FakeAnthropic(BaseHTTPRequestHandler):
    def _reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("content-type", "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth_ok(self):
        # Versiones recientes del SDK envían la key como "Authorization: Bearer"; las anteriores, como x-api-key.
        auth_header = self.headers.get("authorization", "")
        key = auth_header[7:] if auth_header.startswith("Bearer ") else self.headers.get("x-api-key", "")
        keys_seen.append((self.command, self.path.split("?")[0], key))
        if key != VALID:
            self._reply(401, {"type": "error", "error": {"type": "authentication_error", "message": "invalid x-api-key"}})
            return False
        return True

    def do_GET(self):  # GET /v1/models: verificación sin costo
        if self._auth_ok():
            self._reply(200, {"data": [{"type": "model", "id": "claude-sonnet-5-5", "display_name": "Sonnet",
                                        "created_at": "2026-01-01T00:00:00Z"}],
                              "has_more": False, "first_id": "claude-sonnet-5-5", "last_id": "claude-sonnet-5-5"})

    def do_POST(self):  # POST /v1/messages
        self.rfile.read(int(self.headers["content-length"]))
        if self._auth_ok():
            self._reply(200, {"id": "m1", "type": "message", "role": "assistant", "model": "claude-sonnet-5-5",
                              "content": [{"type": "text", "text": "Listo."}], "stop_reason": "end_turn",
                              "stop_sequence": None, "usage": {"input_tokens": 5, "output_tokens": 2}})

    def log_message(self, *a):
        pass


server = ThreadingHTTPServer(("127.0.0.1", 8770), FakeAnthropic)
threading.Thread(target=server.serve_forever, daemon=True).start()

from app import audit, auth, db  # noqa: E402
from app.main import app  # noqa: E402

H = {"X-NetAgent": "1"}
admin = TestClient(app, headers=H)
assert admin.post("/api/login", json={"username": "jefa", "password": "Panel-Prueba-2026!"}).json()["stage"] == "ok"
auth.create_user("ana", "Temporal-Q7w-2026", "operator", must_change=False)
ana = TestClient(app, headers=H)
assert ana.post("/api/login", json={"username": "ana", "password": "Temporal-Q7w-2026"}).json()["stage"] == "ok"


def put_key(client, key, password="Panel-Prueba-2026!"):
    return client.put("/api/settings/anthropic", json={"api_key": key, "password": password})


def test_1_starts_without_key():
    r = admin.get("/api/settings/anthropic").json()
    assert r["source"] == "none" and r["status"] == "missing" and r["panel"] is None, r


def test_2_only_admin_and_password_required():
    assert put_key(ana, VALID).status_code == 403, "un operador no puede configurar la key"
    assert ana.get("/api/settings/anthropic").status_code == 403
    assert put_key(admin, VALID, password="incorrecta").status_code == 401, "se exige la contraseña"
    assert admin.put("/api/settings/anthropic", json={"api_key": VALID}).status_code == 422
    assert not [k for k in keys_seen if k[2] == VALID], "sin contraseña correcta ni siquiera se contacta a Anthropic"


def test_3_format_and_rejected_key_not_stored():
    assert put_key(admin, "hola123").status_code == 400
    r = put_key(admin, REVOKED)
    assert r.status_code == 400 and "rechazó" in r.json()["detail"], r.text
    assert admin.get("/api/settings/anthropic").json()["source"] == "none", "una key rechazada no se guarda"
    assert ("GET", "/v1/models", REVOKED) in keys_seen, "se verificó con una llamada sin costo (listar modelos)"


def test_4_valid_key_stored_encrypted_and_masked():
    r = put_key(admin, VALID)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["source"] == "panel" and body["status"] == "ok" and body["panel"]["masked"] == "sk-ant-…abcd", body
    assert VALID not in json.dumps(body), "la key completa nunca vuelve al navegador"
    raw = open(db.DB_PATH, "rb").read()
    assert VALID.encode() not in raw, "en la base de datos queda cifrada"
    assert VALID not in audit.AUDIT_LOG.read_text(encoding="utf-8"), "la auditoría no contiene la key"
    assert any(e["action"] == "api-key-configurada" and e["detail"] == "sk-ant-…abcd" for e in audit.read())


def test_5_agent_uses_panel_key_immediately():
    assert admin.get("/api/agent/status").json() == {"status": "ok", "source": "panel", "message": ""}
    keys_seen.clear()
    r = admin.post("/api/chat", json={"message": "hola"})
    assert "Listo." in r.text, r.text[:300]
    assert keys_seen and all(k[2] == VALID for k in keys_seen if k[1] == "/v1/messages"), keys_seen


def test_6_panel_key_has_priority_over_env():
    os.environ["ANTHROPIC_API_KEY"] = REVOKED  # una key vieja en .env
    keys_seen.clear()
    admin.post("/api/chat", json={"message": "hola"})
    assert all(k[2] == VALID for k in keys_seen if k[1] == "/v1/messages"), "manda la key del panel"


def test_7_delete_falls_back_to_env():
    assert admin.request("DELETE", "/api/settings/anthropic", json={"password": "mal"}).status_code == 401
    r = admin.request("DELETE", "/api/settings/anthropic", json={"password": "Panel-Prueba-2026!"})
    assert r.status_code == 200 and r.json()["source"] == "env", r.text
    del os.environ["ANTHROPIC_API_KEY"]
    assert admin.get("/api/agent/status").json()["status"] == "missing"
    assert any(e["action"] == "api-key-eliminada" for e in audit.read())
    assert audit.verify()["ok"]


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
