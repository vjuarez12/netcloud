"""Pruebas de usuarios, roles, MFA, sesiones, cuatro ojos y auditoría firmada, contra la API real.

Ejecutar:  python tests/test_auth.py
"""

import os
import sys
import tempfile
import threading
import time

from cryptography.fernet import Fernet

os.environ.update({
    "DATA_DIR": tempfile.mkdtemp(), "SECRET_KEY": Fernet.generate_key().decode(), "COOKIE_SECURE": "false",
    "ADMIN_USER": "admin", "ADMIN_PASSWORD": "Inicial-Root-2026!", "MFA_REQUIRED": "true", "FOUR_EYES": "true",
    "AUDIT_STDOUT": "false",
})
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from fastapi.testclient import TestClient  # noqa: E402

from app import approvals, audit, auth, db  # noqa: E402
from app.main import app  # noqa: E402

H = {"X-NetAgent": "1"}
SECRETS: dict[str, str] = {}  # usuario -> secreto TOTP (como lo tendría su teléfono)


def code(user: str, offset: int = 0) -> str:
    return auth._totp(SECRETS[user], int(time.time() // 30) + offset)


def client() -> TestClient:
    return TestClient(app, headers=H)


def full_login(user: str, password: str, new_password: str | None = None, offset: int = 1) -> TestClient:
    """Inicio de sesión completo: contraseña → MFA (o enrolamiento) → cambio de contraseña si se exige."""
    c = client()
    r = c.post("/api/login", json={"username": user, "password": password})
    assert r.status_code == 200, r.text
    stage = r.json()["stage"]
    if stage == "mfa_setup":
        SECRETS[user] = c.get("/api/mfa/setup").json()["secret"]
        r = c.post("/api/mfa/setup", json={"code": code(user, 0)})
        assert r.status_code == 200, r.text
        stage = r.json()["stage"]
    elif stage == "mfa":
        r = c.post("/api/login/mfa", json={"code": code(user, offset)})
        assert r.status_code == 200, r.text
        stage = r.json()["stage"]
    if stage == "password":
        r = c.post("/api/password", json={"current": password, "new": new_password})
        assert r.status_code == 200, r.text
        stage = r.json()["stage"]
    assert stage == "ok", stage
    return c


admin = None


def test_01_csrf_header_required():
    r = TestClient(app).post("/api/login", json={"username": "admin", "password": "x"})
    assert r.status_code == 403 and "CSRF" in r.text


def test_02_admin_must_enroll_mfa_before_anything():
    c = client()
    r = c.post("/api/login", json={"username": "admin", "password": "Inicial-Root-2026!"})
    assert r.json()["stage"] == "mfa_setup"
    assert c.get("/api/devices").status_code == 403, "sin MFA no debe poder ver nada"
    setup = c.get("/api/mfa/setup").json()
    assert setup["qr"].startswith("data:image/svg+xml") and setup["uri"].startswith("otpauth://totp/NetAgent:admin")
    assert c.post("/api/mfa/setup", json={"code": "000000"}).status_code == 401
    SECRETS["admin"] = setup["secret"]
    r = c.post("/api/mfa/setup", json={"code": code("admin")})
    assert r.json()["stage"] == "ok"
    global admin
    admin = c
    row = auth.get_user("admin", raw=True)
    assert SECRETS["admin"] not in row["totp_secret_enc"], "el secreto TOTP debe guardarse cifrado"


def test_03_admin_creates_users_and_weak_password_rejected():
    assert admin.post("/api/users", json={"username": "ana", "role": "operator", "password": "corta"}).status_code == 400
    for user, role in [("ana", "operator"), ("beto", "approver"), ("lucia", "viewer")]:
        r = admin.post("/api/users", json={"username": user, "role": role, "password": "Temporal-Q7w-2026"})
        assert r.status_code == 200, r.text


def test_04_new_user_flow_mfa_then_forced_password_change():
    global ana, beto, lucia
    ana = full_login("ana", "Temporal-Q7w-2026", "Nueva-Clave-A-99")
    beto = full_login("beto", "Temporal-Q7w-2026", "Nueva-Clave-B-99")
    lucia = full_login("lucia", "Temporal-Q7w-2026", "Nueva-Clave-L-99")
    assert client().post("/api/login", json={"username": "ana", "password": "Temporal-Q7w-2026"}).status_code == 401


def test_05_role_permissions():
    device = {"name": "r1", "host": "10.0.0.1", "port": 22, "vendor": "cisco_ios", "username": "u", "password": "SuperSecreta123"}
    assert ana.post("/api/devices", json=device).status_code == 403, "operador no administra inventario"
    assert admin.post("/api/devices", json=device).status_code == 200
    assert lucia.get("/api/devices").status_code == 200, "lector ve equipos"
    assert lucia.post("/api/chat", json={"message": "hola"}).status_code == 403, "lector no usa el agente"
    assert ana.get("/api/backups").status_code == 403, "operador no descarga respaldos"
    assert beto.get("/api/backups").status_code == 200, "aprobador sí"
    assert beto.get("/api/users").status_code == 403, "solo admin administra usuarios"


def test_06_totp_replay_rejected():
    c = client()
    c.post("/api/login", json={"username": "lucia", "password": "Nueva-Clave-L-99"})
    last = auth.get_user("lucia", raw=True)["totp_last_counter"]
    used = auth._totp(SECRETS["lucia"], last)  # el último código que ya se aceptó
    assert c.post("/api/login/mfa", json={"code": used}).status_code == 401, "un código TOTP no se puede reutilizar"


def test_07_logout_revokes_session_server_side():
    c = full_login("lucia", "Nueva-Clave-L-99", offset=1)
    stolen = dict(c.cookies)
    assert c.get("/api/devices").status_code == 200
    c.post("/api/logout")
    thief = TestClient(app, headers=H, cookies=stolen)
    assert thief.get("/api/devices").status_code == 401, "la cookie robada no debe servir tras cerrar sesión"


def test_08_disable_user_kills_sessions_and_last_admin_protected():
    assert lucia.get("/api/devices").status_code == 200
    assert admin.put("/api/users/lucia", json={"disabled": True}).status_code == 200
    assert lucia.get("/api/devices").status_code == 401, "deshabilitar cierra sus sesiones al instante"
    assert admin.put("/api/users/admin", json={"role": "viewer"}).status_code == 400, "debe quedar un admin"
    assert admin.put("/api/users/admin", json={"disabled": True}).status_code == 400


def test_09_role_change_applies_immediately():
    assert admin.put("/api/users/ana", json={"role": "viewer"}).status_code == 200
    assert ana.post("/api/chat/reset").status_code == 403
    assert admin.put("/api/users/ana", json={"role": "operator"}).status_code == 200
    assert ana.post("/api/chat/reset").status_code == 200


def test_10_login_lockout():
    import app.main as main_module
    main_module._failures.clear()  # todos los clientes de prueba comparten IP; se parte de cero
    c = client()
    codes = [c.post("/api/login", json={"username": "beto", "password": "mal"}).status_code for _ in range(6)]
    assert codes[:5] == [401] * 5 and codes[5] == 429, codes


def _pending(requester: str, kind: str = "config"):
    """Lanza una solicitud como lo haría el agente y devuelve (id, resultado)."""
    result, box = {}, {}

    def run():
        result["value"] = approvals.request(kind, requester, {"device": "r1", "lines": ["hostname X"], "save": False,
                                                              "reason": "prueba", "destination": "1.2.3.4", "tool": "ping_host"},
                                            lambda ev: box.setdefault("id", ev.get("id")))
    t = threading.Thread(target=run, daemon=True)
    t.start()
    for _ in range(100):
        if "id" in box:
            break
        time.sleep(0.02)
    return box["id"], result, t


def test_11_four_eyes():
    # Solicitud de ana (operadora): ella no puede aprobar su propio cambio; beto (aprobador) sí.
    aid, result, t = _pending("ana")
    r = ana.post(f"/api/approvals/{aid}", json={"approved": True})
    assert r.status_code == 403, r.text
    listing = beto.get("/api/approvals").json()
    assert any(a["id"] == aid and a["can_decide"] for a in listing), "el aprobador debe verla en su bandeja"
    assert beto.post(f"/api/approvals/{aid}", json={"approved": True}).status_code == 200
    t.join(2)
    assert result["value"] == (True, "beto")

    # Solicitud del propio aprobador: no puede aprobarse a sí mismo; otro admin sí.
    aid, result, t = _pending("beto")
    assert beto.post(f"/api/approvals/{aid}", json={"approved": True}).status_code == 403
    assert admin.post(f"/api/approvals/{aid}", json={"approved": False}).status_code == 200
    t.join(2)
    assert result["value"] == (False, "admin")


def test_12_egress_approval_only_by_requester():
    aid, result, t = _pending("ana", kind="egress")
    assert beto.post(f"/api/approvals/{aid}", json={"approved": True}).status_code == 403
    assert ana.post(f"/api/approvals/{aid}", json={"approved": True}).status_code == 200
    t.join(2)
    assert result["value"] == (True, "ana")


def test_13_audit_coverage_and_no_secrets():
    entries = audit.read(1000)
    actions = {e["action"] for e in entries}
    for needed in ["login-ok", "login-fallido", "login-bloqueado", "mfa-activado", "mfa-fallido", "logout",
                   "usuario-creado", "usuario-actualizado", "contraseña-cambiada", "equipo-creado",
                   "config-aprobado-por", "config-rechazado-por", "egress-aprobado-por"]:
        assert needed in actions, f"falta registrar: {needed}"
    raw = audit.AUDIT_LOG.read_text(encoding="utf-8")
    for secret in ["SuperSecreta123", "Nueva-Clave-A-99", "Inicial-Root-2026!", SECRETS["admin"]]:
        assert secret not in raw, f"la bitácora no debe contener secretos ({secret[:4]}…)"
    assert "contraseña: (cambiada)" in raw


def test_14_audit_chain_detects_tampering():
    assert admin.get("/api/audit/verify").json()["ok"]
    import json
    original = audit.AUDIT_LOG.read_text(encoding="utf-8")
    lines = original.splitlines()
    # Un atacante cambia quién hizo una acción y conserva la firma original.
    forged = json.loads(lines[3])
    forged["user"] = "otra-persona"
    try:
        audit.AUDIT_LOG.write_text("\n".join(lines[:3] + [json.dumps(forged, ensure_ascii=False)] + lines[4:]) + "\n",
                                   encoding="utf-8")
        edited = audit.verify()
        audit.AUDIT_LOG.write_text("\n".join(lines[:5] + lines[6:]) + "\n", encoding="utf-8")
        deleted = audit.verify()
        audit.AUDIT_LOG.write_text("\n".join(lines[:5] + [lines[6], lines[5]] + lines[7:]) + "\n", encoding="utf-8")
        reordered = audit.verify()
    finally:
        audit.AUDIT_LOG.write_text(original, encoding="utf-8")
    assert not edited["ok"] and "firma inválida" in edited["error"], edited
    assert not deleted["ok"] and not reordered["ok"], (deleted, reordered)
    assert audit.verify()["ok"]
    print(f"      editada: {edited['error']}\n      borrada: {deleted['error']}\n      reordenada: {reordered['error']}")


def test_15_spend_limits_admin_only_and_audited():
    assert ana.put("/api/budgets", json={"key": "user:ana", "value": 100}).status_code == 403, "un operador no sube su límite"
    assert admin.put("/api/budgets", json={"key": "user:noexiste", "value": 1}).status_code == 400
    assert admin.put("/api/budgets", json={"key": "role:superuser", "value": 1}).status_code == 400
    assert admin.put("/api/budgets", json={"key": "user:ana", "value": -5}).status_code == 422
    r = admin.put("/api/budgets", json={"key": "user:ana", "value": 7.5})
    assert r.status_code == 200 and r.json()["per_user_today"]["ana"]["limit"] == 7.5, r.text
    assert ana.get("/api/usage").json()["daily_limit"] == 7.5, "el cambio aplica sin reiniciar"
    assert any(e["action"] == "limite-gasto-cambiado" and e["device"] == "user:ana" for e in audit.read())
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
            break  # las pruebas dependen de las anteriores
    sys.exit(0 if ok else 1)
