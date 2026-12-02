"""Servidor web de NetAgent: panel, usuarios y roles, MFA, inventario, chat con el agente,
aprobaciones (cuatro ojos), respaldos y auditoría firmada."""

import json
import os
import time
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from starlette.middleware.sessions import SessionMiddleware

from app import approvals, audit, auth, config, db, devices, scheduler, usage
from app import agent as agent_module
from app import settings
from app.agent import ChatSession, agent_status

db.init_db()
auth.init_users()
usage.init_usage()
scheduler.init_health()
settings.init_settings()
if os.getenv("NETAGENT_DISABLE_SCHEDULER") != "1":
    scheduler.start()  # revisión diaria de solo lectura (respaldos, cambios externos, cumplimiento)
STATIC = Path(__file__).parent / "static"

# Por defecto la cookie solo viaja por HTTPS. Para desarrollo local sin TLS: COOKIE_SECURE=false.
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "true").lower() == "true"

app = FastAPI(title="NetAgent", docs_url=None, redoc_url=None, openapi_url=None)
# La cookie (firmada) solo transporta el identificador de sesión; el estado vive en el servidor (app/auth.py).
app.add_middleware(
    SessionMiddleware,
    secret_key=db.derive_key(b"session-cookie").hex(),
    session_cookie="__Host-netagent" if COOKIE_SECURE else "netagent",
    max_age=config.SESSION_MAX_HOURS * 3600,
    same_site="strict",
    https_only=COOKIE_SECURE,
)
app.mount("/static", StaticFiles(directory=STATIC), name="static")

_chats: dict[str, ChatSession] = {}
_failures: dict[str, list[float]] = {}


@app.middleware("http")
async def security(request: Request, call_next):
    # Anti-CSRF (además de SameSite=strict): toda petición que modifica algo debe traer esta cabecera,
    # que un sitio ajeno no puede añadir sin que el navegador la bloquee (CORS).
    if request.method not in ("GET", "HEAD", "OPTIONS") and request.url.path.startswith("/api/"):
        if request.headers.get("x-netagent") != "1":
            return JSONResponse({"detail": "Petición rechazada (falta cabecera anti-CSRF)."}, status_code=403)
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
    )
    response.headers["Cache-Control"] = "no-store"
    if COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


# ---------- sesión y permisos ----------


def _ip(request: Request) -> str:
    return request.client.host if request.client else "?"


def any_session(request: Request) -> auth.Session:
    s = auth.get_session(request.session.get("sid"))
    if s is None:
        request.session.clear()
        raise HTTPException(401, "No has iniciado sesión o la sesión expiró.")
    return s


def require(min_role: str):
    def dep(s: auth.Session = Depends(any_session)) -> auth.Session:
        if s.stage != "ok":
            raise HTTPException(403, "Completa el inicio de sesión (segundo factor o cambio de contraseña).")
        if not auth.role_at_least(s.role, min_role):
            raise HTTPException(403, f"Tu rol ({auth.ROLE_LABELS[s.role]}) no permite esta acción.")
        return s
    return dep


def _too_many(*keys: str) -> bool:
    now = time.time()
    return any(len([t for t in _failures.get(k, []) if now - t < 300]) >= 5 for k in keys)


def _fail(*keys: str) -> None:
    now = time.time()
    for k in keys:
        _failures[k] = [t for t in _failures.get(k, []) if now - t < 300] + [now]


def _me(s: auth.Session) -> dict:
    return {"user": s.username, "role": s.role, "role_label": auth.ROLE_LABELS[s.role], "stage": s.stage,
            "model": config.MODEL, "four_eyes": config.FOUR_EYES, "mfa_required": config.MFA_REQUIRED,
            "agent": agent_status()}


# ---------- login, MFA y contraseña ----------


class Login(BaseModel):
    username: str = Field(max_length=64)
    password: str = Field(max_length=256)


@app.post("/api/login")
def login(body: Login, request: Request):
    ip, ukey = _ip(request), "u:" + body.username.lower()
    if _too_many(ip, ukey):
        audit.record(body.username, "login-bloqueado", ip, ok=False, detail="demasiados intentos")
        raise HTTPException(429, "Demasiados intentos fallidos. Espera 5 minutos.")
    row = auth.authenticate(body.username, body.password)
    if row is None:
        _fail(ip, ukey)
        audit.record(body.username, "login-fallido", ip, ok=False)
        raise HTTPException(401, "Usuario o contraseña incorrectos.")
    old = request.session.get("sid")
    if old:
        auth.drop_session(old)
    s = auth.create_session(row, ip)
    request.session.clear()
    request.session["sid"] = s.sid
    audit.record(s.username, "login-contraseña-ok", ip, detail=f"siguiente paso: {s.stage}")
    return _me(s)


class Code(BaseModel):
    code: str = Field(max_length=10)


@app.post("/api/login/mfa")
def login_mfa(body: Code, request: Request, s: auth.Session = Depends(any_session)):
    if s.stage != "mfa":
        raise HTTPException(400, "No se espera un código en este momento.")
    row = auth.get_user(s.username, raw=True)
    counter = auth.verify_totp(db.decrypt(row["totp_secret_enc"]), body.code, row["totp_last_counter"])
    if counter is None:
        s.mfa_failures += 1
        _fail("u:" + s.username.lower())
        audit.record(s.username, "mfa-fallido", _ip(request), ok=False)
        if s.mfa_failures >= 5:
            auth.drop_session(s.sid)
            request.session.clear()
            raise HTTPException(401, "Demasiados códigos incorrectos. Inicia sesión de nuevo.")
        raise HTTPException(401, "Código incorrecto o ya usado.")
    auth.update_user(s.username, totp_last_counter=counter)
    s.stage = auth.stage_after_mfa(row)
    auth.rotate_session(s)
    request.session["sid"] = s.sid
    audit.record(s.username, "login-ok", _ip(request), detail="con segundo factor")
    return _me(s)


@app.get("/api/mfa/setup")
def mfa_setup_start(s: auth.Session = Depends(any_session)):
    if s.stage != "mfa_setup":
        raise HTTPException(400, "El segundo factor ya está configurado.")
    s.pending_totp = s.pending_totp or auth.new_totp_secret()
    uri = auth.totp_uri(s.username, s.pending_totp)
    return {"secret": s.pending_totp, "uri": uri, "qr": auth.totp_qr_svg(uri)}


@app.post("/api/mfa/setup")
def mfa_setup_finish(body: Code, request: Request, s: auth.Session = Depends(any_session)):
    if s.stage != "mfa_setup" or not s.pending_totp:
        raise HTTPException(400, "Primero genera el código QR.")
    counter = auth.verify_totp(s.pending_totp, body.code, 0)
    if counter is None:
        s.mfa_failures += 1
        if s.mfa_failures >= 5:
            auth.drop_session(s.sid)
            request.session.clear()
            raise HTTPException(401, "Demasiados códigos incorrectos. Inicia sesión de nuevo.")
        raise HTTPException(401, "Código incorrecto. Revisa la hora del teléfono e inténtalo otra vez.")
    auth.update_user(s.username, totp_secret_enc=db.encrypt(s.pending_totp), totp_enabled=1, totp_last_counter=counter)
    s.pending_totp = ""
    s.stage = auth.stage_after_mfa(auth.get_user(s.username, raw=True))
    auth.rotate_session(s)
    request.session["sid"] = s.sid
    audit.record(s.username, "mfa-activado", _ip(request))
    return _me(s)


class PasswordChange(BaseModel):
    current: str = Field(max_length=256)
    new: str = Field(max_length=256)


@app.post("/api/password")
def change_password(body: PasswordChange, request: Request, s: auth.Session = Depends(any_session)):
    if s.stage not in ("password", "ok"):
        raise HTTPException(403, "Completa primero el segundo factor.")
    if auth.authenticate(s.username, body.current) is None:
        _fail("u:" + s.username.lower())
        raise HTTPException(401, "La contraseña actual no es correcta.")
    if body.new == body.current:
        raise HTTPException(400, "La nueva contraseña debe ser distinta.")
    try:
        auth.validate_new_password(body.new, s.username)
    except ValueError as e:
        raise HTTPException(400, str(e))
    auth.update_user(s.username, password_hash=auth.hash_password(body.new), must_change_password=0)
    closed = auth.drop_user_sessions(s.username, keep=s.sid)
    s.stage = "ok"
    audit.record(s.username, "contraseña-cambiada", _ip(request), detail=f"{closed} otras sesiones cerradas")
    return _me(s)


@app.post("/api/logout")
def logout(request: Request):
    sid = request.session.get("sid")
    s = auth.get_session(sid)
    if s:
        audit.record(s.username, "logout", _ip(request))
    auth.drop_session(sid or "")
    _chats.pop(sid or "", None)
    request.session.clear()
    return {"ok": True}


@app.get("/api/me")
def me(s: auth.Session = Depends(any_session)):
    return _me(s)


@app.get("/api/agent/status")
def get_agent_status(_: auth.Session = Depends(require("viewer"))):
    return agent_status()


# ---------- API key de Anthropic desde el panel (solo admin) ----------


class AnthropicKeyIn(BaseModel):
    api_key: str = Field(max_length=300)
    password: str = Field(max_length=256)  # se vuelve a pedir la contraseña: es una credencial de pago


class PasswordConfirm(BaseModel):
    password: str = Field(max_length=256)


def _confirm_password(s: auth.Session, password: str, request: Request) -> None:
    ukey = "u:" + s.username.lower()
    if _too_many(_ip(request), ukey):
        raise HTTPException(429, "Demasiados intentos fallidos. Espera 5 minutos.")
    if auth.authenticate(s.username, password) is None:
        _fail(_ip(request), ukey)
        audit.record(s.username, "confirmacion-contraseña-fallida", "api-key", ok=False)
        raise HTTPException(401, "La contraseña no es correcta.")


@app.get("/api/settings/anthropic")
def get_anthropic_key(_: auth.Session = Depends(require("admin"))):
    stored = settings.info(settings.ANTHROPIC_KEY)
    return {"source": agent_module.credential_source(), "panel": stored, "status": agent_status()["status"]}


@app.put("/api/settings/anthropic")
def set_anthropic_key(body: AnthropicKeyIn, request: Request, s: auth.Session = Depends(require("admin"))):
    _confirm_password(s, body.password, request)
    key = body.api_key.strip()
    if not settings.valid_anthropic_key_format(key):
        raise HTTPException(400, "Eso no parece una API key de Anthropic (debe empezar por 'sk-ant-').")
    # Verificación sin costo: listar modelos no consume tokens.
    try:
        import anthropic
        anthropic.Anthropic(api_key=key, max_retries=0, timeout=15).models.list(limit=1)
    except anthropic.AuthenticationError:
        audit.record(s.username, "api-key-rechazada", "anthropic", ok=False, detail=settings.mask(key))
        raise HTTPException(400, "Anthropic rechazó esa API key (no es válida o fue revocada).")
    except anthropic.PermissionDeniedError:
        raise HTTPException(400, "La API key no tiene permiso para usar la API (revisa el workspace en la consola).")
    except anthropic.APIConnectionError:
        raise HTTPException(502, "No se pudo contactar con la API de Anthropic para verificar la key. "
                                 "Revisa la salida a internet de la VM.")
    settings.set_secret(settings.ANTHROPIC_KEY, key, s.username)
    agent_module.reset_credential_problem()
    audit.record(s.username, "api-key-configurada", "anthropic", detail=settings.mask(key))
    return get_anthropic_key(s)


@app.delete("/api/settings/anthropic")
def delete_anthropic_key(body: PasswordConfirm, request: Request, s: auth.Session = Depends(require("admin"))):
    _confirm_password(s, body.password, request)
    if not settings.delete_secret(settings.ANTHROPIC_KEY):
        raise HTTPException(404, "No hay una API key configurada desde el panel.")
    agent_module.reset_credential_problem()
    audit.record(s.username, "api-key-eliminada", "anthropic")
    return get_anthropic_key(s)


# ---------- usuarios (solo admin) ----------


class UserIn(BaseModel):
    username: str = Field(min_length=3, max_length=32, pattern=r"^[a-zA-Z0-9._-]+$")
    role: str
    password: str = Field(max_length=256)


class UserUpdate(BaseModel):
    role: str | None = None
    disabled: bool | None = None


class PasswordReset(BaseModel):
    password: str = Field(max_length=256)


@app.get("/api/users")
def list_users(_: auth.Session = Depends(require("admin"))):
    return {"users": auth.list_users(), "roles": [{"id": r, "name": auth.ROLE_LABELS[r]} for r in auth.ROLES]}


@app.post("/api/users")
def create_user(body: UserIn, s: auth.Session = Depends(require("admin"))):
    try:
        user = auth.create_user(body.username, body.password, body.role, must_change=True)
    except ValueError as e:
        raise HTTPException(400, str(e))
    audit.record(s.username, "usuario-creado", body.username, detail=f"rol {body.role}")
    return user


@app.put("/api/users/{username}")
def update_user(username: str, body: UserUpdate, s: auth.Session = Depends(require("admin"))):
    target = auth.get_user(username)
    if target is None:
        raise HTTPException(404, "Usuario no encontrado.")
    losing_admin = target["role"] == "admin" and (
        (body.role and body.role != "admin") or body.disabled
    )
    if losing_admin and auth.active_admins(excluding=username) == 0:
        raise HTTPException(400, "Debe quedar al menos un administrador activo.")
    if body.disabled and username.lower() == s.username.lower():
        raise HTTPException(400, "No puedes deshabilitar tu propio usuario.")
    fields = {}
    if body.role is not None:
        fields["role"] = body.role
    if body.disabled is not None:
        fields["disabled"] = int(body.disabled)
    try:
        user = auth.update_user(username, **fields)
    except ValueError as e:
        raise HTTPException(400, str(e))
    if body.disabled:
        auth.drop_user_sessions(username)
    audit.record(s.username, "usuario-actualizado", username, detail=json.dumps(fields, ensure_ascii=False))
    return user


@app.post("/api/users/{username}/reset-password")
def reset_password(username: str, body: PasswordReset, s: auth.Session = Depends(require("admin"))):
    if auth.get_user(username) is None:
        raise HTTPException(404, "Usuario no encontrado.")
    try:
        auth.validate_new_password(body.password, username)
    except ValueError as e:
        raise HTTPException(400, str(e))
    auth.update_user(username, password_hash=auth.hash_password(body.password), must_change_password=1)
    auth.drop_user_sessions(username)
    audit.record(s.username, "contraseña-restablecida", username, detail="deberá cambiarla al entrar")
    return {"ok": True}


@app.post("/api/users/{username}/reset-mfa")
def reset_mfa(username: str, s: auth.Session = Depends(require("admin"))):
    if auth.get_user(username) is None:
        raise HTTPException(404, "Usuario no encontrado.")
    auth.update_user(username, totp_secret_enc="", totp_enabled=0, totp_last_counter=0)
    auth.drop_user_sessions(username)
    audit.record(s.username, "mfa-restablecido", username, detail="deberá configurarlo al entrar")
    return {"ok": True}


# ---------- inventario ----------


class DeviceIn(BaseModel):
    name: str = Field(min_length=1, max_length=64, pattern=r"^[\w.\-]+$")
    host: str = Field(min_length=1, max_length=255)
    port: int = Field(22, ge=1, le=65535)
    vendor: str
    username: str = Field(min_length=1, max_length=128)
    password: str = Field("", max_length=256)
    secret: str = Field("", max_length=256)
    site: str = Field("", max_length=64)
    notes: str = Field("", max_length=500)


def _validate_vendor(body: DeviceIn) -> None:
    if body.vendor not in devices.VENDORS:
        raise HTTPException(400, f"Marca no soportada: {body.vendor}")


def _device_changes(before: dict | None, body: DeviceIn) -> list[str]:
    """Qué cambió en un equipo, para la auditoría. Las contraseñas solo se indican, nunca se registran."""
    after = body.model_dump()
    changes = [f"{k}: {before.get(k) if before else '-'} → {after[k]}"
               for k in ("name", "host", "port", "vendor", "username", "site", "notes")
               if not before or str(before.get(k)) != str(after[k])]
    if body.password:
        changes.append("contraseña: (cambiada)")
    if body.secret:
        changes.append("enable secret: (cambiado)")
    return changes


@app.get("/api/vendors")
def vendors(_: auth.Session = Depends(require("viewer"))):
    return devices.vendor_list()


@app.get("/api/devices")
def list_devices(_: auth.Session = Depends(require("viewer"))):
    return db.list_devices()


@app.post("/api/devices")
def create_device(body: DeviceIn, s: auth.Session = Depends(require("admin"))):
    _validate_vendor(body)
    if db.get_device(body.name):
        raise HTTPException(409, f"Ya existe un equipo llamado {body.name}.")
    if not body.password:
        raise HTTPException(400, "La contraseña es obligatoria para un equipo nuevo.")
    device = db.save_device(body.model_dump())
    audit.record(s.username, "equipo-creado", body.name, _device_changes(None, body))
    return device


@app.put("/api/devices/{device_id}")
def update_device(device_id: int, body: DeviceIn, s: auth.Session = Depends(require("admin"))):
    _validate_vendor(body)
    existing = db.get_device(body.name)
    if existing and existing["id"] != device_id:
        raise HTTPException(409, f"Ya existe un equipo llamado {body.name}.")
    before = db.get_device(device_id)
    if not before:
        raise HTTPException(404, "Equipo no encontrado.")
    device = db.save_device(body.model_dump(), device_id)
    audit.record(s.username, "equipo-modificado", before["name"], _device_changes(before, body))
    return device


@app.delete("/api/devices/{device_id}")
def delete_device(device_id: int, s: auth.Session = Depends(require("admin"))):
    before = db.get_device(device_id)
    if not before:
        raise HTTPException(404, "Equipo no encontrado.")
    db.delete_device(device_id)
    audit.record(s.username, "equipo-eliminado", before["name"], [f"{before['host']}:{before['port']}"])
    return {"ok": True}


@app.get("/api/status")
def device_status(_: auth.Session = Depends(require("viewer"))):
    return devices.check_reachability()


# ---------- salud y cumplimiento ----------


class HealthRunIn(BaseModel):
    device_id: int | None = None


@app.get("/api/health")
def get_health(_: auth.Session = Depends(require("viewer"))):
    return scheduler.health()


@app.post("/api/health/run")
def run_health(body: HealthRunIn, s: auth.Session = Depends(require("approver"))):
    ids = [body.device_id] if body.device_id else None
    if not scheduler.run_in_background(s.username, ids):
        raise HTTPException(409, "Ya hay una revisión en curso.")
    audit.record(s.username, "revision-solicitada", str(body.device_id or "todos"))
    return {"started": True}


# ---------- auditoría y respaldos ----------


@app.get("/api/audit")
def audit_log(_: auth.Session = Depends(require("viewer"))):
    return audit.read()


@app.get("/api/usage")
def api_usage(s: auth.Session = Depends(require("viewer"))):
    """Gasto estimado de la API: el propio y, para administradores, el de todos hoy."""
    return usage.summary(s.username, include_all=auth.role_at_least(s.role, "admin"))


class BudgetIn(BaseModel):
    key: str = Field(max_length=80)  # "monthly" | "role:<rol>" | "user:<usuario>"
    value: float | None = Field(None, ge=0, le=100000)  # US$; None = quitar (vuelve al valor heredado); 0 = sin límite


@app.put("/api/budgets")
def set_budget(body: BudgetIn, s: auth.Session = Depends(require("admin"))):
    kind, _, name = body.key.partition(":")
    if body.key == "monthly":
        pass
    elif kind == "role" and name in auth.ROLES:
        pass
    elif kind == "user" and auth.get_user(name):
        body.key = f"user:{name.lower()}"
    else:
        raise HTTPException(400, "Límite inválido.")
    before = usage._limits().get(body.key)
    usage.set_limit(body.key, body.value)
    audit.record(s.username, "limite-gasto-cambiado", body.key,
                 detail=f"{before if before is not None else 'heredado'} → {body.value if body.value is not None else 'heredado'} USD")
    return usage.summary(s.username, include_all=True)


@app.get("/api/audit/verify")
def audit_verify(_: auth.Session = Depends(require("viewer"))):
    return audit.verify()


@app.get("/api/backups")
def list_backups(_: auth.Session = Depends(require("approver"))):
    return devices.list_backups()


@app.get("/api/backups/{backup_id}/{kind}")
def download_backup(backup_id: str, kind: str, s: auth.Session = Depends(require("approver"))):
    try:
        text = devices.read_backup(backup_id, kind)
    except ValueError:
        raise HTTPException(400, "Respaldo inválido.")
    except FileNotFoundError:
        raise HTTPException(404, "Respaldo no encontrado.")
    # Contiene la configuración completa (con secretos): cada descarga queda auditada.
    audit.record(s.username, "respaldo-descargado", backup_id.rsplit("_", 2)[0], [f"{backup_id} ({kind})"])
    return PlainTextResponse(text, headers={"Content-Disposition": f'attachment; filename="{backup_id}_{kind}.cfg"'})


# ---------- chat con el agente ----------


def chat_session(request: Request, s: auth.Session = Depends(require("operator"))) -> ChatSession:
    for sid in [k for k in _chats if auth.get_session(k) is None]:
        _chats.pop(sid, None)  # limpia chats de sesiones expiradas
    if s.sid not in _chats:
        _chats[s.sid] = ChatSession(s.username)
    return _chats[s.sid]


class ChatIn(BaseModel):
    message: str = Field(min_length=1, max_length=8000)


@app.post("/api/chat")
def chat(body: ChatIn, session: ChatSession = Depends(chat_session)):
    status = agent_status()
    if status["status"] != "ok":
        # Se rechaza antes de empezar: sin credenciales válidas no tiene sentido llamar a la API.
        raise HTTPException(503, status["message"])

    def stream():
        for event in session.chat(body.message):
            yield f"data: {json.dumps(event, ensure_ascii=False, default=str)}\n\n"

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.post("/api/chat/reset")
def chat_reset(session: ChatSession = Depends(chat_session)):
    session.reset()
    return {"ok": True}


# ---------- aprobaciones ----------


class ApprovalIn(BaseModel):
    approved: bool


@app.get("/api/approvals")
def pending_approvals(s: auth.Session = Depends(require("viewer"))):
    return approvals.list_for(s.username, s.role)


@app.post("/api/approvals/{approval_id}")
def resolve_approval(approval_id: str, body: ApprovalIn, request: Request, s: auth.Session = Depends(require("viewer"))):
    try:
        a = approvals.decide(approval_id, s.username, s.role, body.approved)
    except KeyError as e:
        raise HTTPException(404, str(e))
    except PermissionError as e:
        raise HTTPException(403, str(e))
    target = a.payload.get("device") or a.payload.get("destination", "-")
    audit.record(s.username, f"{a.kind}-{'aprobado' if body.approved else 'rechazado'}-por", target,
                 a.payload.get("lines") or [a.payload.get("tool", "")], body.approved,
                 f"solicitado por {a.requester}")
    return {"ok": True}


@app.get("/")
def index():
    return FileResponse(STATIC / "index.html")
