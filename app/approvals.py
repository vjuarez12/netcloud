"""Registro global de aprobaciones pendientes (compartido entre todos los usuarios conectados).

Reglas:
- "egress" (acceso a un destino externo): lo decide quien hizo la pregunta.
- "config" (cambio de configuración): lo decide un usuario con rol aprobador o admin. Con FOUR_EYES=true
  debe ser OTRA persona distinta de quien lo pidió ("cuatro ojos").
- Sin respuesta a tiempo, se rechaza.
"""

import threading
import time
import uuid
from dataclasses import dataclass, field

from app import audit, auth, config


@dataclass
class Approval:
    id: str
    kind: str  # "config" | "egress"
    requester: str
    payload: dict
    timeout_s: int
    created: float = field(default_factory=time.time)
    event: threading.Event = field(default_factory=threading.Event)
    approved: bool = False
    decided_by: str = ""

    def public(self, viewer: str = "", viewer_role: str = "viewer") -> dict:
        return {
            "id": self.id, "kind": self.kind, "requester": self.requester, **self.payload,
            "created": self.created, "expires_in": max(0, int(self.created + self.timeout_s - time.time())),
            "can_decide": can_decide(self, viewer, viewer_role)[0] if viewer else False,
            "why_not": can_decide(self, viewer, viewer_role)[1] if viewer else "",
        }


_pending: dict[str, Approval] = {}
_lock = threading.Lock()


def can_decide(a: Approval, user: str, role: str) -> tuple[bool, str]:
    if a.kind == "egress":
        return (a.requester == user, "" if a.requester == user else "solo quien hizo la pregunta")
    if not auth.role_at_least(role, "approver"):
        return False, "se necesita rol Aprobador o Administrador"
    if config.FOUR_EYES and user == a.requester:
        return False, "regla de cuatro ojos: debe aprobarlo otra persona"
    return True, ""


def request(kind: str, requester: str, payload: dict, notify) -> tuple[bool, str]:
    """Crea la solicitud, avisa al chat del solicitante (notify) y espera la decisión.
    Devuelve (aprobado, quién decidió)."""
    timeout = config.APPROVAL_TIMEOUT_MINUTES * 60 if kind == "config" else 300
    a = Approval(uuid.uuid4().hex[:16], kind, requester, payload, timeout)
    with _lock:
        _pending[a.id] = a
    try:
        requester_role = (auth.get_user(requester) or {}).get("role", "viewer")
    except Exception:
        requester_role = "viewer"
    notify({"type": "approval", **a.public(requester, requester_role)})
    a.event.wait(timeout)
    with _lock:
        _pending.pop(a.id, None)
    if not a.event.is_set():
        audit.record("sistema", f"{kind}-expirado", payload.get("device") or payload.get("destination", "-"),
                     ok=False, detail=f"sin respuesta en {timeout // 60} min")
    notify({"type": "approval_result", "id": a.id, "approved": a.approved, "decided_by": a.decided_by})
    return a.approved, a.decided_by


def decide(approval_id: str, user: str, role: str, approved: bool) -> Approval:
    with _lock:
        a = _pending.get(approval_id)
    if a is None:
        raise KeyError("La solicitud ya no está pendiente.")
    ok, why = can_decide(a, user, role)
    if not ok:
        raise PermissionError(f"No puedes decidir esta solicitud: {why}.")
    a.approved, a.decided_by = approved, user
    a.event.set()
    return a


def list_for(user: str, role: str) -> list[dict]:
    """Solicitudes visibles para un usuario: las suyas y, si es aprobador, los cambios de los demás."""
    with _lock:
        items = list(_pending.values())
    visible = [a for a in items if a.requester == user or (a.kind == "config" and auth.role_at_least(role, "approver"))]
    return [a.public(user, role) for a in sorted(visible, key=lambda a: a.created)]


def cancel_for(requester: str, ids: set[str]) -> None:
    """Rechaza las solicitudes de una sesión que se cerró (navegador desconectado)."""
    with _lock:
        items = [a for a in _pending.values() if a.id in ids and a.requester == requester]
    for a in items:
        if not a.event.is_set():
            a.approved, a.decided_by = False, "(sesión cerrada)"
            a.event.set()
