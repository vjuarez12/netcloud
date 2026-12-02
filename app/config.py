"""Configuración leída de variables de entorno (archivo .env o docker-compose)."""

import ipaddress
import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

# Sonnet 5.5: buen equilibrio costo/calidad para diagnóstico de red (la mitad de precio que Opus 5.5).
# Opciones: claude-opus-5-5 (más capaz) | claude-sonnet-5-5 | claude-haiku-5-5 (mucho más barato, menos preciso)
MODEL = os.getenv("MODEL", "claude-sonnet-5-5")
# Modelos que admiten "fallbacks" del servidor (si el modelo rechaza una petición, se reintenta con otro).
FALLBACK_MODELS = {"claude-fable-5-2", "claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5"}
EFFORT = os.getenv("EFFORT", "medium")  # low | medium | high | xhigh | max
# A partir de cuántos tokens de contexto el servidor empieza a borrar salidas de herramientas viejas.
CONTEXT_CLEAR_TRIGGER_TOKENS = int(os.getenv("CONTEXT_CLEAR_TRIGGER_TOKENS", "40000"))

# Carpeta persistente: inventario cifrado, respaldos y bitácora de auditoría.
DATA_DIR = Path(os.getenv("DATA_DIR", Path(__file__).resolve().parent.parent / "data"))
try:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
except OSError:
    pass
if not os.access(DATA_DIR, os.W_OK):
    # Caso típico en Docker: ./data la creó Docker como root y el contenedor corre con uid 1000.
    raise SystemExit(
        f"❌ No se puede escribir en la carpeta de datos {DATA_DIR} (usuario actual uid {os.getuid() if hasattr(os, 'getuid') else '?'}). "
        "En la VM ejecuta:  sudo chown -R 1000:1000 data  y luego:  docker compose restart netagent"
    )

# Acceso al panel web. ADMIN_USER/ADMIN_PASSWORD solo crean el PRIMER administrador (si no hay usuarios);
# después los usuarios se administran desde el panel.
ADMIN_USER = os.getenv("ADMIN_USER", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "")

def _flag(name: str, default: str) -> bool:
    return os.getenv(name, default).lower() in ("1", "true", "yes", "si", "sí")

# Segundo factor (TOTP: Google Authenticator, Microsoft Authenticator, 1Password...) obligatorio para todos.
MFA_REQUIRED = _flag("MFA_REQUIRED", "true")
# "Cuatro ojos": un cambio de configuración debe aprobarlo OTRO usuario con rol aprobador o admin.
# Ponlo en false solo si eres el único usuario (laboratorio personal).
FOUR_EYES = _flag("FOUR_EYES", "true")
SESSION_IDLE_MINUTES = int(os.getenv("SESSION_IDLE_MINUTES", "30"))
SESSION_MAX_HOURS = int(os.getenv("SESSION_MAX_HOURS", "12"))
APPROVAL_TIMEOUT_MINUTES = int(os.getenv("APPROVAL_TIMEOUT_MINUTES", "15"))
PASSWORD_MIN_LENGTH = 12

# Redes donde el agente puede escanear puertos y hacer barridos.
# Los equipos del inventario se pueden consultar siempre (tú los agregaste).
ALLOWED_NETWORKS = [
    ipaddress.ip_network(n.strip(), strict=False)
    for n in os.getenv("ALLOWED_NETWORKS", "192.168.0.0/16,10.0.0.0/8,172.16.0.0/12").split(",")
    if n.strip()
]

# Destinos externos a los que las herramientas (ping, traceroute, DNS, HTTP) pueden ir SIN pedir aprobación.
# IPs, redes CIDR o dominios (un dominio incluye sus subdominios). Cualquier otro destino externo requiere
# que el usuario lo apruebe en el panel; los metadatos de nube y link-local se bloquean siempre.
EGRESS_ALLOWLIST = [
    e.strip().lower()
    for e in os.getenv(
        "EGRESS_ALLOWLIST", "8.8.8.8,8.8.4.4,1.1.1.1,1.0.0.1,9.9.9.9,149.112.112.112,208.67.222.222,208.67.220.220"
    ).split(",")
    if e.strip()
]

# Verificación de la clave de host SSH de los equipos:
#   "tofu"   = confía en la primera conexión y alerta si la clave cambia después (recomendado)
#   "strict" = solo equipos ya presentes en data/known_hosts
#   "off"    = no verificar (solo laboratorio)
SSH_HOST_KEY_POLICY = os.getenv("SSH_HOST_KEY_POLICY", "tofu").lower()

# Qué se oculta a la IA (ver app/privacy.py):
#   "secrets" = contraseñas, hashes, llaves, communities, PSK (recomendado)
#   "strict"  = lo anterior + IP públicas y nombres de usuario seudonimizados
#   "off"     = sin filtro (no recomendado)
PRIVACY_LEVEL = os.getenv("PRIVACY_LEVEL", "secrets").lower()
