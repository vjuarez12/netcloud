#!/usr/bin/env bash
# Instalador de NetAgent para Ubuntu / Debian.
#
# Uso (desde la carpeta del proyecto clonado):
#   ./scripts/install.sh
#
# Hace todo lo necesario y se puede volver a ejecutar sin romper nada:
#   1. Instala Docker si no está.
#   2. Pide (o toma de variables de entorno) la IP del panel, el usuario/contraseña de administrador,
#      si trabajas solo (cuatro ojos) y, opcionalmente, la API key de Anthropic. Escribe .env.
#   3. Crea la llave de cifrado del inventario (secrets/netagent.key), fuera de data/.
#   4. Abre los puertos 80/443 en ufw si está activo.
#   5. Construye y arranca los contenedores, y espera a que el panel responda por HTTPS.
#
# Instalación desatendida: define NETAGENT_HOST, ADMIN_USER, ADMIN_PASSWORD, FOUR_EYES y, si quieres,
# ANTHROPIC_API_KEY como variables de entorno y el script no preguntará.

set -euo pipefail

cd "$(dirname "$0")/.."
ROOT="$(pwd)"
ENV_FILE="$ROOT/.env"

bold() { printf '\033[1m%s\033[0m\n' "$*"; }
ok() { printf '  \033[32m✔\033[0m %s\n' "$*"; }
warn() { printf '  \033[33m⚠\033[0m %s\n' "$*"; }
fail() { printf '\n\033[31m✘ %s\033[0m\n' "$*" >&2; exit 1; }
ask() { # ask "Pregunta" "valor por defecto" -> respuesta
    local answer
    read -r -p "  $1${2:+ [$2]}: " answer </dev/tty
    printf '%s' "${answer:-$2}"
}

[ -f "$ROOT/docker-compose.yml" ] && [ -f "$ROOT/.env.example" ] \
    || fail "Ejecuta este script desde la carpeta del proyecto NetAgent (la que tiene docker-compose.yml)."
[ "$(id -u)" -ne 0 ] || warn "Estás ejecutando como root. Es preferible un usuario normal con sudo."
command -v python3 >/dev/null || fail "Falta python3 (viene con Ubuntu). Instálalo con: sudo apt install python3"

bold "NetAgent: instalación"

# ---------- 1. Docker ----------
bold "1/5 Docker"
if ! command -v docker >/dev/null 2>&1; then
    echo "  Instalando Docker (script oficial de get.docker.com)…"
    curl -fsSL https://get.docker.com | sudo sh
    sudo usermod -aG docker "$(id -un)" || true
    ok "Docker instalado. Para usarlo sin sudo, cierra sesión y vuelve a entrar después de la instalación."
else
    ok "Docker ya está instalado ($(docker --version | cut -d, -f1))"
fi
# En esta misma sesión el grupo "docker" todavía no aplica: si hace falta, se usa sudo.
if docker info >/dev/null 2>&1; then DOCKER=(docker); else DOCKER=(sudo docker); fi
"${DOCKER[@]}" compose version >/dev/null 2>&1 || fail "Falta el plugin 'docker compose'. Instálalo con: sudo apt install docker-compose-plugin"
ok "docker compose disponible"

# ---------- 2. Configuración (.env) ----------
bold "2/5 Configuración"
configure=yes
if [ -f "$ENV_FILE" ]; then
    if [ -n "${NETAGENT_HOST:-}" ] && [ -n "${ADMIN_PASSWORD:-}" ]; then
        configure=yes
    elif [ "$(ask "Ya existe .env. ¿Volver a configurarlo? (s/N)" "n")" != "s" ]; then
        configure=no
        ok "Se conserva el .env actual"
    fi
else
    cp "$ROOT/.env.example" "$ENV_FILE"
fi

validate_password() { # misma política que la aplicación (app/auth.py)
    local pw="$1" user="$2"
    [ "${#pw}" -ge 12 ] || { echo "debe tener al menos 12 caracteres"; return 1; }
    [[ "${pw,,}" != *"${user,,}"* ]] || { echo "no puede contener el nombre de usuario"; return 1; }
    [ "$(printf '%s' "$pw" | fold -w1 | sort -u | wc -l)" -ge 6 ] || { echo "es demasiado simple"; return 1; }
    [[ "$pw" != *"'"* ]] || { echo "no puede contener comillas simples (')"; return 1; }
    return 0
}

if [ "$configure" = yes ]; then
    default_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    host="${NETAGENT_HOST:-$(ask "IP o nombre con el que abrirás el panel" "$default_ip")}"
    [ -n "$host" ] || fail "La IP del panel es obligatoria."
    admin_user="${ADMIN_USER:-$(ask "Usuario administrador" "admin")}"
    [[ "$admin_user" =~ ^[a-zA-Z0-9._-]{3,32}$ ]] \
        || fail "Usuario inválido: usa de 3 a 32 caracteres (letras, números, punto, guion o guion bajo)."

    if [ -n "${ADMIN_PASSWORD:-}" ]; then
        admin_pw="$ADMIN_PASSWORD"
        reason="$(validate_password "$admin_pw" "$admin_user")" || fail "ADMIN_PASSWORD no es válida: $reason"
    else
        while true; do
            read -r -s -p "  Contraseña del administrador (mín. 12 caracteres): " admin_pw </dev/tty; echo
            if ! reason="$(validate_password "$admin_pw" "$admin_user")"; then warn "La contraseña $reason."; continue; fi
            read -r -s -p "  Repite la contraseña: " admin_pw2 </dev/tty; echo
            [ "$admin_pw" = "$admin_pw2" ] && break
            warn "No coinciden. Inténtalo de nuevo."
        done
    fi

    if [ -n "${FOUR_EYES:-}" ]; then
        four_eyes="$FOUR_EYES"
    elif [ "$(ask "¿Serás el único usuario? (S/n) — si sí, podrás aprobar tus propios cambios" "s")" = "n" ]; then
        four_eyes=true
    else
        four_eyes=false
    fi

    if [ -n "${ANTHROPIC_API_KEY:-}" ]; then
        api_key="$ANTHROPIC_API_KEY"
    else
        read -r -s -p "  API key de Anthropic (Enter para omitir; puedes ponerla después en .env): " api_key </dev/tty; echo
    fi
    [[ "$api_key" != *"'"* ]] || fail "La API key no puede contener comillas simples."

    # Los valores se pasan por variables de entorno (no por argumentos: se verían en 'ps') y se escriben
    # entre comillas simples para que docker compose no interprete '$' ni '#'.
    NA_ENV_FILE="$ENV_FILE" NA_SET_NETAGENT_HOST="$host" NA_SET_ADMIN_USER="$admin_user" \
    NA_SET_ADMIN_PASSWORD="$admin_pw" NA_SET_FOUR_EYES="$four_eyes" NA_SET_ANTHROPIC_API_KEY="$api_key" \
    python3 - <<'PY'
import os, re
path = os.environ["NA_ENV_FILE"]
updates = {k[len("NA_SET_"):]: v for k, v in os.environ.items() if k.startswith("NA_SET_")}
out, seen = [], set()
for line in open(path, encoding="utf-8").read().splitlines():
    m = re.match(r"^([A-Z_][A-Z0-9_]*)=", line)
    if m and m.group(1) in updates and m.group(1) not in seen:
        out.append(f"{m.group(1)}='{updates[m.group(1)]}'")
        seen.add(m.group(1))
    else:
        out.append(line)
out += [f"{k}='{v}'" for k, v in updates.items() if k not in seen]
with open(path, "w", encoding="utf-8") as f:
    f.write("\n".join(out) + "\n")
os.chmod(path, 0o600)
PY
    unset admin_pw admin_pw2 api_key
    ok ".env escrito (solo legible por ti)"
fi
grep -qE "^NETAGENT_HOST='?[^'[:space:]]+" "$ENV_FILE" || fail "NETAGENT_HOST está vacío en .env."
host="$(sed -nE "s/^NETAGENT_HOST='?([^']*)'?$/\1/p" "$ENV_FILE" | head -1)"

# ---------- 3. Llave de cifrado ----------
bold "3/5 Llave de cifrado"
"$ROOT/scripts/init-secrets.sh" | sed 's/^/  /'
# El contenedor corre con el uid 1000: debe poder leer la llave.
if [ "$(stat -c %u "$ROOT/secrets/netagent.key")" != "1000" ]; then
    sudo chown 1000:1000 "$ROOT/secrets/netagent.key"
    ok "Llave asignada al usuario del contenedor (uid 1000)"
fi

# ---------- 4. Firewall ----------
bold "4/5 Firewall"
if command -v ufw >/dev/null && sudo ufw status 2>/dev/null | grep -q "Status: active"; then
    sudo ufw allow 80,443/tcp >/dev/null
    ok "ufw: puertos 80 y 443 abiertos"
else
    ok "ufw no está activo; no hay nada que abrir"
fi

# ---------- 5. Arranque ----------
bold "5/5 Construyendo y arrancando (la primera vez tarda unos minutos)…"
"${DOCKER[@]}" compose up -d --build

echo "  Esperando a que el panel responda por HTTPS…"
code=000
for _ in $(seq 1 60); do
    code="$(curl -sk --resolve "$host:443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$host/" || true)"
    [ "$code" = "200" ] && break
    sleep 2
done
if [ "$code" != "200" ]; then
    warn "El panel no respondió a tiempo (código $code). Estado y últimas líneas de los registros:"
    "${DOCKER[@]}" compose ps
    "${DOCKER[@]}" compose logs --tail=40
    fail "Revisa los mensajes de arriba (los errores de configuración aparecen con ❌)."
fi
ok "Panel en línea"

cat <<EOF

$(bold "✅ NetAgent está funcionando")

  Panel:    https://$host
  Usuario:  el que configuraste en .env (ADMIN_USER)

  Siguientes pasos:
  1. Abre el panel. El navegador avisará del certificado (lo emite una CA local de Caddy).
     Para confiar en ella, copia la CA a tu PC:
       ${DOCKER[*]} compose cp caddy:/data/caddy/pki/authorities/local/root.crt ./netagent-ca.crt
     e instálala como "Entidad de certificación raíz de confianza" (ver README).
  2. En el primer inicio de sesión configura el segundo factor con la app de tu teléfono.
  3. RESPALDA secrets/netagent.key en otro lugar (no junto a data/). Sin ella no se pueden
     descifrar las contraseñas de los equipos.
  4. En tus routers Cisco, configura 'archive' para habilitar la reversión automática de cambios.

  Comandos útiles:
    ${DOCKER[*]} compose ps              # estado
    ${DOCKER[*]} compose logs -f         # registros
    git pull && ${DOCKER[*]} compose up -d --build   # actualizar
EOF
