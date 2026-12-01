#!/bin/sh
# Crea la llave de cifrado del inventario FUERA de data/ (en secrets/netagent.key).
# Docker la monta como secret en /run/secrets/netagent_key. Ejecutar una sola vez, antes del primer arranque.
set -eu
cd "$(dirname "$0")/.."
KEY=secrets/netagent.key
if [ -f "$KEY" ]; then
  echo "La llave ya existe en $KEY (no se modificó)."
  exit 0
fi
mkdir -p secrets
umask 077
# Llave Fernet: 32 bytes aleatorios en base64 url-safe
python3 -c "import base64,os;print(base64.urlsafe_b64encode(os.urandom(32)).decode())" > "$KEY" 2>/dev/null \
  || head -c 32 /dev/urandom | base64 | tr '+/' '-_' > "$KEY"
chmod 600 "$KEY"
# El contenedor corre con el usuario uid 1000: debe poder leer la llave.
if [ "$(id -u)" = "0" ]; then chown 1000:1000 "$KEY"; fi
if [ "$(stat -c %u "$KEY" 2>/dev/null || echo 1000)" != "1000" ]; then
  echo "⚠ La llave no pertenece al uid 1000; el contenedor no podrá leerla. Ejecuta: sudo chown 1000:1000 $KEY"
fi
echo "✔ Llave creada en $KEY"
echo "  RESPÁLDALA por separado de data/: sin ella no se pueden descifrar las contraseñas de los equipos,"
echo "  y quien tenga ambas cosas sí puede."
