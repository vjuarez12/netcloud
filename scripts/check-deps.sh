#!/bin/sh
# Escaneo local de dependencias (lo mismo que hace la CI). Ejecútalo antes de desplegar o cada cierto tiempo.
set -eu
cd "$(dirname "$0")/.."
python3 -m pip install --quiet pip-audit
echo "== Vulnerabilidades conocidas (pip-audit) =="
python3 -m pip_audit -r requirements.txt --disable-pip --strict
if command -v docker >/dev/null 2>&1 && docker image inspect netagent:latest >/dev/null 2>&1; then
  echo "== Vulnerabilidades en la imagen (Trivy) =="
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image \
    --severity CRITICAL,HIGH --ignore-unfixed netagent:latest
fi
