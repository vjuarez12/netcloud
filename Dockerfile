# Imagen base fijada por digest (multi-arquitectura): la misma imagen exacta en cada construcción.
# Dependabot propone actualizaciones del digest cuando sale una versión nueva (ver .github/dependabot.yml).
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64

# Herramientas de red que usa el agente (ping, traceroute, arp, ip).
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping traceroute net-tools iproute2 \
    && apt-get upgrade -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/netagent
COPY requirements.txt .
# --require-hashes: cada paquete debe coincidir con el hash fijado en requirements.txt
# (protege contra paquetes alterados en PyPI o en el camino).
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
# pip ya no hace falta en ejecución: se quita para reducir la superficie de ataque.
RUN python -m pip uninstall -y pip setuptools wheel || true

COPY app ./app

# Usuario sin privilegios; los datos (inventario cifrado, auditoría) viven en /data.
RUN useradd --create-home --uid 1000 netagent && mkdir /data && chown netagent:netagent /data
USER netagent
ENV DATA_DIR=/data PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 HOME=/home/netagent
VOLUME ["/data"]

EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/static/style.css')"
# El puerto 8080 solo es accesible desde la red interna de Docker (Caddy), así que se confía en
# X-Forwarded-For para conocer la IP real del cliente (bloqueo de intentos de login por IP).
CMD ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*"]
