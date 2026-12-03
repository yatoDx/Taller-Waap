# Imagen del agente RASP (Fase 4) usada por el pipeline DevSecOps (Fase 5)
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    RASP_HOST=0.0.0.0

WORKDIR /app

# Parchea los paquetes del sistema de la imagen base: Trivy (Fase 5) falla
# con CVE HIGH/CRITICAL que ya tienen versión corregida en Debian.
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && useradd --create-home --uid 10001 rasp \
    && mkdir -p /app/logs \
    && chown -R rasp:rasp /app

COPY --chown=rasp:rasp rasp_agent.py .

USER rasp
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=3s --retries=3 \
  CMD python -c "import urllib.request,sys; urllib.request.urlopen('http://127.0.0.1:5000/health', timeout=2)" || exit 1

CMD ["python", "rasp_agent.py"]
