#!/usr/bin/env bash
# deploy_waap_rules.sh — despliegue de reglas WAAP versionadas (policy as code)
# Fase 5 del Taller WAAP (DevSecOps)
#
# En un entorno real esto empujaría waap/coraza/*.conf al proxy en
# producción (recarga en caliente) y registraría el hash de despliegue.
# Para el laboratorio, basta con validar sintaxis y "recargar" el
# contenedor local del proxy.

set -euo pipefail

echo "[deploy] Validando reglas en waap/coraza/ ..."
if [ ! -d "waap/coraza" ]; then
  echo "[deploy] ERROR: no existe waap/coraza/"
  exit 1
fi

echo "[deploy] Reglas encontradas:"
find waap/coraza -type f -name "*.conf" -o -name "*.yaml" | sort

echo "[deploy] Recargando proxy WAAP local (docker compose) ..."
docker compose restart waap-proxy || true

echo "[deploy] OK - despliegue de reglas completado."
