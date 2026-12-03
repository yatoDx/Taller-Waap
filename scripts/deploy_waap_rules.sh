#!/usr/bin/env bash
# deploy_waap_rules.sh — despliegue de reglas WAAP versionadas (policy as code)
# Fase 5 del Taller WAAP (DevSecOps)
#
# 1. Valida las reglas propias de waap/coraza/ (que existan, que cada
#    SecRule tenga un id y que los ids no se repitan).
# 2. Recarga el proxy WAAP local (las reglas están montadas como volumen).
# 3. Hace una prueba de humo: el proxy responde y la regla 10001 bloquea.
#
# Uso (desde la raíz del repo; en Windows desde Git Bash):
#   bash scripts/deploy_waap_rules.sh
#   SKIP_RELOAD=1 bash scripts/deploy_waap_rules.sh   # solo validar (CI)

set -euo pipefail

RULES_DIR="waap/coraza"
PROXY_URL="${PROXY_URL:-http://localhost:8080}"

echo "[deploy] Validando reglas en ${RULES_DIR}/ ..."
if [ ! -d "${RULES_DIR}" ]; then
  echo "[deploy] ERROR: no existe ${RULES_DIR}/"
  exit 1
fi

mapfile -t FILES < <(find "${RULES_DIR}" -type f -name "*.conf" | sort)
if [ "${#FILES[@]}" -eq 0 ]; then
  echo "[deploy] ERROR: no hay archivos .conf en ${RULES_DIR}/"
  exit 1
fi
printf '[deploy]   %s\n' "${FILES[@]}"

# Reglas activas (sin comentarios) y sus ids
ACTIVE=$(cat "${FILES[@]}" | sed 's/\r$//' | grep -v '^[[:space:]]*#' || true)
N_RULES=$(grep -c 'SecRule' <<<"${ACTIVE}" || true)
IDS=$(grep -oE 'id:[0-9]+' <<<"${ACTIVE}" | cut -d: -f2 || true)
N_IDS=$(grep -c . <<<"${IDS}" || true)
DUPS=$(sort <<<"${IDS}" | uniq -d)

if [ "${N_RULES}" -ne "${N_IDS}" ]; then
  echo "[deploy] ERROR: hay ${N_RULES} SecRule pero ${N_IDS} ids"
  exit 1
fi
if [ -n "${DUPS}" ]; then
  echo "[deploy] ERROR: ids duplicados: ${DUPS}"
  exit 1
fi
echo "[deploy] OK: ${N_RULES} regla(s) activa(s), ids: $(tr '\n' ' ' <<<"${IDS}")"

if [ "${SKIP_RELOAD:-0}" = "1" ]; then
  echo "[deploy] SKIP_RELOAD=1 -> solo validación."
  exit 0
fi

echo "[deploy] Recargando proxy WAAP (docker compose restart waap-proxy) ..."
docker compose restart waap-proxy

echo "[deploy] Esperando a que el proxy responda en ${PROXY_URL} ..."
for _ in $(seq 1 30); do
  code=$(curl -s -o /dev/null -w '%{http_code}' "${PROXY_URL}/" || true)
  [ "${code}" = "200" ] && break
  sleep 2
done
if [ "${code}" != "200" ]; then
  echo "[deploy] ERROR: el proxy no responde (último código: ${code}). Revisa: docker logs waap-proxy"
  exit 1
fi

# Juice Shop también responde 403 a los .bak, así que se comprueba que
# la página de error sea la de nginx (bloqueo del WAAP) y no la de la app.
body=$(curl -s -w '\n%{http_code}' "${PROXY_URL}/ftp/package.json.bak" || true)
code=$(tail -n1 <<<"${body}")
if [ "${code}" = "403" ] && grep -qi '<center>nginx' <<<"${body}"; then
  echo "[deploy] OK: regla 10001 activa (/ftp/package.json.bak -> 403)"
else
  echo "[deploy] ERROR: la regla 10001 no bloqueó (/ftp/package.json.bak -> ${code}, respondió la app)"
  exit 1
fi

echo "[deploy] OK - despliegue de reglas completado."
