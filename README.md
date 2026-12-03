# Taller WAAP · IA/ML · RASP · DevSecOps — Guía paso a paso

Universidad Distrital FJDC — Mecanismos de Seguridad Informática — Prof. Octavio Salcedo Parra
Entrega: 24 de septiembre de 2026

Este repo ya trae el esqueleto funcional de las 7 fases. Tu trabajo es
**ejecutarlo, generar tráfico real, ajustar parámetros y documentar
evidencia** — no partes de cero en el código, pero sí en los resultados.

---

## Fase 0 — Preparación del entorno

```bash
cd taller-waap
docker compose up -d
docker compose ps
```

Evidencia a guardar: captura de `docker compose ps` con `juice-shop` y
`waap-proxy` en `Up` (`logs-permisos` aparece como terminado: solo
ajusta permisos de `logs/` al arrancar; se ve con `docker compose ps -a`), y acceso a `http://localhost:8080` mostrando Juice
Shop a través del proxy WAAP.

---

## Fase 1 — Aplicación objetivo vulnerable

1. Entra a `http://localhost:8080` y explora el **Score Board** de Juice
   Shop (normalmente en `/#/score-board`).
2. Elige **al menos 5 vulnerabilidades** de categorías distintas del
   OWASP Top 10 (ej. SQLi en login, XSS reflejado en búsqueda, IDOR en
   pedidos, control de acceso roto, path traversal).
3. Arma una tabla: vulnerabilidad → categoría OWASP → endpoint exacto.

Esta tabla es literalmente el "Entregable de la Fase 1" — no necesitas
más código para esta fase, es documentación + exploración.

---

## Fase 2 — Motor de reglas (WAF/WAAP)

**Linux / macOS (bash):**

```bash
# Prueba de detección básica (debería bloquear -> 403)
# -G + --data-urlencode codifica el payload; con espacios literales en la
# URL curl la rechaza ("URL rejected: Malformed input to a URL function")
curl -i -G "http://localhost:8080/rest/products/search" --data-urlencode "q=' OR '1'='1"

# Prueba de evasión con codificación de caracteres
curl -i "http://localhost:8080/rest/products/search?q=%27%20OR%20%271%27%3D%271"

# Revisar el log de auditoría
tail -f logs/modsec_audit.log
```

**Windows (PowerShell):** en PowerShell `curl` es un alias de
`Invoke-WebRequest`, así que hay que usar `curl.exe`; y `tail` no existe,
se usa `Get-Content -Wait`.

```powershell
# Prueba de detección básica (debería bloquear -> 403)
curl.exe -i -G "http://localhost:8080/rest/products/search" --data-urlencode "q=' OR '1'='1"

# Prueba de evasión con codificación de caracteres
curl.exe -i "http://localhost:8080/rest/products/search?q=%27%20OR%20%271%27%3D%271"

# Revisar el log de auditoría
Get-Content logs/modsec_audit.log -Wait -Tail 20
```

> El audit log se escribe en `logs/modsec_audit.log` (formato JSON) gracias
> a `MODSEC_AUDIT_LOG` en `docker-compose.yml`. El servicio `logs-permisos`
> da permisos de escritura a `logs/`, porque el proxy corre como usuario sin
> privilegios y sin eso no puede crear el archivo. Si cambias esa variable,
> recrea el contenedor con `docker compose up -d --force-recreate waap-proxy`.
> El archivo aparece después de la primera petición que dispare una regla.
> Alternativa sin archivo: `docker logs -f waap-proxy`.

Guarda: la respuesta HTTP de ambos `curl` (status code) y el fragmento
del log donde el CRS registra (o no) la alerta. Si ambas pasan sin
bloqueo, sube `BLOCKING_PARANOIA` en `docker-compose.yml` (PL1→PL2), recrea
el proxy con `docker compose up -d --force-recreate waap-proxy` y repite.

---

## Fase 3 — Módulo de IA/ML

1. **Recolecta tráfico normal** navegando manualmente Juice Shop 15–20
   min (búsquedas, login, catálogo). Guarda cada petición en
   `logs/access_raw.csv` con columnas `url,body,method,timestamp,ip`.
   (Puedes generar este CSV con un proxy simple, con las devtools del
   navegador exportando el HAR y convirtiéndolo, o con un script que
   loguee tus propias peticiones curl/Selenium.)

   El repo trae `scripts/generate_traffic.py`, que simula esa navegación
   (búsquedas, catálogo, reseñas, logins fallidos) a través del proxy
   WAAP con pausas aleatorias, y escribe el CSV con las columnas
   correctas. Solo usa la librería estándar de Python:
   ```bash
   # con docker compose arriba; ~300 peticiones, unos 9 minutos
   python scripts/generate_traffic.py
   # más corto / más largo
   python scripts/generate_traffic.py --peticiones 150
   ```
   Si alguna petición normal recibe `403`, el script lo avisa: son
   **falsos positivos del CRS** y sirven como evidencia para el informe.

2. Extrae características:
   ```bash
   pip install pandas scikit-learn joblib --break-system-packages
   python waap/ml/extract_features.py logs/access_raw.csv logs/features_normal_traffic.csv
   ```

3. Entrena el modelo:
   ```bash
   python waap/ml/train_model.py
   ```

4. Prueba el scoring contra el payload de evasión de la Fase 2:
   ```bash
   python waap/ml/score_request.py
   ```
   Anota el `score` obtenido para el caso normal vs. el caso de evasión.

5. Ajusta `ANOMALY_THRESHOLD` en `score_request.py` y vuelve a correr con
   al menos **dos configuraciones distintas**, documentando el efecto en
   falsos positivos/negativos.

Entregable: `model.pkl` + matriz con 10 peticiones (5 normales, 5
ataque/evasión) y su score.

### Windows: correr la Fase 3 dentro de Docker

En Windows 11, **Smart App Control** (o una política WDAC) puede bloquear
las DLL de pandas/numpy/scikit-learn con el error
`ImportError: DLL load failed ... Una directiva de Control de aplicaciones
bloqueó este archivo`. Reinstalar no lo arregla, y desactivar Smart App
Control es irreversible sin reinstalar Windows. La salida es correr los
scripts en un contenedor Linux (también evita problemas con Python 3.14,
para el que no todas las librerías tienen binarios aún).

Desde la raíz del repo, en PowerShell:

```powershell
docker run -it --rm -v "${PWD}:/work" -w /work python:3.12-slim bash
```

Ya dentro del contenedor:

```bash
pip install pandas scikit-learn joblib
python waap/ml/extract_features.py logs/access_raw.csv logs/features_normal_traffic.csv
python waap/ml/train_model.py
python waap/ml/score_request.py
exit
```

La carpeta del proyecto está montada en `/work`, así que
`logs/features_normal_traffic.csv` y `waap/ml/model.pkl` quedan en tu
disco de Windows. Por el `--rm`, cada vez que abras el contenedor hay que
repetir el `pip install`.

---

## Fase 4 — Agente RASP

Ejecuta siempre desde la **raíz del repo** (el agente escribe en
`logs/rasp.log` con ruta relativa).

**Linux / macOS:**

```bash
pip install -r app/requirements.txt --break-system-packages
python app/rasp_agent.py
```

**Windows (PowerShell):**

```powershell
pip install -r app/requirements.txt
python app/rasp_agent.py
```

Si Windows bloquea alguna DLL (mismo error que en la Fase 3), córrelo en
Docker publicando el puerto 5000:

```powershell
docker run -it --rm -p 5000:5000 -e RASP_HOST=0.0.0.0 -v "${PWD}:/work" -w /work python:3.12-slim sh -c "pip install -r app/requirements.txt && python app/rasp_agent.py"
```

Deja esa terminal abierta (el agente queda escuchando en
`http://localhost:5000`) y abre **otra** para las pruebas.

**Pruebas — Linux / macOS:**

```bash
# Caso benigno (debería dar 200)
curl -i -X POST http://localhost:5000/login -d "username=admin&password=x"

# Inyección directa al backend, sin pasar por el WAAP (debería dar 403)
curl -i -X POST http://localhost:5000/login -d "username=' OR 1=1--&password=x"

# Ver el log del RASP
tail -f logs/rasp.log
```

**Pruebas — Windows (PowerShell):**

```powershell
# Caso benigno (debería dar 200)
curl.exe -i -X POST http://localhost:5000/login -d "username=admin&password=x"

# Inyección directa al backend, sin pasar por el WAAP (debería dar 403)
curl.exe -i -X POST http://localhost:5000/login -d "username=' OR 1=1--&password=x"

# Ver el log del RASP
Get-Content logs/rasp.log -Wait -Tail 20
```

En `logs/rasp.log` verás `Consulta permitida en X ms` para el caso
benigno y `RASP: consulta SQL bloqueada en tiempo de ejecucion` para la
inyección.

Para el caso de **payload fragmentado**, modifica `build_login_query`
temporalmente para simular la concatenación de dos parámetros separados
que individualmente no disparan el CRS, y demuestra que el RASP sí los
detecta al ver la consulta ya ensamblada.

### Latencia con / sin RASP

Comenta el decorador `@rasp_guard_query` en `app/rasp_agent.py`,
reinicia el agente y corre 20 peticiones cronometradas; luego
descoméntalo, reinicia y repite. Compara los promedios.

**Linux / macOS:**

```bash
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "%{time_total}\n" -X POST http://localhost:5000/login -d "username=admin&password=x"
done | awk '{s+=$1} END {printf "Promedio: %.2f ms\n", s/NR*1000}'
```

**Windows (PowerShell):**

```powershell
$t = 1..20 | ForEach-Object {
  [double](curl.exe -s -o NUL -w "%{time_total}" -X POST http://localhost:5000/login -d "username=admin&password=x")
}
"Promedio: {0:N2} ms" -f (($t | Measure-Object -Average).Average * 1000)
```

El tiempo que mide la propia consulta (sin red) también queda en
`logs/rasp.log` en cada `Consulta permitida en X ms`.

---

## Fase 5 — Pipeline DevSecOps

El workflow está en `.github/workflows/devsecops.yml` y **corre solo en
GitHub Actions en cada push** (pestaña *Actions* del repo). Pasos, en
orden: Semgrep (SAST) → pip-audit (SCA) → build de `app/Dockerfile` →
Trivy (imagen) → Checkov (IaC) → levanta el laboratorio → OWASP ZAP
baseline (DAST) → despliegue de reglas WAAP. Si un paso falla, los
siguientes no se ejecutan.

Para correr cada paso **en tu equipo**, desde la raíz del repo. Todos los
escáneres van en Docker para no depender de lo que esté instalado en
Windows. Los comandos funcionan igual en PowerShell y en bash, salvo
donde se indica:

```powershell
# 1. SAST — Semgrep (reglas OWASP Top 10)
docker run --rm -v "${PWD}:/src" semgrep/semgrep semgrep scan --config=p/owasp-top-ten app/ --error

# 2. SCA — dependencias con CVE conocidos
pip install pip-audit
python -m pip_audit -r app/requirements.txt

# 3. Build de la imagen del agente RASP
docker build -t taller-waap/app:local ./app

# 4. Escaneo de la imagen — Trivy (falla con HIGH/CRITICAL que tengan parche)
docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:latest image --severity CRITICAL,HIGH --ignore-unfixed --exit-code 1 taller-waap/app:local

# 5. IaC — Checkov (Dockerfile y workflow)
docker run --rm -v "${PWD}:/tf" bridgecrew/checkov -d /tf --quiet --compact

# 6. DAST — OWASP ZAP baseline contra el WAAP (deja el reporte en logs/)
docker run --rm -v "${PWD}/logs:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:8080 -r zap_baseline.html -I
```

En Linux, ZAP no resuelve `host.docker.internal`: agrega
`--add-host=host.docker.internal:host-gateway` al `docker run`.

**7. Despliegue de reglas WAAP (policy as code).** Las reglas propias
están en `waap/coraza/REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf`
(incluye un parche virtual, id `10001`, que bloquea backups en `/ftp`) y
se montan en el proxy desde `docker-compose.yml`. El script valida que
cada `SecRule` tenga un id único, recarga el proxy y comprueba que la
regla bloquee:

```bash
# Linux / macOS
bash scripts/deploy_waap_rules.sh
```

```powershell
# Windows: usa el bash de Git for Windows (no el de WSL)
& "C:\Program Files\Git\bin\bash.exe" scripts/deploy_waap_rules.sh
```

La primera vez que bajes estos cambios, recrea el proxy para que monte el
archivo de reglas: `docker compose up -d --force-recreate waap-proxy`.

### Ejercicio: romper el pipeline a propósito

Con el repo actual, todos los pasos pasan en verde. Para demostrar que
el pipeline detiene un cambio inseguro, prueba **una** de estas
opciones, haz push, mira en qué paso falla en *Actions* y luego revierte:

| Cambio | Paso que falla |
|---|---|
| `app/requirements.txt` → `flask==2.2.2` | SCA (pip-audit: PYSEC-2023-62, CVE-2026-27205) |
| Endpoint con SQL concatenado (abajo) en `app/rasp_agent.py` | SAST (Semgrep: `formatted-sql-query`, `tainted-sql-string`) |
| `app.run(host="0.0.0.0", ...)` en `rasp_agent.py` | SAST (Semgrep: `avoid_app_run_with_bad_host`) |
| Quitar `USER rasp` del `app/Dockerfile` | IaC (Checkov: CKV_DOCKER_3) |

Endpoint vulnerable de ejemplo (pégalo antes del `if __name__ == ...`):

```python
import sqlite3

@app.route("/producto")
def producto():
    conn = sqlite3.connect("tienda.db")
    nombre = request.args.get("nombre", "")
    rows = conn.execute(f"SELECT * FROM productos WHERE nombre = '{nombre}'").fetchall()
    return {"rows": rows}
```

Revertir: `git revert HEAD` y push; el pipeline debe volver a verde.

---

## Fase 6 — Pruebas de efectividad y evasión

### 6.1 Matriz por capa (script)

`scripts/fase6_matriz.py` envía 10 peticiones normales y 12 de ataque
(SQLi, XSS, path traversal y variantes de evasión: comentarios inline,
doble codificación, payload fragmentado, null byte) y anota si cada capa
las detecta: **directo** (sin WAAP, referencia), **CRS**, **IA/ML**,
**RASP**, **reglas+ML** y **todo**. El resultado queda en
`logs/matriz_fase6.csv`.

Antes de correrlo:
1. `docker compose up -d` (Juice Shop en `:3000` y WAAP en `:8080`).
2. Modelo entrenado en la Fase 3 (`waap/ml/model.pkl`).
3. En **otra terminal**, el agente RASP: `python app/rasp_agent.py`.

```bash
python scripts/fase6_matriz.py
# Compara dos umbrales de la capa ML (punto 5 de la Fase 3)
python scripts/fase6_matriz.py --umbral -0.05
python scripts/fase6_matriz.py --umbral 0.05
# Si te falta una capa
python scripts/fase6_matriz.py --sin-ml
python scripts/fase6_matriz.py --sin-rasp
```

Si Windows bloquea pandas (error de la Fase 3), córrelo en Docker. En ese
caso arranca el RASP con `$env:RASP_HOST="0.0.0.0"; python app/rasp_agent.py`
para que el contenedor lo alcance:

```powershell
docker run --rm -v "${PWD}:/work" -w /work python:3.12-slim sh -c "pip install -q pandas scikit-learn joblib && python scripts/fase6_matriz.py --waap http://host.docker.internal:8080 --directo http://host.docker.internal:3000 --rasp http://host.docker.internal:5000"
```

Notas para el informe:
- En la columna CRS cuenta como bloqueo un `403` o un `400` con la página
  de error de nginx. El `400` aparece cuando nginx rechaza la ruta al
  normalizarla (p. ej. `..%2F` en A10), antes de que el CRS la evalúe.
- El RASP de la Fase 4 solo protege la construcción de consultas SQL, así
  que en XSS y traversal siempre aparece como "No".
- Cada petición lleva la cabecera `X-Taller-Id` (N01…A12), y con ella se
  encuentra el caso en `logs/modsec_audit.log`.

### 6.2 sqlmap (con y sin WAAP)

```bash
pip install sqlmap

# Sin WAAP (directo a Juice Shop): debería encontrar la inyección
python -m sqlmap.sqlmap -u "http://localhost:3000/rest/products/search?q=test" -p q --dbms sqlite --level 3 --risk 2 --batch --random-agent

# Con WAAP (CRS): mismo ataque a través del proxy
python -m sqlmap.sqlmap -u "http://localhost:8080/rest/products/search?q=test" -p q --dbms sqlite --level 3 --risk 2 --batch --random-agent

# Con WAAP + técnicas de evasión (tamper scripts)
python -m sqlmap.sqlmap -u "http://localhost:8080/rest/products/search?q=test" -p q --dbms sqlite --level 3 --risk 2 --batch --random-agent --tamper=space2comment,charencode,between
```

`--random-agent` es necesario porque el CRS bloquea de entrada el
User-Agent `sqlmap` (regla 913100). Con `--flush-session` repites un
escaneo desde cero. Anota para cada corrida si sqlmap encontró el
parámetro inyectable y cuántos `403` reportó.

### 6.3 OWASP ZAP (con y sin WAAP)

```powershell
# Sin WAAP
docker run --rm -v "${PWD}/logs:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:3000 -r zap_directo.html -I

# Con WAAP
docker run --rm -v "${PWD}/logs:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://host.docker.internal:8080 -r zap_waap.html -I

# Escaneo activo (ataca de verdad, ~10-20 min), limitado a 10 min
docker run --rm -v "${PWD}/logs:/zap/wrk:rw" -t ghcr.io/zaproxy/zaproxy:stable zap-full-scan.py -t http://host.docker.internal:8080 -m 10 -r zap_full_waap.html -I
```

Los reportes HTML quedan en `logs/`. Compara las alertas de cada uno.

---

## Fase 7 — Observabilidad y métricas

```bash
python scripts/fase7_metricas.py
```

Lee `logs/matriz_fase6.csv` y calcula por capa **VP, FN, FP, VN, TPR,
FPR, FNR** y un **MTTD simulado**:
- **CRS:** diferencia entre el envío del ataque y su entrada en
  `logs/modsec_audit.log`, cruzada por `X-Taller-Id`. El audit log tiene
  resolución de 1 s. Si no existe, usa la latencia de la respuesta 403.
- **RASP:** diferencia con el registro en `logs/rasp.log`.

También lista qué reglas del CRS dispararon en cada caso. El resultado
queda en `logs/metricas_fase7.csv`, listo para pegar en el informe. Solo
usa la librería estándar, así que corre en Windows sin problemas.

---

## Estructura del repositorio

```
taller-waap/
├── .github/workflows/devsecops.yml   # pipeline DevSecOps (Fase 5)
├── app/
│   ├── Dockerfile                    # imagen del agente RASP
│   ├── rasp_agent.py                 # Fase 4
│   └── requirements.txt
├── waap/
│   ├── coraza/                       # reglas propias SecLang (Fase 5)
│   └── ml/                           # Fase 3
│       ├── extract_features.py
│       ├── train_model.py
│       └── score_request.py
├── scripts/
│   ├── generate_traffic.py           # tráfico normal (Fase 3)
│   ├── deploy_waap_rules.sh          # despliegue de reglas (Fase 5)
│   ├── fase6_matriz.py               # matriz de efectividad (Fase 6)
│   └── fase7_metricas.py             # métricas y MTTD (Fase 7)
├── logs/                             # salidas (ignoradas por git)
├── docker-compose.yml
└── README.md
```

## Nota ética

Todo lo anterior se ejecuta **solo contra Juice Shop en tu propio
entorno aislado**. No apuntes sqlmap, ZAP ni los payloads de evasión a
ningún sistema que no sea tuyo o del laboratorio.
