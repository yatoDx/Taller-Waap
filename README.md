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

Evidencia a guardar: captura de `docker compose ps` con ambos
contenedores `Up`, y acceso a `http://localhost:8080` mostrando Juice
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
> a `MODSEC_AUDIT_LOG` en `docker-compose.yml`. Si cambias esa variable,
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

El workflow ya está en `pipeline/.github/workflows/devsecops.yml`
(cópialo a `.github/workflows/` en la raíz si vas a usar GitHub
Actions real, o ejecuta cada paso localmente para probarlo sin subir
nada a GitHub):

```bash
pip install semgrep pip-audit --break-system-packages
semgrep --config=p/owasp-top-ten app/ --error
pip-audit -r app/requirements.txt
docker build -t taller-waap/app:local ./app
```

Ejercicio pedido: **inyecta deliberadamente una vulnerabilidad** (por
ejemplo, cambia `requirements.txt` a una versión vieja de Flask con CVE
conocido, o concatena una consulta SQL sin parametrizar en otro
endpoint) y confirma en qué paso el pipeline la detiene. Luego revierte
y confirma que vuelve a pasar en verde.

---

## Fase 6 — Pruebas de efectividad y evasión

Usa `sqlmap` y OWASP ZAP contra los endpoints de la Fase 1, con y sin
cada capa activa (reglas solas, reglas+IA/ML, todo+RASP). Llena la
matriz de resultados del taller (Sí/No por técnica y por capa). Esta es
la evidencia central del informe — no hay atajo de código para esto,
es trabajo experimental.

---

## Fase 7 — Observabilidad y métricas

A partir de la matriz de la Fase 6, calcula manualmente (o con un
script corto en pandas) tasa de verdaderos positivos, falsos positivos
y falsos negativos por capa, y un MTTD simulado comparando timestamp
del ataque vs. timestamp del log de alerta.

---

## Estructura del repositorio

```
taller-waap/
├── app/
│   ├── rasp_agent.py
│   └── requirements.txt
├── waap/
│   ├── coraza/            # reglas OWASP CRS (agrega tus .conf aquí)
│   └── ml/
│       ├── extract_features.py
│       ├── train_model.py
│       └── score_request.py
├── pipeline/.github/workflows/devsecops.yml
├── scripts/deploy_waap_rules.sh
├── logs/
├── docker-compose.yml
└── README.md
```

## Nota ética

Todo lo anterior se ejecuta **solo contra Juice Shop en tu propio
entorno aislado**. No apuntes sqlmap, ZAP ni los payloads de evasión a
ningún sistema que no sea tuyo o del laboratorio.
