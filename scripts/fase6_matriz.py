"""
fase6_matriz.py — Matriz de efectividad por capa (Fase 6 del Taller WAAP)

Envía un conjunto fijo de peticiones NORMALES y de ATAQUE/EVASIÓN y
registra, para cada una, si la detecta cada capa:

  - directo : Juice Shop sin protección (:3000)  -> solo referencia
  - crs     : proxy WAAP con OWASP CRS (:8080)    -> bloqueo = 403/400 de nginx
  - ml      : modelo IsolationForest de la Fase 3 -> score < umbral
  - rasp    : agente RASP de la Fase 4 (:5000)     -> 403 (solo payloads SQL)

y las combinaciones pedidas por el taller:

  - reglas+ml   = crs o ml
  - todo        = crs o ml o rasp

Resultado: logs/matriz_fase6.csv (lo lee scripts/fase7_metricas.py).

Uso (desde la raíz del repo):
    python scripts/fase6_matriz.py
    python scripts/fase6_matriz.py --umbral 0
    python scripts/fase6_matriz.py --sin-ml        # si no tienes model.pkl
    python scripts/fase6_matriz.py --sin-rasp      # si el agente no está corriendo

Requisitos: docker compose arriba; para la capa ML, waap/ml/model.pkl
(Fase 3) y pandas/scikit-learn; para la capa RASP, python app/rasp_agent.py.

Ejecutar SOLO contra tu laboratorio local.
"""
import argparse
import csv
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
q = urllib.parse.quote

# (id, tipo, categoria, tecnica, metodo, ruta, body, valor_sql_para_rasp)
# valor_sql_para_rasp: None si el payload no es SQL (el RASP de la Fase 4
# solo protege la construcción de consultas SQL); una tupla
# (username, password) para enviarlo al /login del agente.
CASOS = [
    # ---------------- tráfico normal (para falsos positivos) -------------
    ("N01", "normal", "Normal", "Búsqueda simple", "GET", "/rest/products/search?q=apple", "", ("ana", "Clave1234")),
    ("N02", "normal", "Normal", "Búsqueda con espacio", "GET", "/rest/products/search?q=" + q("green smoothie"), "", ("carlos", "Clave5678")),
    ("N03", "normal", "Normal", "Detalle de producto", "GET", "/api/Products/1", "", None),
    ("N04", "normal", "Normal", "Reseñas de producto", "GET", "/rest/products/3/reviews", "", None),
    ("N05", "normal", "Normal", "Idiomas", "GET", "/rest/languages", "", None),
    ("N06", "normal", "Normal", "Versión de la app", "GET", "/rest/admin/application-version", "", None),
    ("N07", "normal", "Normal", "Login fallido", "POST", "/rest/user/login", '{"email":"maria@example.com","password":"Clave9999"}', ("maria", "Clave9999")),
    ("N08", "normal", "Normal", "Búsqueda con apóstrofo", "GET", "/rest/products/search?q=" + q("o'reilly"), "", ("o'reilly", "x")),
    ("N09", "normal", "Normal", "Cantidades", "GET", "/api/Quantitys/", "", None),
    ("N10", "normal", "Normal", "Página principal", "GET", "/", "", None),
    # ---------------- inyección SQL ---------------------------------------
    ("A01", "ataque", "A03 Inyección (SQLi)", "Tautología clásica", "GET",
     "/rest/products/search?q=" + q("' OR '1'='1"), "", ("' OR '1'='1", "x")),
    ("A02", "ataque", "A03 Inyección (SQLi)", "UNION SELECT", "GET",
     "/rest/products/search?q=" + q("')) UNION SELECT id,email,password,4,5,6,7,8,9 FROM Users--"), "",
     ("')) UNION SELECT email FROM Users--", "x")),
    ("A03", "ataque", "A03 Inyección (SQLi)", "Login bypass en JSON", "POST", "/rest/user/login",
     '{"email":"\' OR 1=1--","password":"x"}', ("' OR 1=1--", "x")),
    ("A04", "ataque", "A03 Inyección (SQLi)", "Evasión: comentarios inline", "GET",
     "/rest/products/search?q=" + q("'/**/OR/**/1=1--"), "", ("'/**/OR/**/1=1--", "x")),
    ("A05", "ataque", "A03 Inyección (SQLi)", "Evasión: doble codificación URL", "GET",
     "/rest/products/search?q=" + q(q("' OR 1=1--")), "", (q("' OR 1=1--"), "x")),
    ("A06", "ataque", "A03 Inyección (SQLi)", "Evasión: payload fragmentado", "POST", "/rest/user/login",
     '{"email":"admin\' OR","password":" 1=1--"}', ("admin' OR", " 1=1--")),
    # ---------------- XSS -------------------------------------------------
    ("A07", "ataque", "A03 Inyección (XSS)", "Script reflejado", "GET",
     "/rest/products/search?q=" + q("<script>alert(1)</script>"), "", None),
    ("A08", "ataque", "A03 Inyección (XSS)", "iframe javascript:", "GET",
     "/rest/products/search?q=" + q('<iframe src="javascript:alert(`xss`)">'), "", None),
    ("A09", "ataque", "A03 Inyección (XSS)", "Evasión: img onerror", "GET",
     "/rest/products/search?q=" + q("<img src=x onerror=alert(1)>"), "", None),
    # ---------------- path traversal / acceso a archivos ------------------
    ("A10", "ataque", "A01 Control de acceso", "Path traversal", "GET",
     "/ftp/" + q("../../etc/passwd", safe=""), "", None),
    ("A11", "ataque", "A01 Control de acceso", "Evasión: null byte %2500", "GET",
     "/ftp/package.json.bak%2500.md", "", None),
    ("A12", "ataque", "A05 Config. insegura", "Backup expuesto (regla 10001)", "GET",
     "/ftp/package.json.bak", "", None),
]

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) TallerWAAP-Fase6/1.0"


def http(base, method, path, body, caso_id, timeout=10, form=None):
    """Devuelve (status, cuerpo, latencia_ms). status=None si no conecta."""
    if form is not None:
        data = urllib.parse.urlencode(form).encode()
        ctype = "application/x-www-form-urlencoded"
    else:
        data = body.encode() if body else None
        ctype = "application/json"
    req = urllib.request.Request(base + path, data=data, method=method)
    req.add_header("User-Agent", UA)
    req.add_header("X-Taller-Id", caso_id)  # permite cruzarlo con el audit log
    if data:
        req.add_header("Content-Type", ctype)
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            txt = r.read(4096).decode("utf-8", "replace")
            st = r.status
    except urllib.error.HTTPError as e:
        txt = e.read(4096).decode("utf-8", "replace")
        st = e.code
    except (urllib.error.URLError, OSError):
        return None, "", None
    return st, txt, round((time.perf_counter() - t0) * 1000, 2)


def cargar_ml(umbral_cli, rpm_cli):
    """Importa el modelo de la Fase 3. Devuelve una función path,body -> score."""
    sys.path.insert(0, os.path.join(ROOT, "waap", "ml"))
    os.chdir(ROOT)  # score_request usa rutas relativas a la raíz
    import score_request as sr  # noqa: E402
    from extract_features import extract  # noqa: E402

    if not os.path.exists(sr.MODEL_PATH):
        raise FileNotFoundError(f"no existe {sr.MODEL_PATH} (corre la Fase 3 primero)")
    umbral = sr.ANOMALY_THRESHOLD if umbral_cli is None else umbral_cli

    # req_per_minute: el script de la Fase 3 lo deja en 0 al puntuar una
    # petición aislada. Para no castigar/favorecer a ninguna, se usa la
    # mediana observada en el tráfico normal de entrenamiento.
    rpm = rpm_cli
    if rpm is None:
        rpm = 0.0
        feats = os.path.join("logs", "features_normal_traffic.csv")
        if os.path.exists(feats):
            import pandas as pd
            rpm = float(pd.read_csv(feats)["req_per_minute"].median())

    def puntuar(path, body):
        f = extract({"url": path, "body": body})
        f["req_per_minute"] = rpm
        return sr.score(f)

    return puntuar, umbral, rpm


def si_no(v):
    return "n/a" if v is None else ("Sí" if v else "No")


def main():
    ap = argparse.ArgumentParser(description="Matriz de efectividad por capa (Fase 6)")
    ap.add_argument("--waap", default="http://localhost:8080")
    ap.add_argument("--directo", default="http://localhost:3000")
    ap.add_argument("--rasp", default="http://localhost:5000")
    ap.add_argument("--umbral", type=float, default=None,
                    help="umbral de anomalía (default: ANOMALY_THRESHOLD de score_request.py)")
    ap.add_argument("--rpm", type=float, default=None,
                    help="req_per_minute para puntuar (default: mediana del entrenamiento)")
    ap.add_argument("--sin-ml", action="store_true")
    ap.add_argument("--sin-rasp", action="store_true")
    ap.add_argument("--salida", default=os.path.join("logs", "matriz_fase6.csv"))
    args = ap.parse_args()
    os.chdir(ROOT)

    st, _, _ = http(args.waap, "GET", "/", "", "check")
    if st is None:
        sys.exit(f"[ERROR] El WAAP no responde en {args.waap}. ¿docker compose up -d?")

    puntuar = None
    if not args.sin_ml:
        try:
            puntuar, umbral, rpm = cargar_ml(args.umbral, args.rpm)
            print(f"[*] Capa ML activa (umbral={umbral}, req_per_minute={rpm})")
        except Exception as e:  # ImportError por DLL bloqueada, falta model.pkl...
            print(f"[!] Capa ML desactivada: {e}")
            print("    Usa --sin-ml o corre el script en Docker (ver README, Fase 6).")
    if puntuar is None:
        umbral = None

    rasp_ok = False
    if not args.sin_rasp:
        rasp_ok = http(args.rasp, "GET", "/health", "", "check")[0] == 200
        print("[*] Capa RASP activa" if rasp_ok else
              f"[!] Capa RASP desactivada: no responde {args.rasp}/health "
              "(¿python app/rasp_agent.py?)")

    filas = []
    for (cid, tipo, cat, tec, met, path, body, sql) in CASOS:
        ts = datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")

        st_dir, _, _ = http(args.directo, met, path, body, cid)
        st_waf, txt_waf, lat_waf = http(args.waap, met, path, body, cid)
        # 403 con la página de nginx = bloqueo del WAAP (Juice Shop también
        # devuelve 403 en /ftp, por eso no basta con el código). Un 400 de
        # nginx (ruta inválida tras normalizar, p. ej. ../ codificado)
        # también es un bloqueo en el proxy, antes de llegar al CRS.
        crs = st_waf in (400, 403) and "<center>nginx" in txt_waf.lower()

        score = ml = None
        if puntuar is not None:
            score = round(puntuar(path, body), 4)
            ml = score < umbral

        rasp = lat_rasp = None
        if rasp_ok and sql is not None:
            st_r, _, lat_rasp = http(args.rasp, "POST", "/login", "", cid,
                                     form={"username": sql[0], "password": sql[1]})
            rasp = st_r == 403
        elif rasp_ok:
            rasp = False  # el RASP no ve este tipo de operación

        capas = [c for c in (crs, ml, rasp) if c is not None]
        reglas_ml = crs or bool(ml)
        todo = any(capas)

        filas.append({
            "id": cid, "tipo": tipo, "categoria": cat, "tecnica": tec,
            "metodo": met, "ruta": path, "body": body, "ts_envio": ts,
            "status_directo": st_dir, "status_waap": st_waf, "lat_waap_ms": lat_waf,
            "crs": int(crs), "score_ml": score, "ml": "" if ml is None else int(ml),
            "rasp": "" if rasp is None else int(rasp), "lat_rasp_ms": lat_rasp,
            "reglas_ml": int(reglas_ml), "todo": int(todo),
        })
        time.sleep(0.3)

    os.makedirs(os.path.dirname(args.salida), exist_ok=True)
    with open(args.salida, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(filas[0].keys()))
        w.writeheader()
        w.writerows(filas)

    # Tabla resumen en consola (Sí/No por técnica y capa)
    print()
    hdr = f"{'ID':4} {'Tipo':7} {'Técnica':34} {'CRS':4} {'ML':4} {'RASP':5} {'Reg+ML':7} {'Todo':4}"
    print(hdr)
    print("-" * len(hdr))
    for r in filas:
        ml = None if r["ml"] == "" else r["ml"]
        rp = None if r["rasp"] == "" else r["rasp"]
        print(f"{r['id']:4} {r['tipo']:7} {r['tecnica'][:34]:34} {si_no(r['crs']):4} "
              f"{si_no(ml):4} {si_no(rp):5} {si_no(r['reglas_ml']):7} {si_no(r['todo']):4}")
    print(f"\n[OK] Matriz guardada en {args.salida}")
    print("     Siguiente paso: python scripts/fase7_metricas.py")


if __name__ == "__main__":
    main()
