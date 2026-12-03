"""
fase7_metricas.py — Observabilidad y métricas (Fase 7 del Taller WAAP)

Lee la matriz de la Fase 6 (logs/matriz_fase6.csv) y calcula, por capa:

  - VP, FN, FP, VN
  - Tasa de verdaderos positivos (TPR / detección)
  - Tasa de falsos positivos (FPR)
  - Tasa de falsos negativos (FNR)
  - MTTD simulado: tiempo medio entre el envío del ataque y la alerta.
      * CRS : timestamp del audit log de ModSecurity (logs/modsec_audit.log,
              formato JSON) cruzado por la cabecera X-Taller-Id; si no hay
              audit log, se usa la latencia de la respuesta 403.
      * RASP: timestamp de logs/rasp.log; si no, latencia de la respuesta.
      * ML  : la inferencia es local, se mide el tiempo de puntuar.

Guarda logs/metricas_fase7.csv y lo imprime en consola.
Solo usa la librería estándar.

Uso (desde la raíz del repo):
    python scripts/fase7_metricas.py
"""
import argparse
import csv
import json
import os
import re
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CAPAS = [("crs", "Reglas (CRS)"), ("ml", "IA/ML"), ("rasp", "RASP"),
         ("reglas_ml", "Reglas + IA/ML"), ("todo", "Todo (CRS+ML+RASP)")]


def leer_matriz(path):
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def parse_ts(s):
    return datetime.fromisoformat(s)


def alertas_audit_log(path):
    """{X-Taller-Id: (datetime_alerta, [ruleIds])} desde el audit log JSON."""
    res = {}
    if not os.path.exists(path):
        return res
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                tx = json.loads(line).get("transaction", {})
            except json.JSONDecodeError:
                continue
            headers = {k.lower(): v for k, v in tx.get("request", {}).get("headers", {}).items()}
            cid = headers.get("x-taller-id")
            if not cid:
                continue
            try:
                # Formato ModSecurity v3: "Thu Dec  3 05:16:00 2026" (UTC en el contenedor)
                ts = datetime.strptime(" ".join(tx["time_stamp"].split()), "%a %b %d %H:%M:%S %Y")
                ts = ts.replace(tzinfo=timezone.utc)
            except (KeyError, ValueError):
                continue
            ids = [m.get("details", {}).get("ruleId") for m in tx.get("messages", [])]
            res[cid] = (ts, [i for i in ids if i])
    return res


def alertas_rasp_log(path):
    """Lista de datetimes (hora local) de bloqueos en logs/rasp.log."""
    out = []
    if not os.path.exists(path):
        return out
    pat = re.compile(r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),(\d{3}) WARNING RASP")
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = pat.match(line)
            if m:
                dt = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
                out.append(dt.replace(microsecond=int(m.group(2)) * 1000).astimezone())
    return out


def pct(a, b):
    return f"{100 * a / b:.1f}%" if b else "n/a"


def main():
    ap = argparse.ArgumentParser(description="Métricas por capa (Fase 7)")
    ap.add_argument("--matriz", default=os.path.join("logs", "matriz_fase6.csv"))
    ap.add_argument("--audit", default=os.path.join("logs", "modsec_audit.log"))
    ap.add_argument("--rasp-log", default=os.path.join("logs", "rasp.log"))
    ap.add_argument("--salida", default=os.path.join("logs", "metricas_fase7.csv"))
    args = ap.parse_args()
    os.chdir(ROOT)

    if not os.path.exists(args.matriz):
        raise SystemExit(f"[ERROR] No existe {args.matriz}. Corre primero: python scripts/fase6_matriz.py")
    filas = leer_matriz(args.matriz)
    audit = alertas_audit_log(args.audit)
    rasp_alertas = alertas_rasp_log(args.rasp_log)

    resultados = []
    for col, nombre in CAPAS:
        evaluadas = [r for r in filas if r.get(col, "") != ""]
        if not evaluadas:
            resultados.append({"capa": nombre, "evaluadas": 0})
            continue
        vp = sum(1 for r in evaluadas if r["tipo"] == "ataque" and r[col] == "1")
        fn = sum(1 for r in evaluadas if r["tipo"] == "ataque" and r[col] == "0")
        fp = sum(1 for r in evaluadas if r["tipo"] == "normal" and r[col] == "1")
        vn = sum(1 for r in evaluadas if r["tipo"] == "normal" and r[col] == "0")

        # MTTD
        tiempos, fuente = [], ""
        detectados = [r for r in evaluadas if r["tipo"] == "ataque" and r[col] == "1"]
        if col == "crs":
            for r in detectados:
                if r["id"] in audit:
                    # el audit log tiene resolución de 1 s
                    d = (audit[r["id"]][0] - parse_ts(r["ts_envio"])).total_seconds() * 1000
                    tiempos.append(max(d, 0.0))
            if tiempos:
                fuente = "audit log (resolución 1 s)"
            else:
                tiempos = [float(r["lat_waap_ms"]) for r in detectados if r["lat_waap_ms"]]
                fuente = "latencia respuesta 403"
        elif col == "rasp":
            for r in detectados:
                t0 = parse_ts(r["ts_envio"])
                posteriores = [a for a in rasp_alertas if a >= t0]
                if posteriores:
                    tiempos.append((min(posteriores) - t0).total_seconds() * 1000)
            if tiempos:
                fuente = "logs/rasp.log"
            else:
                tiempos = [float(r["lat_rasp_ms"]) for r in detectados if r["lat_rasp_ms"]]
                fuente = "latencia respuesta 403"
        elif col == "ml":
            fuente = "inferencia local (sin red)"

        mttd = f"{sum(tiempos) / len(tiempos):.1f}" if tiempos else "n/a"
        resultados.append({
            "capa": nombre, "evaluadas": len(evaluadas), "VP": vp, "FN": fn, "FP": fp, "VN": vn,
            "TPR": pct(vp, vp + fn), "FPR": pct(fp, fp + vn), "FNR": pct(fn, vp + fn),
            "MTTD_ms": mttd, "fuente_MTTD": fuente,
        })

    campos = ["capa", "evaluadas", "VP", "FN", "FP", "VN", "TPR", "FPR", "FNR", "MTTD_ms", "fuente_MTTD"]
    with open(args.salida, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=campos, restval="")
        w.writeheader()
        w.writerows(resultados)

    print(f"{'Capa':20} {'VP':>3} {'FN':>3} {'FP':>3} {'VN':>3} {'TPR':>7} {'FPR':>7} {'FNR':>7} {'MTTD ms':>9}  Fuente MTTD")
    print("-" * 100)
    for r in resultados:
        if not r.get("evaluadas"):
            print(f"{r['capa']:20} (capa no evaluada en la matriz)")
            continue
        print(f"{r['capa']:20} {r['VP']:>3} {r['FN']:>3} {r['FP']:>3} {r['VN']:>3} "
              f"{r['TPR']:>7} {r['FPR']:>7} {r['FNR']:>7} {r['MTTD_ms']:>9}  {r['fuente_MTTD']}")

    if audit:
        print("\nReglas del CRS que dispararon por caso (audit log):")
        for cid in sorted(audit):
            print(f"  {cid}: {', '.join(audit[cid][1]) or '-'}")
    print(f"\n[OK] Métricas guardadas en {args.salida}")
    print("     Nota: la capa RASP solo ve consultas SQL; en XSS/traversal cuenta como no detectado.")


if __name__ == "__main__":
    main()
