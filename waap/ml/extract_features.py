"""
extract_features.py — Extracción de características de un log de acceso HTTP
Fase 3.2 del Taller WAAP (IA/ML)

Uso:
    python extract_features.py logs/access_raw.csv logs/features_normal_traffic.csv

El CSV de entrada debe tener, como mínimo, las columnas:
    url, body, method, timestamp, ip
(body puede ir vacío para peticiones GET)
"""
import re
import math
import sys
import pandas as pd
from collections import defaultdict

SUSPICIOUS = re.compile(
    r"(--|;|<script|\.\./|\bUNION\b|\bOR\b\s+1=1|'|%27|%3C)", re.I
)


def shannon_entropy(s: str) -> float:
    """Entropía de Shannon de una cadena. Payloads ofuscados/codificados
    tienden a tener mayor entropía que texto natural."""
    if not s:
        return 0.0
    probs = [s.count(c) / len(s) for c in set(s)]
    return -sum(p * math.log2(p) for p in probs)


def requests_per_minute(df: pd.DataFrame) -> pd.Series:
    """Cuenta peticiones por IP en ventanas de 1 minuto, útil para
    detectar automatización/bots."""
    df = df.copy()
    df["timestamp"] = pd.to_datetime(df["timestamp"])
    df["minute_bucket"] = df["timestamp"].dt.floor("min")
    # Se agrupa una sola columna para obtener siempre una Series (en
    # pandas >= 2, transform("size") sobre el DataFrame ya devuelve una
    # Series y el antiguo counts.iloc[:, 0] fallaba con "Too many indexers").
    return df.groupby(["ip", "minute_bucket"])["ip"].transform("size")


def extract(request_row: dict) -> dict:
    url = str(request_row.get("url", ""))
    body = str(request_row.get("body", "") or "")
    combined = url + body
    return {
        "url_length": len(url),
        "body_length": len(body),
        "entropy": shannon_entropy(combined),
        "n_params": url.count("&") + 1 if "?" in url else 0,
        "has_suspicious_chars": int(bool(SUSPICIOUS.search(combined))),
        "req_per_minute": request_row.get("req_per_minute", 0),
    }


def build_feature_dataset(input_csv: str, output_csv: str) -> None:
    # keep_default_na=False: un body vacío se lee como "" y no como NaN
    # (si no, str(NaN) = "nan" y todos los GET quedaban con body_length=3).
    df = pd.read_csv(input_csv, keep_default_na=False)

    if "timestamp" in df.columns and "ip" in df.columns:
        df["req_per_minute"] = requests_per_minute(df)
    else:
        df["req_per_minute"] = 0

    rows = [extract(r) for r in df.to_dict(orient="records")]
    features_df = pd.DataFrame(rows)
    features_df.to_csv(output_csv, index=False)
    print(f"[OK] {len(features_df)} filas escritas en {output_csv}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("Uso: python extract_features.py <entrada.csv> <salida.csv>")
        sys.exit(1)
    build_feature_dataset(sys.argv[1], sys.argv[2])
