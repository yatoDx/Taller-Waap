"""
score_request.py — Inferencia sobre una petición entrante
Fase 3.4 del Taller WAAP (IA/ML) — orquestador de decisión (allow/block/challenge)

Uso como librería:
    from score_request import score, is_anomalous

Uso como script de prueba manual:
    python score_request.py
"""
import joblib
import pandas as pd
from extract_features import extract

MODEL_PATH = "waap/ml/model.pkl"
ANOMALY_THRESHOLD = -0.05  # ajustar tras la Fase 3, punto 2 del taller

_bundle = None


def _load():
    global _bundle
    if _bundle is None:
        _bundle = joblib.load(MODEL_PATH)
    return _bundle


def score(features: dict) -> float:
    bundle = _load()
    model, scaler = bundle["model"], bundle["scaler"]
    X = pd.DataFrame([features])[
        ["url_length", "body_length", "entropy", "n_params",
         "has_suspicious_chars", "req_per_minute"]
    ]
    X_scaled = scaler.transform(X)
    # decision_function: valores negativos => más anómalo
    return float(model.decision_function(X_scaled)[0])


def is_anomalous(features: dict) -> bool:
    return score(features) < ANOMALY_THRESHOLD


def decide(rules_blocked: bool, features: dict) -> str:
    """Orquestador de decisión simplificado: combina el resultado del
    motor de reglas (Fase 2) con el score de anomalía (Fase 3)."""
    anomaly_score = score(features)
    if rules_blocked:
        return "block"
    if anomaly_score < ANOMALY_THRESHOLD:
        return "challenge"  # ej. CAPTCHA simulado
    return "allow"


if __name__ == "__main__":
    # Ejemplos rápidos: una petición normal y una de inyección SQL
    normal_req = {"url": "/rest/products/search?q=juice", "body": ""}
    sqli_req = {"url": "/rest/products/search?q=%27%20OR%20%271%27%3D%271", "body": ""}

    for label, req in [("normal", normal_req), ("sqli evasion", sqli_req)]:
        feats = extract(req)
        s = score(feats)
        print(f"[{label}] features={feats}")
        print(f"[{label}] score={s:.4f} anomalo={s < ANOMALY_THRESHOLD}\n")
