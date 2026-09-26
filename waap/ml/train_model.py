"""
train_model.py — Entrenamiento del modelo de detección de anomalías
Fase 3.3 del Taller WAAP (IA/ML)

Requiere: logs/features_normal_traffic.csv generado con extract_features.py
usando SOLO tráfico normal (navegación manual de la app objetivo).

Uso:
    python train_model.py
"""
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib

FEATURES = [
    "url_length",
    "body_length",
    "entropy",
    "n_params",
    "has_suspicious_chars",
    "req_per_minute",
]

INPUT_CSV = "logs/features_normal_traffic.csv"
OUTPUT_MODEL = "waap/ml/model.pkl"


def main():
    df = pd.read_csv(INPUT_CSV)
    X = df[FEATURES].astype(float)

    scaler = StandardScaler().fit(X)
    X_scaled = scaler.transform(X)

    # contamination=0.02 asume que ~2% del tráfico "normal" observado
    # podría en realidad ser ruido/atípico -> ajustar según tus datos reales
    model = IsolationForest(
        n_estimators=200, contamination=0.02, random_state=42
    ).fit(X_scaled)

    joblib.dump({"model": model, "scaler": scaler}, OUTPUT_MODEL)
    print(f"[OK] Modelo entrenado y guardado en {OUTPUT_MODEL}")
    print(f"     Filas de entrenamiento: {len(df)}")


if __name__ == "__main__":
    main()
