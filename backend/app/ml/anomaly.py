"""Behavioral anomaly detection.

Isolation Forest is the primary unsupervised model (matches the request: "start
with Isolation Forest, Random Forest, Logistic Regression"). Random Forest and
Logistic Regression are trained as *supervised baselines* on the same synthetic
dataset (which has labels) purely for offline comparison/evaluation — the live
decision path only uses the Isolation Forest's anomaly signal, feeding it into
the deterministic risk engine/policy layer rather than letting any model decide
access directly.
"""
from __future__ import annotations

import os
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import MinMaxScaler
import joblib

FEATURES = [
    "hour_of_day",
    "geo_velocity_kmh",
    "resource_sensitivity",
    "is_new_device",
    "privilege_level_num",
    "failed_logins_24h",
]

MODEL_DIR = os.path.join(os.path.dirname(__file__), "artifacts")
os.makedirs(MODEL_DIR, exist_ok=True)


def generate_synthetic_dataset(n_normal: int = 2000, n_anomalous: int = 200, seed: int = 7) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    normal = pd.DataFrame(
        {
            "hour_of_day": rng.normal(13, 3, n_normal).clip(0, 23),
            "geo_velocity_kmh": rng.exponential(5, n_normal).clip(0, 60),
            "resource_sensitivity": rng.uniform(0.1, 0.6, n_normal),
            "is_new_device": rng.choice([0, 1], n_normal, p=[0.95, 0.05]),
            "privilege_level_num": rng.choice([0.3, 0.6, 1.0], n_normal, p=[0.6, 0.35, 0.05]),
            "failed_logins_24h": rng.poisson(0.2, n_normal),
            "label": 0,
        }
    )

    anomalous = pd.DataFrame(
        {
            "hour_of_day": rng.uniform(0, 23, n_anomalous),
            "geo_velocity_kmh": rng.uniform(400, 1500, n_anomalous),
            "resource_sensitivity": rng.uniform(0.6, 1.0, n_anomalous),
            "is_new_device": rng.choice([0, 1], n_anomalous, p=[0.2, 0.8]),
            "privilege_level_num": rng.choice([0.3, 0.6, 1.0], n_anomalous, p=[0.1, 0.4, 0.5]),
            "failed_logins_24h": rng.poisson(3, n_anomalous),
            "label": 1,
        }
    )

    return pd.concat([normal, anomalous], ignore_index=True).sample(frac=1, random_state=seed)


def train_all(save: bool = True):
    df = generate_synthetic_dataset()
    X = df[FEATURES].values
    y = df["label"].values

    scaler = MinMaxScaler().fit(X)
    X_scaled = scaler.transform(X)

    iso = IsolationForest(n_estimators=200, contamination=0.09, random_state=7)
    iso.fit(X_scaled[y == 0])  # train on normal traffic only, as is standard for IF

    rf = RandomForestClassifier(n_estimators=200, random_state=7)
    rf.fit(X_scaled, y)

    lr = LogisticRegression(max_iter=1000)
    lr.fit(X_scaled, y)

    if save:
        joblib.dump(scaler, os.path.join(MODEL_DIR, "scaler.joblib"))
        joblib.dump(iso, os.path.join(MODEL_DIR, "isolation_forest.joblib"))
        joblib.dump(rf, os.path.join(MODEL_DIR, "random_forest.joblib"))
        joblib.dump(lr, os.path.join(MODEL_DIR, "logistic_regression.joblib"))

    return {"scaler": scaler, "isolation_forest": iso, "random_forest": rf, "logistic_regression": lr}


class AnomalyScorer:
    """Loads trained artifacts (training them on first use if missing) and scores
    a single request's feature vector into a 0-1 anomaly score, higher = worse."""

    def __init__(self):
        self._models = None

    def _ensure_loaded(self):
        if self._models is not None:
            return
        paths = {
            "scaler": os.path.join(MODEL_DIR, "scaler.joblib"),
            "isolation_forest": os.path.join(MODEL_DIR, "isolation_forest.joblib"),
        }
        if not all(os.path.exists(p) for p in paths.values()):
            self._models = train_all(save=True)
        else:
            self._models = {k: joblib.load(v) for k, v in paths.items()}

    def score(self, features: dict) -> float:
        self._ensure_loaded()
        row = np.array([[features.get(f, 0.0) for f in FEATURES]])
        scaled = self._models["scaler"].transform(row)
        # decision_function: higher = more normal. Flip + normalize to 0-1 anomaly score.
        raw = self._models["isolation_forest"].decision_function(scaled)[0]
        anomaly = 1 / (1 + np.exp(6 * raw))  # sigmoid squashing centered at raw=0
        return float(np.clip(anomaly, 0.0, 1.0))


scorer = AnomalyScorer()


def features_from_context(context: dict) -> dict:
    from ..services.risk_engine import resource_sensitivity, PRIVILEGE_WEIGHTS
    import datetime

    time_str = context.get("time")
    try:
        hour = datetime.datetime.fromisoformat(time_str.replace("Z", "+00:00")).hour
    except Exception:
        hour = datetime.datetime.utcnow().hour

    return {
        "hour_of_day": hour,
        "geo_velocity_kmh": context.get("location", {}).get("geo_velocity_kmh", 0),
        "resource_sensitivity": resource_sensitivity(context.get("resource", "")),
        "is_new_device": 0 if context.get("device_posture", {}).get("known_device", True) else 1,
        "privilege_level_num": PRIVILEGE_WEIGHTS.get(context.get("privilege_level", "operator"), 0.5),
        "failed_logins_24h": context.get("failed_logins_24h", 0),
    }


if __name__ == "__main__":
    train_all()
    print("Trained and saved models to", MODEL_DIR)
