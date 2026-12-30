"""Synthetic defensive telemetry, feature validation and local threat classifier."""
from __future__ import annotations
import math
import random
from pathlib import Path
import csv
import json
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, confusion_matrix
from sklearn.model_selection import train_test_split

ROOT = Path(__file__).resolve().parent
FEATURES = {
    "failed_logins_5m": (0, 100, "Failed logins / 5 min"),
    "distinct_source_ips_5m": (1, 100, "Distinct source IPs / 5 min"),
    "requests_1m": (0, 3000, "Requests / min"),
    "outbound_mb_5m": (0, 20000, "Outbound MB / 5 min"),
    "blocked_connections_5m": (0, 1000, "Blocked connections / 5 min"),
    "unusual_region": (0, 1, "Unusual region"),
    "off_hours": (0, 1, "Outside business hours"),
}
LABELS = ["Normal", "Credential abuse", "Traffic anomaly", "Data transfer anomaly"]
MODEL_PATH = ROOT / "models" / "threat_model.joblib"
METRICS_PATH = ROOT / "models" / "metrics.json"


def validate_features(raw: dict) -> list[float]:
    if not isinstance(raw, dict):
        raise ValueError("Telemetry must be an object.")
    values = []
    for key, (low, high, label) in FEATURES.items():
        try:
            n = float(raw[key])
        except (KeyError, TypeError, ValueError, OverflowError):
            raise ValueError(f"{label}: enter a valid number.") from None
        if not math.isfinite(n) or not low <= n <= high:
            raise ValueError(f"{label}: expected {low}–{high}.")
        if key != "outbound_mb_5m" and not n.is_integer():
            raise ValueError(f"{label}: enter a whole number.")
        values.append(n)
    return values


def generate_rows(count: int = 2400, seed: int = 42):
    """Synthetic training data, not collected network traffic."""
    rng = random.Random(seed)
    rows = []
    for _ in range(count):
        label = rng.choices(LABELS, weights=[0.60, 0.16, 0.12, 0.12])[0]
        normal = [rng.randint(0, 7), rng.randint(1, 8), rng.randint(8, 330),
                  round(rng.uniform(1, 320), 1), rng.randint(0, 35),
                  int(rng.random() < .10), int(rng.random() < .22)]
        if label == "Credential abuse":
            normal[0] = rng.randint(8, 65)
            normal[1] = rng.randint(4, 45)
            normal[5] = int(rng.random() < .58)
            normal[6] = int(rng.random() < .53)
        elif label == "Traffic anomaly":
            normal[1] = rng.randint(10, 80)
            normal[2] = rng.randint(350, 2600)
            normal[4] = rng.randint(45, 650)
        elif label == "Data transfer anomaly":
            normal[3] = round(rng.uniform(450, 15000), 1)
            normal[6] = int(rng.random() < .64)
            normal[5] = int(rng.random() < .45)
        # Introduce overlaps/noise to make synthetic classification less trivial.
        if rng.random() < .10:
            i = rng.randrange(5)
            lo, hi, _ = list(FEATURES.values())[i]
            normal[i] = round(rng.uniform(lo, hi * .55), 1) if i == 3 else rng.randint(lo, int(hi * .55))
        rows.append(dict(zip(FEATURES, normal)) | {"label": label})
    return rows


def train(count: int = 2400, seed: int = 42):
    if count < 100:
        raise ValueError("Use at least 100 sample rows.")
    rows = generate_rows(count, seed)
    dataset_path = ROOT / "data" / "synthetic_telemetry.csv"
    dataset_path.parent.mkdir(exist_ok=True)
    with dataset_path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=[*FEATURES, "label"])
        writer.writeheader()
        writer.writerows(rows)
    x = np.array([validate_features(r) for r in rows])
    y = np.array([r["label"] for r in rows])
    x_train, x_test, y_train, y_test = train_test_split(
        x, y, test_size=.25, random_state=seed, stratify=y)
    classifier = RandomForestClassifier(n_estimators=140, max_depth=12,
                                       min_samples_leaf=3, random_state=seed, n_jobs=1,
                                       class_weight="balanced_subsample")
    classifier.fit(x_train, y_train)
    detector = IsolationForest(n_estimators=100, contamination=.06, random_state=seed, n_jobs=1)
    detector.fit(x_train[y_train == "Normal"])
    pred = classifier.predict(x_test)
    metrics = {
        "dataset": "Synthetic telemetry generated locally; not a real-world benchmark",
        "training_samples": len(x_train), "test_samples": len(x_test), "seed": seed,
        "accuracy": round(float(accuracy_score(y_test, pred)), 4),
        "macro_precision": round(float(precision_score(y_test, pred, average="macro", zero_division=0)), 4),
        "macro_recall": round(float(recall_score(y_test, pred, average="macro", zero_division=0)), 4),
        "macro_f1": round(float(f1_score(y_test, pred, average="macro", zero_division=0)), 4),
        "labels": LABELS,
        "confusion_matrix": confusion_matrix(y_test, pred, labels=LABELS).tolist(),
        "feature_importance": [
            {"name": label, "importance": round(float(value), 4)}
            for (_, _, label), value in sorted(zip(FEATURES.values(), classifier.feature_importances_),
                                                key=lambda p: p[1], reverse=True)
        ],
    }
    MODEL_PATH.parent.mkdir(exist_ok=True)
    joblib.dump({"classifier": classifier, "detector": detector, "features": list(FEATURES)}, MODEL_PATH)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


class ThreatModel:
    def __init__(self):
        if not MODEL_PATH.exists() or not METRICS_PATH.exists():
            train()
        # Only load the locally generated artifact; never accept external model uploads.
        bundle = joblib.load(MODEL_PATH)
        if bundle["features"] != list(FEATURES):
            raise ValueError("Model feature schema changed. Run python train.py.")
        self.classifier = bundle["classifier"]
        self.detector = bundle["detector"]
        self.metrics = json.loads(METRICS_PATH.read_text(encoding="utf-8"))

    def predict(self, raw: dict) -> dict:
        values = validate_features(raw)
        x = [values]
        probabilities = dict(zip(self.classifier.classes_, self.classifier.predict_proba(x)[0]))
        label = str(max(probabilities, key=probabilities.get))
        confidence = float(probabilities[label])
        threat_probability = 1 - float(probabilities.get("Normal", 0.0))
        anomaly = bool(self.detector.predict(x)[0] == -1)
        # Explicit, transparent policy; "risk" is a priority score, not a calibrated probability.
        risk = min(100, round(threat_probability * 85 + (15 if anomaly else 0)))
        severity = ("Critical" if risk >= 85 else "High" if risk >= 65 else
                    "Medium" if risk >= 40 else "Low" if anomaly or risk >= 20 else "Normal")
        signals = []
        thresholds = [12, 12, 500, 700, 70, 1, 1]
        for (key, (_, _, name)), value, threshold in zip(FEATURES.items(), values, thresholds):
            if value >= threshold:
                signals.append(f"{name}: {value:g}")
        if not signals:
            signals = ["No configured signal threshold exceeded."]
        return {"label": label, "confidence": round(confidence * 100, 1), "risk": risk,
                "severity": severity, "anomaly": anomaly, "signals": signals,
                "probabilities": {str(k): round(float(v)*100, 1) for k,v in probabilities.items()}}
