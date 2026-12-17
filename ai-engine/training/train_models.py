"""Train and save risk classifier, score regressor, and anomaly detector (sklearn with pure-Python fallback)."""

from __future__ import annotations

import csv
import json
import random
import sys
from pathlib import Path

import joblib

AI_ROOT = Path(__file__).resolve().parents[1]
if str(AI_ROOT) not in sys.path:
    sys.path.insert(0, str(AI_ROOT))

from datasets.generate_synthetic_dataset import FEATURE_COLUMNS, write_synthetic_csv
from training.pure_ml import (
    PureAnomalyDetector,
    PureRandomForestClassifier,
    PureRandomForestRegressor,
)


def _load_rows(csv_path: Path) -> list[dict[str, str]]:
    with csv_path.open("r", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def train_and_save_models(models_dir: Path | None = None, data_path: Path | None = None) -> dict[str, str]:
    target_models = models_dir or (AI_ROOT / "models")
    target_models.mkdir(parents=True, exist_ok=True)
    csv_path = data_path or (AI_ROOT / "datasets" / "synthetic_wifi_telemetry.csv")
    if not csv_path.exists():
        write_synthetic_csv(csv_path)

    clf_path = target_models / "risk_classifier.joblib"
    reg_path = target_models / "score_regressor.joblib"
    anom_path = target_models / "anomaly_detector.joblib"
    split_path = target_models / "test_split.csv"
    meta_path = target_models / "model_metadata.json"

    try:
        import pandas as pd
        from sklearn.ensemble import IsolationForest, RandomForestClassifier, RandomForestRegressor
        from sklearn.model_selection import train_test_split

        df = pd.read_csv(csv_path)
        X = df[FEATURE_COLUMNS]
        y_risk = df["risk_label"]
        y_score = df["security_score"]
        X_train, X_test, y_risk_train, y_risk_test, y_score_train, y_score_test = train_test_split(
            X, y_risk, y_score, test_size=0.20, random_state=42, stratify=y_risk
        )
        classifier = RandomForestClassifier(n_estimators=120, max_depth=12, random_state=42).fit(X_train, y_risk_train)
        regressor = RandomForestRegressor(n_estimators=120, max_depth=12, random_state=42).fit(X_train, y_score_train)
        normal_train = X_train[df.loc[X_train.index, "is_anomaly"] == 0]
        anomaly_detector = IsolationForest(contamination=0.08, random_state=42).fit(normal_train)

        test_df = X_test.copy()
        test_df["risk_label"] = y_risk_test
        test_df["security_score"] = y_score_test
        test_df["is_anomaly"] = df.loc[X_test.index, "is_anomaly"]
        test_df.to_csv(split_path, index=False)

        engine_name = "scikit-learn"
        train_n, test_n = int(len(X_train)), int(len(X_test))
        classes = list(classifier.classes_)
    except (ImportError, OSError):
        rows = _load_rows(csv_path)
        rng = random.Random(42)
        indices = list(range(len(rows)))
        rng.shuffle(indices)
        split_idx = int(len(indices) * 0.80)
        train_idx, test_idx = indices[:split_idx], indices[split_idx:]

        def to_vec(r: dict[str, str]) -> list[float]:
            return [float(r[col]) for col in FEATURE_COLUMNS]

        X_train = [to_vec(rows[i]) for i in train_idx]
        y_risk_train = [rows[i]["risk_label"] for i in train_idx]
        y_score_train = [float(rows[i]["security_score"]) for i in train_idx]
        normal_train = [to_vec(rows[i]) for i in train_idx if int(rows[i]["is_anomaly"]) == 0]

        classifier = PureRandomForestClassifier(n_estimators=25, max_depth=8, seed=42).fit(X_train, y_risk_train)
        regressor = PureRandomForestRegressor(n_estimators=20, max_depth=8, seed=42).fit(X_train, y_score_train)
        anomaly_detector = PureAnomalyDetector(z_threshold=2.7).fit(normal_train)

        test_rows = [rows[i] for i in test_idx]
        with split_path.open("w", newline="", encoding="utf-8") as fh:
            writer = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            writer.writeheader()
            writer.writerows(test_rows)

        engine_name = "pure-python-rf (native sklearn/numpy .pyd blocked by host Application Control)"
        train_n, test_n = len(train_idx), len(test_idx)
        classes = list(classifier.classes_)

    joblib.dump(classifier, clf_path)
    joblib.dump(regressor, reg_path)
    joblib.dump(anomaly_detector, anom_path)

    meta = {
        "engine": engine_name,
        "feature_columns": FEATURE_COLUMNS,
        "classes": classes,
        "train_samples": train_n,
        "test_samples": test_n,
        "dataset": "synthetic_wifi_telemetry.csv (100% synthetic, zero real credentials)",
    }
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")
    return {
        "engine": engine_name,
        "classifier": str(clf_path),
        "regressor": str(reg_path),
        "anomaly_detector": str(anom_path),
        "metadata": str(meta_path),
    }


if __name__ == "__main__":
    print(json.dumps(train_and_save_models(), indent=2))
