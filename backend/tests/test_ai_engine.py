"""Phase 6 tests: Synthetic dataset, ML model training/loading, metrics, confusion matrix, and inference."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
AI_ROOT = PROJECT_ROOT / "ai-engine"
for p in (BACKEND_ROOT, AI_ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from app.ai_engine.predictor import AI_DISCLAIMER, AiSecurityPredictor
from app.schemas.analysis import NetworkAnalysisInput
from datasets.generate_synthetic_dataset import generate_synthetic_rows, write_synthetic_csv
from evaluation.evaluate import evaluate_models
from training.train_models import train_and_save_models


def test_synthetic_dataset_has_no_real_credentials_and_balanced_classes() -> None:
    rows = generate_synthetic_rows(n_samples=300, seed=42)
    assert len(rows) == 300
    labels = {r["risk_label"] for r in rows}
    assert {"Low", "Medium", "High", "Critical"}.issubset(labels)
    assert all("password" not in r for r in rows)


def test_train_save_and_evaluate_pipeline(tmp_path) -> None:
    csv_path = tmp_path / "synth.csv"
    write_synthetic_csv(csv_path, n_samples=240, seed=42)
    models_dir = tmp_path / "models"
    eval_dir = tmp_path / "eval"

    saved = train_and_save_models(models_dir=models_dir, data_path=csv_path)
    assert Path(saved["classifier"]).exists()
    assert Path(saved["regressor"]).exists()
    assert Path(saved["anomaly_detector"]).exists()

    metrics = evaluate_models(models_dir=models_dir, output_dir=eval_dir)
    assert metrics["accuracy"] >= 0.85
    assert metrics["precision_weighted"] >= 0.80
    assert metrics["recall_weighted"] >= 0.80
    assert metrics["f1_weighted"] >= 0.80
    assert len(metrics["confusion_matrix"]) == 4
    assert Path(metrics["confusion_matrix_image"]).exists()


def test_ai_predictor_inference_anomaly_and_disclaimer() -> None:
    predictor = AiSecurityPredictor()
    assert predictor.is_ml_ready is True

    wpa3 = predictor.assess(
        NetworkAnalysisInput(ssid="Campus-WPA3", security_protocol="WPA3", cipher="CCMP", signal_dbm=-50, frequency_mhz=5180, channel=36)
    )
    open_anom = predictor.assess(
        NetworkAnalysisInput(ssid="Public-Open", security_protocol="Open", cipher="None", signal_dbm=-58, frequency_mhz=2412, channel=1),
        beacon_interval_ms=350,
    )

    assert wpa3.predicted_risk_level == "Low"
    assert wpa3.predicted_security_score >= 80
    assert open_anom.predicted_risk_level == "Critical"
    assert open_anom.is_anomaly is True
    assert open_anom.disclaimer == AI_DISCLAIMER
    assert open_anom.recommendations
