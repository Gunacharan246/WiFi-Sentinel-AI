"""Evaluate saved AI/ML models: Accuracy, Precision, Recall, F1, Confusion Matrix."""

from __future__ import annotations

import csv
import json
import sys
from pathlib import Path

import joblib

AI_ROOT = Path(__file__).resolve().parents[1]
if str(AI_ROOT) not in sys.path:
    sys.path.insert(0, str(AI_ROOT))

from datasets.generate_synthetic_dataset import FEATURE_COLUMNS
from training.train_models import train_and_save_models

LABELS = ["Low", "Medium", "High", "Critical"]


def _compute_metrics(y_true: list[str], y_pred: list[str], labels: list[str]) -> dict[str, object]:
    n = len(y_true)
    acc = sum(1 for a, b in zip(y_true, y_pred) if a == b) / max(1, n)
    idx_map = {lbl: idx for idx, lbl in enumerate(labels)}
    cm = [[0 for _ in labels] for _ in labels]
    for t, p in zip(y_true, y_pred):
        if t in idx_map and p in idx_map:
            cm[idx_map[t]][idx_map[p]] += 1

    prec_w = 0.0
    rec_w = 0.0
    f1_w = 0.0
    for i in range(len(labels)):
        support = sum(cm[i])
        tp = cm[i][i]
        fp = sum(cm[r][i] for r in range(len(labels)) if r != i)
        fn = support - tp
        prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (2 * prec * rec) / (prec + rec) if (prec + rec) > 0 else 0.0
        weight = support / max(1, n)
        prec_w += weight * prec
        rec_w += weight * rec
        f1_w += weight * f1

    return {
        "accuracy": round(acc, 4),
        "precision_weighted": round(prec_w, 4),
        "recall_weighted": round(rec_w, 4),
        "f1_weighted": round(f1_w, 4),
        "labels": labels,
        "confusion_matrix": cm,
    }


def _render_confusion_matrix_png(cm: list[list[int]], labels: list[str], out_png: Path) -> None:
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        fig, ax = plt.subplots(figsize=(6, 5))
        im = ax.imshow(cm, cmap="Blues")
        ax.set_xticks(range(len(labels)), labels=labels)
        ax.set_yticks(range(len(labels)), labels=labels)
        ax.set_xlabel("Predicted Risk")
        ax.set_ylabel("True Risk")
        ax.set_title("WiFi Sentinel AI — Risk Classifier Confusion Matrix")
        for i in range(len(labels)):
            for j in range(len(labels)):
                ax.text(j, i, str(cm[i][j]), ha="center", va="center", color="#0F172A")
        fig.colorbar(im, ax=ax)
        fig.tight_layout()
        fig.savefig(out_png, dpi=150)
        plt.close(fig)
        return
    except (ImportError, OSError):
        pass

    # Fallback renderer using signed PySide6 QImage when matplotlib C-extensions are blocked
    from PySide6.QtCore import Qt, QRect
    from PySide6.QtGui import QColor, QFont, QGuiApplication, QImage, QPainter, QPen

    app = QGuiApplication.instance() or QGuiApplication([])
    _ = app
    img = QImage(560, 480, QImage.Format.Format_ARGB32)
    img.fill(QColor("#060B18"))
    painter = QPainter(img)
    painter.setPen(QColor("#06B6D4"))
    painter.setFont(QFont("Segoe UI", 13, QFont.Weight.Bold))
    painter.drawText(QRect(20, 14, 520, 32), Qt.AlignmentFlag.AlignCenter, "WiFi Sentinel AI — Confusion Matrix")

    max_val = max(1, max(cell for row in cm for cell in row))
    cell_w, cell_h = 96, 76
    start_x, start_y = 110, 90
    painter.setFont(QFont("Segoe UI", 10, QFont.Weight.DemiBold))
    for j, lbl in enumerate(labels):
        painter.setPen(QColor("#94A3B8"))
        painter.drawText(QRect(start_x + j * cell_w, 58, cell_w, 26), Qt.AlignmentFlag.AlignCenter, lbl)
    for i, lbl in enumerate(labels):
        painter.setPen(QColor("#94A3B8"))
        painter.drawText(QRect(16, start_y + i * cell_h, 86, cell_h), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, lbl)
        for j in range(len(labels)):
            val = cm[i][j]
            intensity = int(30 + (val / max_val) * 180)
            painter.fillRect(start_x + j * cell_w, start_y + i * cell_h, cell_w - 4, cell_h - 4, QColor(18, intensity // 2 + 40, min(255, intensity + 60)))
            painter.setPen(QPen(QColor("#1E3259"), 1))
            painter.drawRect(start_x + j * cell_w, start_y + i * cell_h, cell_w - 4, cell_h - 4)
            painter.setPen(QColor("#F1F5F9"))
            painter.drawText(QRect(start_x + j * cell_w, start_y + i * cell_h, cell_w - 4, cell_h - 4), Qt.AlignmentFlag.AlignCenter, str(val))
    painter.end()
    img.save(str(out_png))


def evaluate_models(models_dir: Path | None = None, output_dir: Path | None = None) -> dict[str, object]:
    m_dir = models_dir or (AI_ROOT / "models")
    e_dir = output_dir or (AI_ROOT / "evaluation")
    e_dir.mkdir(parents=True, exist_ok=True)

    if not (m_dir / "risk_classifier.joblib").exists():
        train_and_save_models(models_dir=m_dir)

    classifier = joblib.load(m_dir / "risk_classifier.joblib")
    regressor = joblib.load(m_dir / "score_regressor.joblib")
    anomaly_detector = joblib.load(m_dir / "anomaly_detector.joblib")
    meta = json.loads((m_dir / "model_metadata.json").read_text(encoding="utf-8"))

    with (m_dir / "test_split.csv").open("r", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))

    X_test = [[float(r[col]) for col in FEATURE_COLUMNS] for r in rows]
    y_true = [r["risk_label"] for r in rows]
    y_score_true = [float(r["security_score"]) for r in rows]
    y_anom_true = [int(r["is_anomaly"]) for r in rows]

    try:
        import pandas as pd
        X_input = pd.DataFrame(X_test, columns=FEATURE_COLUMNS) if "scikit-learn" in meta.get("engine", "") else X_test
    except (ImportError, OSError):
        X_input = X_test

    y_pred = [str(x) for x in classifier.predict(X_input)]
    score_pred = [float(x) for x in regressor.predict(X_input)]
    anom_raw = list(anomaly_detector.predict(X_input))
    anom_pred = [1 if int(v) == -1 else 0 for v in anom_raw]

    metrics = _compute_metrics(y_true, y_pred, LABELS)
    mae = sum(abs(a - b) for a, b in zip(y_score_true, score_pred)) / max(1, len(y_score_true))

    tp = sum(1 for t, p in zip(y_anom_true, anom_pred) if t == 1 and p == 1)
    fp = sum(1 for t, p in zip(y_anom_true, anom_pred) if t == 0 and p == 1)
    fn = sum(1 for t, p in zip(y_anom_true, anom_pred) if t == 1 and p == 0)
    anom_prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    anom_rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    anom_f1 = (2 * anom_prec * anom_rec) / (anom_prec + anom_rec) if (anom_prec + anom_rec) > 0 else 0.0

    cm_path = e_dir / "confusion_matrix.png"
    _render_confusion_matrix_png(metrics["confusion_matrix"], LABELS, cm_path)  # type: ignore[arg-type]

    metrics["engine"] = meta.get("engine", "unknown")
    metrics["score_mae"] = round(mae, 4)
    metrics["anomaly_f1"] = round(anom_f1, 4)
    metrics["confusion_matrix_image"] = str(cm_path)
    (e_dir / "evaluation_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    return metrics


if __name__ == "__main__":
    print(json.dumps(evaluate_models(), indent=2))
