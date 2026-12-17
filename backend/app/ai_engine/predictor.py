"""AI/ML inference service loading trained models with explicit advisory disclaimers."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from app.schemas.analysis import NetworkAnalysisInput
from app.services.security_analyzer import analyze_network_configuration

AI_ENGINE_DIR = Path(__file__).resolve().parents[3] / "ai-engine"
DEFAULT_MODELS_DIR = AI_ENGINE_DIR / "models"

FEATURE_COLUMNS = [
    "protocol_code",
    "cipher_ccmp",
    "cipher_tkip",
    "cipher_none",
    "band_ghz",
    "channel",
    "signal_dbm",
    "is_hidden",
    "wps_advertised",
    "pmf_enabled",
    "beacon_interval_ms",
]

AI_DISCLAIMER = (
    "Advisory AI assessment derived from observable configuration metadata and synthetic training data. "
    "This engine cannot detect all active attacks or guarantee network safety."
)


@dataclass(frozen=True)
class AiAssessment:
    ssid: str
    predicted_risk_level: str
    risk_confidence: float
    predicted_security_score: int
    is_anomaly: bool
    anomaly_note: str
    risk_explanation: str
    recommendations: list[str]
    model_backend: str
    disclaimer: str = AI_DISCLAIMER


def _extract_feature_row(
    item: NetworkAnalysisInput,
    wps_advertised: bool = False,
    pmf_enabled: bool | None = None,
    beacon_interval_ms: int = 100,
) -> dict[str, float | int]:
    proto_up = item.security_protocol.upper()
    if "WPA3" in proto_up or "SAE" in proto_up:
        proto_code = 4
    elif "WPA2" in proto_up or "RSN" in proto_up:
        proto_code = 3
    elif "WPA" in proto_up:
        proto_code = 2
    elif "WEP" in proto_up:
        proto_code = 1
    else:
        proto_code = 0

    cipher_up = item.cipher.upper()
    cipher_none = 1 if proto_code == 0 or "NONE" in cipher_up else 0
    cipher_tkip = 1 if ("TKIP" in cipher_up or proto_code == 2) else 0
    cipher_ccmp = 1 if (proto_code >= 3 and ("CCMP" in cipher_up or "GCMP" in cipher_up or "AES" in cipher_up or not cipher_tkip)) else 0

    freq = item.frequency_mhz or 2437
    band_ghz = 6.0 if freq >= 5925 else (5.0 if freq >= 5000 else 2.4)
    pmf = int(pmf_enabled) if pmf_enabled is not None else (1 if proto_code == 4 else 0)

    return {
        "protocol_code": proto_code,
        "cipher_ccmp": cipher_ccmp,
        "cipher_tkip": cipher_tkip,
        "cipher_none": cipher_none,
        "band_ghz": band_ghz,
        "channel": item.channel or 6,
        "signal_dbm": item.signal_dbm,
        "is_hidden": int(item.is_hidden),
        "wps_advertised": int(wps_advertised),
        "pmf_enabled": pmf,
        "beacon_interval_ms": beacon_interval_ms,
    }


class AiSecurityPredictor:
    """Loads serialized ML models to score, classify, detect anomalies, and explain Wi-Fi risk."""

    def __init__(self, models_dir: Path | None = None) -> None:
        self.models_dir = models_dir or DEFAULT_MODELS_DIR
        self._classifier: Any = None
        self._regressor: Any = None
        self._anomaly_detector: Any = None
        self._pd: Any = None
        self._engine_name = "deterministic-fallback"
        self._ml_ready = False
        self._load_error: str | None = None
        self._try_load()

    def _try_load(self) -> None:
        clf_path = self.models_dir / "risk_classifier.joblib"
        reg_path = self.models_dir / "score_regressor.joblib"
        anom_path = self.models_dir / "anomaly_detector.joblib"
        meta_path = self.models_dir / "model_metadata.json"
        if not (clf_path.exists() and reg_path.exists() and anom_path.exists()):
            self._load_error = "Trained model artifacts not found; using rule-based fallback."
            return
        try:
            import joblib

            if str(AI_ENGINE_DIR) not in sys.path:
                sys.path.insert(0, str(AI_ENGINE_DIR))
            self._classifier = joblib.load(clf_path)
            self._regressor = joblib.load(reg_path)
            self._anomaly_detector = joblib.load(anom_path)
            if meta_path.exists():
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
                self._engine_name = str(meta.get("engine", "ml-model"))
            else:
                self._engine_name = "ml-model"
            if "scikit-learn" in self._engine_name:
                import pandas as pd

                self._pd = pd
            self._ml_ready = True
        except (ImportError, OSError, Exception) as exc:
            self._load_error = str(exc)
            self._ml_ready = False

    @property
    def is_ml_ready(self) -> bool:
        return self._ml_ready

    def assess(
        self,
        item: NetworkAnalysisInput,
        wps_advertised: bool = False,
        pmf_enabled: bool | None = None,
        beacon_interval_ms: int = 100,
    ) -> AiAssessment:
        rule_report = analyze_network_configuration(item)
        features = _extract_feature_row(
            item,
            wps_advertised=wps_advertised,
            pmf_enabled=pmf_enabled,
            beacon_interval_ms=beacon_interval_ms,
        )

        if self._ml_ready:
            if self._pd is not None:
                model_input: Any = self._pd.DataFrame([features])
            else:
                model_input = [[float(features[col]) for col in FEATURE_COLUMNS]]
            pred_label = str(self._classifier.predict(model_input)[0])
            probs = self._classifier.predict_proba(model_input)[0]
            confidence = round(float(max(probs)), 4)
            pred_score = int(round(max(0.0, min(100.0, float(self._regressor.predict(model_input)[0])))))
            anom_flag = bool(int(self._anomaly_detector.predict(model_input)[0]) == -1)
            backend_name = self._engine_name
        else:
            pred_label = rule_report.risk_level
            confidence = 0.85
            pred_score = rule_report.security_score
            anom_flag = beacon_interval_ms < 50 or beacon_interval_ms > 200
            backend_name = "deterministic-fallback"

        anomaly_note = (
            "Anomalous beacon/configuration characteristics detected compared to synthetic baseline."
            if anom_flag
            else "Configuration characteristics match normal synthetic baseline."
        )
        explanation = (
            f"Classified as {pred_label} risk (score {pred_score}/100, confidence {confidence:.0%}) "
            f"for {item.security_protocol}/{item.cipher} on {features['band_ghz']} GHz. "
            + " ".join(rule_report.inferred_risks)
        )
        recs = list(rule_report.recommendations)
        if wps_advertised:
            recs.append("Disable Wi-Fi Protected Setup (WPS) to reduce PIN brute-force exposure.")
        if anom_flag:
            recs.append("Inspect router settings for unusual beacon intervals or legacy compatibility modes.")

        return AiAssessment(
            ssid=item.ssid,
            predicted_risk_level=pred_label,
            risk_confidence=confidence,
            predicted_security_score=pred_score,
            is_anomaly=anom_flag,
            anomaly_note=anomaly_note,
            risk_explanation=explanation,
            recommendations=recs,
            model_backend=backend_name,
        )
