"""Bridge between Windows UI and the shared AI/ML security assessment engine."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.ai_engine.predictor import AiAssessment, AiSecurityPredictor
from app.schemas.analysis import NetworkAnalysisInput
from wifi.models import DiscoveredNetwork


class WindowsAiBridge:
    def __init__(self) -> None:
        self.predictor = AiSecurityPredictor()

    def assess_network(self, net: DiscoveredNetwork) -> AiAssessment:
        payload = NetworkAnalysisInput(
            ssid=net.ssid,
            bssid=net.bssid,
            security_protocol=net.security_protocol,
            cipher=net.cipher,
            signal_dbm=max(-110, min(0, net.signal_dbm)),
            frequency_mhz=net.frequency_mhz,
            channel=net.channel,
            is_hidden=(net.ssid == "<Hidden SSID>"),
        )
        return self.predictor.assess(payload)
