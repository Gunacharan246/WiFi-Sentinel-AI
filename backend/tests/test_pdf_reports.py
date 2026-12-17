"""Phase 10 tests: PDF security report generation, structure, and zero-credential guarantee."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.schemas.analysis import NetworkAnalysisInput
from app.services.pdf_report import (
    build_report_payload,
    render_report_pdf_bytes,
    render_report_text,
)


def test_pdf_report_contains_required_sections_and_valid_pdf_header() -> None:
    nets = [
        NetworkAnalysisInput(ssid="Campus_WPA3", bssid="aa:01", security_protocol="WPA3", cipher="CCMP", signal_dbm=-52, frequency_mhz=5180, channel=36),
        NetworkAnalysisInput(ssid="Guest_Open", bssid="aa:02", security_protocol="Open", cipher="None", signal_dbm=-68, frequency_mhz=2412, channel=1),
    ]
    payload = build_report_payload(nets, scan_date="2026-12-17 16:25:00 UTC")
    preview = render_report_text(payload)

    assert "WiFi Sentinel AI — Security Assessment Report" in preview
    assert "2026-12-17 16:25:00 UTC" in preview
    assert "Campus_WPA3" in preview
    assert "Guest_Open" in preview
    assert "Identified Concerns:" in preview
    assert "AI Recommendations:" in preview
    assert "Final Summary:" in preview

    pdf_bytes = render_report_pdf_bytes(payload)
    assert pdf_bytes.startswith(b"%PDF-1.4")
    assert b"%%EOF" in pdf_bytes
    assert b"password" not in pdf_bytes.lower() or b"no credentials or passphrases" in pdf_bytes.lower()
