"""Windows PDF security report builder and exporter (zero credentials included)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Sequence

from PySide6.QtGui import QPageSize, QPdfWriter, QTextDocument

PROJECT_ROOT = Path(__file__).resolve().parents[3]
BACKEND_DIR = PROJECT_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.schemas.analysis import NetworkAnalysisInput
from app.services.pdf_report import (
    SecurityReportPayload,
    build_report_payload,
    render_report_pdf_bytes,
    render_report_text,
)
from wifi.models import DiscoveredNetwork


def build_windows_report_payload(
    networks: Sequence[DiscoveredNetwork],
    ai_recommendations: Sequence[str] = (),
) -> SecurityReportPayload:
    inputs = [
        NetworkAnalysisInput(
            ssid=n.ssid,
            bssid=n.bssid,
            security_protocol=n.security_protocol,
            cipher=n.cipher,
            signal_dbm=max(-110, min(0, n.signal_dbm)),
            frequency_mhz=n.frequency_mhz,
            channel=n.channel,
            is_hidden=(n.ssid == "<Hidden SSID>"),
        )
        for n in networks
    ]
    return build_report_payload(inputs, extra_recommendations=ai_recommendations)


def export_report_pdf(payload: SecurityReportPayload, output_path: Path) -> Path:
    """Export the sanitized security report as a valid PDF file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        writer = QPdfWriter(str(output_path))
        writer.setPageSize(QPageSize(QPageSize.PageSizeId.Letter))
        writer.setTitle(payload.title)
        doc = QTextDocument()
        doc.setPlainText(render_report_text(payload))
        doc.print_(writer)
        if output_path.exists() and output_path.stat().st_size > 0:
            return output_path
    except Exception:
        pass

    output_path.write_bytes(render_report_pdf_bytes(payload))
    return output_path
