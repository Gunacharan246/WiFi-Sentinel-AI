"""Phase 10 tests: Dashboard protocol chart, recent activity, and Qt PDF report export."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from ui.main_window import MainWindow
from wifi.models import DiscoveredNetwork, ScanResultBundle


def test_dashboard_chart_and_pdf_export(qtbot, tmp_path) -> None:
    window = MainWindow(start_screen=ScreenId.DASHBOARD)
    qtbot.addWidget(window)

    nets = [
        DiscoveredNetwork("Corp_WPA3", "aa:01", 92, -54, 5180, "5 GHz", 36, "WPA3", "CCMP", "WPA3-Personal", "Connected", "2026-12-17"),
        DiscoveredNetwork("Cafe_Open", "aa:02", 65, -67, 2412, "2.4 GHz", 1, "Open", "None", "Open", "Available", "2026-12-17"),
    ]
    bundle = ScanResultBundle(nets, "Corp_WPA3", "aa:01", "2026-12-17 16:25:00 UTC", "Discovered 2 network(s).")
    window._handle_scan_completed(bundle)

    assert window.dashboard_screen.protocol_chart._counts["WPA3"] == 1
    assert window.dashboard_screen.protocol_chart._counts["Open"] == 1

    window.navigate_to(ScreenId.SECURITY_REPORTS)
    preview = window.security_reports_screen.preview_box.toPlainText()
    assert "Corp_WPA3" in preview
    assert "Cafe_Open" in preview

    out_pdf = window.security_reports_screen.export_to_path(tmp_path / "assessment.pdf")
    assert out_pdf.exists()
    raw = out_pdf.read_bytes()
    assert raw.startswith(b"%PDF-")
    assert len(raw) > 500
