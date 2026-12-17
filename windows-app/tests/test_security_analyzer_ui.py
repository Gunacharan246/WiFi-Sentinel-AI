"""Phase 5 Windows security analyzer & comparison UI tests."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from ui.main_window import MainWindow
from wifi.analyzer import analyze_network, compare_discovered_networks
from wifi.models import DiscoveredNetwork


def _sample_networks() -> list[DiscoveredNetwork]:
    return [
        DiscoveredNetwork("Cafe_Open", "11:22:33:44:55:66", 70, -65, 2412, "2.4 GHz", 1, "Open", "None", "Open", "Available", "2026-12-17"),
        DiscoveredNetwork("Lab_WPA3", "aa:bb:cc:dd:ee:01", 90, -55, 5180, "5 GHz", 36, "WPA3", "CCMP", "WPA3-Personal", "Connected", "2026-12-17"),
        DiscoveredNetwork("Legacy_WEP", "22:33:44:55:66:77", 50, -75, 2437, "2.4 GHz", 6, "WEP", "WEP", "Open", "Available", "2026-12-17"),
    ]


def test_windows_analyzer_and_comparison() -> None:
    nets = _sample_networks()
    ranked = compare_discovered_networks(nets)
    assert [r.ssid for r in ranked] == ["Lab_WPA3", "Legacy_WEP", "Cafe_Open"]
    assert ranked[0].risk_level == "Low"
    assert ranked[-1].risk_level == "Critical"
    rep = analyze_network(nets[0])
    assert rep.encryption_explanation
    assert rep.unknown_information


def test_details_and_comparison_ui_populate(qtbot) -> None:
    nets = _sample_networks()
    window = MainWindow(start_screen=ScreenId.NETWORK_DETAILS)
    qtbot.addWidget(window)

    window.network_details_screen.display_network(nets[0])
    assert window.network_details_screen.score_gauge.score < 20
    assert "CRITICAL" in window.network_details_screen.risk_badge.text()
    assert "Recommendations" in window.network_details_screen.warnings_label.text()

    window.ai_analysis_screen.update_comparison(nets)
    assert window.ai_analysis_screen.comparison_table.rowCount() == 3
    assert window.ai_analysis_screen.comparison_table.item(0, 1).text() == "Lab_WPA3"
