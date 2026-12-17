"""Render real screenshots of implemented PySide6 screens using synthetic demo data."""

from __future__ import annotations

import os
import sys
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

PROJECT_ROOT = Path(__file__).resolve().parents[1]
WIN_SRC = PROJECT_ROOT / "windows-app" / "src"
if str(WIN_SRC) not in sys.path:
    sys.path.insert(0, str(WIN_SRC))

from PySide6.QtGui import QFont, QFontDatabase
from PySide6.QtWidgets import QApplication

from core.navigation import ScreenId
from ui.main_window import MainWindow
from wifi.models import DiscoveredNetwork, ScanResultBundle


def _load_windows_fonts(app: QApplication) -> None:
    fonts_dir = Path("C:/Windows/Fonts")
    loaded_families: list[str] = []
    for fname in ("segoeui.ttf", "segoeuib.ttf", "arial.ttf", "consola.ttf"):
        fpath = fonts_dir / fname
        if fpath.exists():
            fid = QFontDatabase.addApplicationFont(str(fpath))
            if fid >= 0:
                loaded_families.extend(QFontDatabase.applicationFontFamilies(fid))
    if loaded_families:
        app.setFont(QFont(loaded_families[0], 10))


def main() -> None:
    out_dir = PROJECT_ROOT / "screenshots"
    out_dir.mkdir(parents=True, exist_ok=True)

    app = QApplication([])
    _load_windows_fonts(app)
    window = MainWindow(start_screen=ScreenId.LOGIN)
    window.resize(1380, 860)

    demo_networks = [
        DiscoveredNetwork("CampusLab-WPA3", "02:00:00:00:01:01", 92, -54, 5180, "5 GHz", 36, "WPA3", "CCMP", "WPA3-Enterprise", "Connected", "2026-12-17 16:30:00 UTC"),
        DiscoveredNetwork("HomeRouter-WPA2", "02:00:00:00:01:02", 80, -60, 5200, "5 GHz", 40, "WPA2", "CCMP", "WPA2-Personal", "Available", "2026-12-17 16:30:00 UTC"),
        DiscoveredNetwork("LegacyOffice-TKIP", "02:00:00:00:01:03", 66, -67, 2437, "2.4 GHz", 6, "WPA2", "TKIP", "WPA2-Personal", "Available", "2026-12-17 16:30:00 UTC"),
        DiscoveredNetwork("CafeHotspot-Open", "02:00:00:00:01:04", 58, -71, 2412, "2.4 GHz", 1, "Open", "None", "Open", "Available", "2026-12-17 16:30:00 UTC"),
    ]
    bundle = ScanResultBundle(
        networks=demo_networks,
        connected_ssid="CampusLab-WPA3",
        connected_bssid="02:00:00:00:01:01",
        timestamp="2026-12-17 16:30:00 UTC",
        status_message="Discovered 4 synthetic demo access points.",
    )
    window.wifi_discovery_screen.load_scan_bundle(bundle)
    window._handle_scan_completed(bundle)
    window.dashboard_screen.set_recent_activity(
        [
            {"timestamp": "2026-12-17 16:30:00 UTC", "event_type": "SCAN_COMPLETED", "status": "SUCCESS"},
            {"timestamp": "2026-12-17 16:29:15 UTC", "event_type": "LOGIN_SUCCESS", "status": "SUCCESS"},
        ]
    )
    window.profile_screen.set_username("demo_analyst")

    captures = [
        (ScreenId.LOGIN, "01_login_screen.png"),
        (ScreenId.DASHBOARD, "02_dashboard_dark.png"),
        (ScreenId.WIFI_DISCOVERY, "03_wifi_discovery.png"),
        (ScreenId.AI_ANALYSIS, "04_ai_analysis_comparison.png"),
        (ScreenId.EDUCATION_LAB, "05_education_lab.png"),
        (ScreenId.SECURITY_REPORTS, "06_security_reports.png"),
    ]

    window.show()
    for screen_id, filename in captures:
        window.navigate_to(screen_id)
        app.processEvents()
        pixmap = window.grab()
        pixmap.save(str(out_dir / filename))
        print(f"Saved {out_dir / filename}")


if __name__ == "__main__":
    main()
