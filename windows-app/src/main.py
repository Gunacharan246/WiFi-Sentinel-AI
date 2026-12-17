"""Application entrypoint for WiFi Sentinel AI Windows Desktop."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parent
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from PySide6.QtWidgets import QApplication

from core.navigation import ScreenId
from ui.main_window import MainWindow


def main() -> int:
    parser = argparse.ArgumentParser(description="WiFi Sentinel AI Windows Desktop")
    parser.add_argument("--headless-check", action="store_true", help="Instantiate window and exit cleanly.")
    args = parser.parse_args()

    app = QApplication(sys.argv)
    window = MainWindow(start_screen=ScreenId.SPLASH)
    if args.headless_check:
        window.navigate_to(ScreenId.DASHBOARD)
        return 0
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
