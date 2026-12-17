"""Automated UI and navigation tests for Windows PySide6 Phase 2 foundation."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import SCREEN_REGISTRY, ScreenId
from core.theme import build_stylesheet, get_palette
from ui.components.widgets import ErrorStateWidget, RiskBadge, SecurityScoreGauge
from ui.main_window import MainWindow


def test_all_16_screens_registered() -> None:
    assert len(SCREEN_REGISTRY) == 16
    assert len({spec.screen_id for spec in SCREEN_REGISTRY}) == 16


def test_theme_tokens_and_qss_generation() -> None:
    dark = get_palette("dark")
    light = get_palette("light")
    assert dark.background == "#060B18"
    assert light.background == "#F1F5F9"
    assert "#060B18" in build_stylesheet("dark")
    assert "#F1F5F9" in build_stylesheet("light")


def test_main_window_navigates_all_16_screens(qtbot) -> None:
    window = MainWindow(start_screen=ScreenId.SPLASH)
    qtbot.addWidget(window)

    assert window.current_screen == ScreenId.SPLASH
    assert window.sidebar.isHidden()

    for spec in SCREEN_REGISTRY:
        window.navigate_to(spec.screen_id)
        assert window.current_screen == spec.screen_id
        assert window.sidebar.isHidden() is (not spec.requires_chrome)


def test_theme_toggle_and_widgets(qtbot) -> None:
    window = MainWindow(start_screen=ScreenId.DASHBOARD)
    qtbot.addWidget(window)

    assert window.theme_mode == "dark"
    window.toggle_theme()
    assert window.theme_mode == "light"
    assert "Light" in window.theme_btn.text()

    gauge = SecurityScoreGauge(score=92)
    qtbot.addWidget(gauge)
    assert gauge.score == 92

    badge = RiskBadge("Critical")
    qtbot.addWidget(badge)
    assert "CRITICAL" in badge.text()

    err = ErrorStateWidget("Scan Blocked", "Permission required")
    qtbot.addWidget(err)
    triggered = []
    err.retry_requested.connect(lambda: triggered.append(True))
    with qtbot.waitSignal(err.retry_requested, timeout=1000):
        err.findChild(type(window.theme_btn)).click()
    assert triggered == [True]
