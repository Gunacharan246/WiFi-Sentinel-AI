"""Phase 9 tests: Cybersecurity Education Lab modules, fictional scenarios, and local password analyzer."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from education.lab_engine import (
    FICTIONAL_LAB_NETWORKS,
    LEARNING_MODULES,
    PROTOCOL_COMPARISON_MATRIX,
    analyze_local_password_strength,
    simulate_scenario_remediation,
)
from ui.main_window import MainWindow


def test_modules_a_through_h_and_fictional_lab_present() -> None:
    codes = [m.code for m in LEARNING_MODULES]
    assert codes == ["A", "B", "C", "D", "E", "F", "G", "H"]
    assert len(FICTIONAL_LAB_NETWORKS) >= 5
    assert all(net.ssid.startswith("LabNet-") for net in FICTIONAL_LAB_NETWORKS)
    assert len(PROTOCOL_COMPARISON_MATRIX) == 5


def test_local_password_strength_and_scenario_remediation() -> None:
    weak = analyze_local_password_strength("password123")
    strong = analyze_local_password_strength("Cedar#Falcon!942Quartz")
    assert weak.score < 40
    assert weak.weaknesses
    assert strong.score >= 80
    assert strong.entropy_bits > weak.entropy_bits

    legacy = next(n for n in FICTIONAL_LAB_NETWORKS if n.lab_id == "lab-legacy-tkip")
    new_score, new_risk, notes = simulate_scenario_remediation(
        legacy, upgrade_to_wpa3=True, disable_wps=True, enable_pmf=True, rotate_admin_pw=True
    )
    assert new_score > legacy.base_score
    assert new_risk == "Low"
    assert len(notes) == 4


def test_education_lab_ui_interactions(qtbot) -> None:
    window = MainWindow(start_screen=ScreenId.EDUCATION_LAB)
    qtbot.addWidget(window)
    lab = window.stack.currentWidget()

    lab.module_list.setCurrentRow(1)
    assert "WPA2 vs WPA3" in lab.mod_title.text()

    lab.lab_combo.setCurrentIndex(2)
    lab.chk_wpa3.setChecked(True)
    lab.chk_wps.setChecked(True)
    assert "Low" in lab.sim_result.text()

    lab.pw_lab_input.setText("Cedar#Falcon!942Quartz")
    assert lab.pw_strength_bar.value() >= 80
