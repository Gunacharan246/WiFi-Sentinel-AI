"""Phase 7 tests: Authorized connection manager, confirmation gates, XML sanitization, and UI."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from ui.main_window import MainWindow
from wifi.connection_manager import (
    WindowsConnectionManager,
    build_wlan_profile_xml,
    parse_netsh_profiles,
)
from wifi.models import DiscoveredNetwork


def _sample_wpa3() -> DiscoveredNetwork:
    return DiscoveredNetwork(
        "Campus&Lab", "aa:bb:cc:dd:ee:01", 88, -56, 5180, "5 GHz", 36, "WPA3", "CCMP", "WPA3-Personal", "Available", "2026-12-17"
    )


def test_xml_profile_escaping_and_validation() -> None:
    xml = build_wlan_profile_xml("Campus&Lab", "WPA3", "Pass<Word>&123")
    assert "Campus&amp;Lab" in xml
    assert "Pass&lt;Word&gt;&amp;123" in xml
    assert "<authentication>WPA3SAE</authentication>" in xml

    with pytest.raises(ValueError):
        build_wlan_profile_xml("Campus&Lab", "WPA2", "")
    with pytest.raises(ValueError):
        build_wlan_profile_xml("Legacy", "WEP", "12345")


def test_connection_requires_explicit_user_confirmation_and_never_extracts_keys() -> None:
    invoked_cmds: list[list[str]] = []

    def fake_runner(cmd, **_kwargs):
        invoked_cmds.append(cmd)
        if "profiles" in cmd:
            return subprocess.CompletedProcess(cmd, 0, "    All User Profile     : HomeNet\n", "")
        return subprocess.CompletedProcess(cmd, 0, "OK", "")

    mgr = WindowsConnectionManager(runner=fake_runner)
    net = _sample_wpa3()

    # Unauthorized / unconfirmed connection MUST be blocked before calling netsh
    denied = mgr.connect(net, "MySecretPass123", user_confirmed=False)
    assert not denied.success
    assert denied.status == "Authorization Required"
    assert invoked_cmds == []

    # Empty passphrase on WPA3 MUST be blocked
    empty_pw = mgr.connect(net, "", user_confirmed=True)
    assert not empty_pw.success
    assert invoked_cmds == []

    # Confirmed authorized connection succeeds and temp XML is cleaned up
    ok = mgr.connect(net, "MySecretPass123", user_confirmed=True)
    assert ok.success
    assert any("add" in c and "profile" in c for c in invoked_cmds)
    assert any("connect" in c for c in invoked_cmds)

    profiles = mgr.list_authorized_networks()
    assert {p.ssid for p in profiles} == {"Campus&Lab", "HomeNet"}
    assert all("key=clear" not in " ".join(c).lower() for c in invoked_cmds)


def test_parse_profiles_and_ui_handoff(qtbot) -> None:
    names = parse_netsh_profiles("    All User Profile     : Office_5G\n    All User Profile     : Lab_WiFi\n")
    assert names == ["Office_5G", "Lab_WiFi"]

    called = []

    def fake_runner(cmd, **_kwargs):
        called.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "OK", "")

    window = MainWindow(start_screen=ScreenId.CONNECTION_MANAGER)
    qtbot.addWidget(window)
    window.connection_manager_screen.conn_manager = WindowsConnectionManager(runner=fake_runner)
    net = _sample_wpa3()
    window.connection_manager_screen.set_discovered_networks([net], selected_ssid=net.ssid)

    # Clicking Connect without confirmation checkbox must refuse
    window.connection_manager_screen.passphrase_input.setText("AuthorizedKey#123")
    window.connection_manager_screen.confirm_checkbox.setChecked(False)
    window.connection_manager_screen._handle_connect()
    assert "Authorization Required" in window.connection_manager_screen.connect_feedback.text()
    assert called == []

    # With confirmation checked, initiates connection & clears passphrase input
    window.connection_manager_screen.passphrase_input.setText("AuthorizedKey#123")
    window.connection_manager_screen.confirm_checkbox.setChecked(True)
    window.connection_manager_screen._handle_connect()
    assert "Connecting" in window.connection_manager_screen.connect_feedback.text()
    assert window.connection_manager_screen.passphrase_input.text() == ""
