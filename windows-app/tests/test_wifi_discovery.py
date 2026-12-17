"""Phase 4 tests: Windows WLAN parsing, filtering, sorting, permission errors, and UI wiring."""

from __future__ import annotations

import sys
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from ui.main_window import MainWindow
from wifi.models import ScanResultBundle
from wifi.scanner import (
    WindowsWifiScanner,
    filter_and_sort_networks,
    parse_netsh_interfaces,
    parse_netsh_networks,
)

SAMPLE_INTERFACES = """
There is 1 interface on the system:
    Name                   : Wi-Fi
    State                  : connected
    SSID                   : Lab_WPA3_Net
    AP BSSID               : aa:bb:cc:dd:ee:01
"""

SAMPLE_NETWORKS = """
Interface name : Wi-Fi
There are 4 networks currently visible.

SSID 1 : Lab_WPA3_Net
    Network type            : Infrastructure
    Authentication          : WPA3-Personal
    Encryption              : CCMP
    BSSID 1                 : aa:bb:cc:dd:ee:01
         Signal             : 92%
         Radio type         : 802.11ax
         Band               : 5 GHz
         Channel            : 36

SSID 2 : Cafe_Guest_Open
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : None
    BSSID 1                 : 11:22:33:44:55:66
         Signal             : 64%
         Radio type         : 802.11n
         Band               : 2.4 GHz
         Channel            : 6

SSID 3 : Legacy_WEP_AP
    Network type            : Infrastructure
    Authentication          : Open
    Encryption              : WEP
    BSSID 1                 : 22:33:44:55:66:77
         Signal             : 40%
         Radio type         : 802.11g
         Band               : 2.4 GHz
         Channel            : 1

SSID 4 :
    Network type            : Infrastructure
    Authentication          : WPA2-Personal
    Encryption              : TKIP
    BSSID 1                 : 33:44:55:66:77:88
         Signal             : 75%
         Radio type         : 802.11ac
         Band               : 2.4 GHz
         Channel            : 11
"""


def test_parse_netsh_networks_and_connected_matching() -> None:
    conn_ssid, conn_bssid, state = parse_netsh_interfaces(SAMPLE_INTERFACES)
    assert state == "connected"
    assert conn_ssid == "Lab_WPA3_Net"
    assert conn_bssid == "aa:bb:cc:dd:ee:01"

    nets = parse_netsh_networks(SAMPLE_NETWORKS, conn_ssid, conn_bssid, discovered_at="2026-12-17 16:00:00 UTC")
    assert len(nets) == 4

    wpa3 = nets[0]
    assert wpa3.security_protocol == "WPA3"
    assert wpa3.network_status == "Connected"
    assert wpa3.frequency_mhz == 5180
    assert wpa3.channel == 36

    open_net = nets[1]
    assert open_net.security_protocol == "Open"
    assert open_net.frequency_mhz == 2437
    assert any("unencrypted" in w.lower() for w in open_net.security_warnings)

    wep_net = nets[2]
    assert wep_net.security_protocol == "WEP"
    assert wep_net.risk_hint == "High"

    hidden_tkip = nets[3]
    assert hidden_tkip.ssid == "<Hidden SSID>"
    assert hidden_tkip.security_protocol == "WPA2"
    assert any("tkip" in w.lower() for w in hidden_tkip.security_warnings)


def test_filter_and_sort_networks() -> None:
    nets = parse_netsh_networks(SAMPLE_NETWORKS)
    sorted_desc = filter_and_sort_networks(nets, descending_signal=True)
    assert [n.signal_percent for n in sorted_desc] == [92, 75, 64, 40]

    open_only = filter_and_sort_networks(nets, search_query="Cafe", protocol_filter="Open")
    assert len(open_only) == 1
    assert open_only[0].ssid == "Cafe_Guest_Open"


def test_live_windows_scanner_runs_safely() -> None:
    bundle = WindowsWifiScanner().scan()
    assert isinstance(bundle, ScanResultBundle)
    assert bundle.timestamp
    assert isinstance(bundle.networks, list)


def test_discovery_ui_updates_dashboard_and_details(qtbot) -> None:
    window = MainWindow(start_screen=ScreenId.WIFI_DISCOVERY)
    qtbot.addWidget(window)

    nets = parse_netsh_networks(SAMPLE_NETWORKS, "Lab_WPA3_Net", "aa:bb:cc:dd:ee:01")
    bundle = ScanResultBundle(
        networks=nets,
        connected_ssid="Lab_WPA3_Net",
        connected_bssid="aa:bb:cc:dd:ee:01",
        timestamp="2026-12-17 16:00:00 UTC",
        status_message="Discovered 4 visible access point(s).",
    )
    window.wifi_discovery_screen.load_scan_bundle(bundle)
    window.dashboard_screen.update_from_scan(bundle)

    assert window.wifi_discovery_screen.table.rowCount() == 4
    assert window.dashboard_screen.tile_total.value_label.text() == "4"
    assert window.dashboard_screen.tile_open.value_label.text() == "1"

    # Sorted descending by signal (92%, 75%, 64%, 40%), so row 2 is Cafe_Guest_Open (64%)
    window.wifi_discovery_screen.table.selectRow(2)
    window.wifi_discovery_screen._inspect_selected()
    assert window.current_screen == ScreenId.NETWORK_DETAILS
    assert "Cafe_Guest_Open" in window.network_details_screen.facts_label.text()
