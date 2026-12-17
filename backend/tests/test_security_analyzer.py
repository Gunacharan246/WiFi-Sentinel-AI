"""Phase 5 tests: Deterministic Wi-Fi security scoring, epistemic separation, and comparison."""

from __future__ import annotations

import sys
from pathlib import Path

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.schemas.analysis import NetworkAnalysisInput
from app.services.security_analyzer import analyze_network_configuration, compare_networks


def test_scoring_and_risk_levels_across_protocols() -> None:
    wpa3 = analyze_network_configuration(
        NetworkAnalysisInput(ssid="Campus-WPA3", security_protocol="WPA3", cipher="CCMP", signal_dbm=-52, frequency_mhz=5180, channel=36)
    )
    wpa2 = analyze_network_configuration(
        NetworkAnalysisInput(ssid="Home-WPA2", security_protocol="WPA2", cipher="CCMP", signal_dbm=-60, frequency_mhz=2437, channel=6)
    )
    wpa2_tkip = analyze_network_configuration(
        NetworkAnalysisInput(ssid="Legacy-TKIP", security_protocol="WPA2", cipher="TKIP", signal_dbm=-60, frequency_mhz=2437, channel=6)
    )
    wep = analyze_network_configuration(
        NetworkAnalysisInput(ssid="Old-WEP", security_protocol="WEP", cipher="WEP", signal_dbm=-60, frequency_mhz=2412, channel=1)
    )
    open_net = analyze_network_configuration(
        NetworkAnalysisInput(ssid="Public-Open", security_protocol="Open", cipher="None", signal_dbm=-55, frequency_mhz=2412, channel=1)
    )

    assert 90 <= wpa3.security_score <= 100 and wpa3.risk_level == "Low"
    assert 75 <= wpa2.security_score <= 85 and wpa2.risk_level == "Low"
    assert wpa2_tkip.security_score < wpa2.security_score and wpa2_tkip.risk_level == "Medium"
    assert wep.security_score < 25 and wep.risk_level == "Critical"
    assert open_net.security_score < 20 and open_net.risk_level == "Critical"


def test_epistemic_separation_never_claims_compromise_from_ssid_alone() -> None:
    # Even a suspicious-sounding SSID or strong signal must not claim confirmed compromise
    res = analyze_network_configuration(
        NetworkAnalysisInput(ssid="Free_Evil_Test_SSID", security_protocol="WPA3", cipher="CCMP", signal_dbm=-35, frequency_mhz=5180, channel=36)
    )
    assert res.observed_facts
    assert res.inferred_risks
    assert res.unknown_information
    assert any("cannot be proved" in u.lower() for u in res.unknown_information)
    assert res.risk_level == "Low"


def test_compare_networks_ranks_highest_to_lowest() -> None:
    comp = compare_networks(
        [
            NetworkAnalysisInput(ssid="OpenCafe", security_protocol="Open", cipher="None", signal_dbm=-48),
            NetworkAnalysisInput(ssid="CorpWPA3", security_protocol="WPA3", cipher="GCMP", signal_dbm=-54, frequency_mhz=5200, channel=40),
            NetworkAnalysisInput(ssid="HomeWPA2", security_protocol="WPA2", cipher="CCMP", signal_dbm=-58, frequency_mhz=2437, channel=6),
        ]
    )
    assert comp.compared_count == 3
    assert comp.best_network_ssid == "CorpWPA3"
    assert [n.ssid for n in comp.ranked_networks] == ["CorpWPA3", "HomeWPA2", "OpenCafe"]
