"""Windows local Wi-Fi security analysis engine matching backend epistemic rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from wifi.models import DiscoveredNetwork

ENCRYPTION_EXPLANATIONS: dict[str, str] = {
    "WPA3": (
        "WPA3 uses Simultaneous Authentication of Equals (SAE) with AES-CCMP or GCMP-256, "
        "providing forward secrecy and strong protection against offline dictionary attacks."
    ),
    "WPA2": (
        "WPA2-Personal uses a 4-way handshake with AES-CCMP. Secure with a strong 14+ character passphrase, "
        "though offline dictionary attacks remain possible against weak passphrases."
    ),
    "WPA": "Legacy WPA1 relies on deprecated TKIP/RC4 cryptography and should be upgraded.",
    "WEP": "WEP uses broken RC4 stream encryption with short IVs and offers virtually no confidentiality.",
    "Open": "Open networks transmit frames unencrypted over the air; passive eavesdropping is trivial.",
    "Unknown": "Security protocol could not be confirmed from observable beacon data.",
}


@dataclass(frozen=True)
class NetworkSecurityReport:
    ssid: str
    protocol: str
    security_score: int
    risk_level: str
    encryption_explanation: str
    observed_facts: list[str]
    inferred_risks: list[str]
    unknown_information: list[str]
    weaknesses: list[str]
    recommendations: list[str]


def _score_to_risk(score: int) -> str:
    if score >= 80:
        return "Low"
    if score >= 55:
        return "Medium"
    if score >= 30:
        return "High"
    return "Critical"


def analyze_network(net: DiscoveredNetwork) -> NetworkSecurityReport:
    """Analyze observable network fields without assuming compromise from SSID/signal/type alone."""
    proto = net.security_protocol
    cipher_up = net.cipher.upper()
    base = {"WPA3": 94, "WPA2": 82, "WPA": 42, "WEP": 16, "Open": 10}.get(proto, 45)
    score = base

    observed_facts = [
        f"SSID: {net.ssid}",
        f"BSSID: {net.bssid}",
        f"Protocol & Cipher: {proto} (Auth: {net.auth_raw}, Cipher: {net.cipher})",
        f"Signal Strength: {net.signal_percent}% ({net.signal_dbm} dBm)",
        f"Band / Frequency / Channel: {net.band} / {net.frequency_mhz or 'N/A'} MHz / Ch {net.channel or 'N/A'}",
        f"Status & Timestamp: {net.network_status} at {net.discovery_timestamp}",
    ]

    inferred_risks: list[str] = []
    weaknesses: list[str] = []
    recommendations: list[str] = []

    if proto == "WPA3":
        inferred_risks.append("Low protocol-level cryptographic risk from observed SAE configuration.")
        recommendations.append("Keep router firmware updated and use a unique 14+ character passphrase.")
    elif proto == "WPA2":
        if "TKIP" in cipher_up:
            score -= 22
            weaknesses.append("Deprecated TKIP cipher enabled alongside WPA2.")
            inferred_risks.append("Elevated risk from legacy TKIP compatibility mode.")
            recommendations.append("Disable TKIP and enforce WPA2-AES (CCMP) or WPA3-SAE.")
        else:
            inferred_risks.append("Moderate offline passphrase risk if a short/common PSK is configured.")
            recommendations.append("Use a 14+ character random passphrase or upgrade to WPA3 where supported.")
    elif proto == "WPA":
        weaknesses.append("Deprecated WPA1 protocol using TKIP/RC4.")
        inferred_risks.append("High confidentiality risk under legacy WPA1.")
        recommendations.append("Upgrade router security mode to WPA2-AES or WPA3.")
    elif proto == "WEP":
        weaknesses.append("Cryptographically broken WEP protocol.")
        inferred_risks.append("Critical confidentiality risk: WEP can be broken rapidly.")
        recommendations.append("Avoid sensitive traffic and replace WEP hardware immediately.")
    elif proto == "Open":
        weaknesses.append("No link-layer wireless encryption enabled.")
        inferred_risks.append("Critical eavesdropping exposure on unencrypted traffic.")
        recommendations.append("Use a trusted VPN and HTTPS-only connections if access is authorized.")
    else:
        weaknesses.append("Unrecognized security protocol metadata.")
        inferred_risks.append("Encryption strength cannot be verified from scan metadata.")
        recommendations.append("Verify router security settings before connecting.")

    if net.signal_dbm < -80:
        score -= 4
        inferred_risks.append("Low RSSI may affect link stability (does not imply compromise).")
    if net.frequency_mhz is not None and net.frequency_mhz < 2500:
        score -= 2
        recommendations.append("Use 5 GHz or 6 GHz when available for lower interference.")
    if net.ssid == "<Hidden SSID>":
        score -= 3
        weaknesses.append("Hidden SSID relies on obscurity rather than cryptography.")
        recommendations.append("Broadcast SSID with WPA3/WPA2-AES instead of hiding it.")

    score = max(0, min(100, score))
    unknown_information = [
        "Router firmware patch state and admin credentials are not observable passively.",
        "Client isolation and Protected Management Frames (PMF) enforcement are unverified.",
        "AP legitimacy vs. evil-twin impersonation cannot be confirmed from SSID, signal, or security type alone.",
    ]

    return NetworkSecurityReport(
        ssid=net.ssid,
        protocol=proto,
        security_score=score,
        risk_level=_score_to_risk(score),
        encryption_explanation=ENCRYPTION_EXPLANATIONS.get(proto, ENCRYPTION_EXPLANATIONS["Unknown"]),
        observed_facts=observed_facts,
        inferred_risks=inferred_risks,
        unknown_information=unknown_information,
        weaknesses=weaknesses,
        recommendations=recommendations,
    )


def compare_discovered_networks(networks: Sequence[DiscoveredNetwork]) -> list[NetworkSecurityReport]:
    """Analyze and rank discovered networks from highest to lowest security score."""
    reports = [analyze_network(n) for n in networks]
    return sorted(reports, key=lambda r: r.security_score, reverse=True)
