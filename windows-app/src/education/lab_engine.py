"""Interactive cybersecurity learning modules A-H, fictional Wi-Fi lab, and local password analyzer."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class LearningModule:
    code: str
    title: str
    summary: str
    key_concepts: list[str]
    defensive_takeaway: str


@dataclass(frozen=True)
class FictionalLabNetwork:
    lab_id: str
    ssid: str
    protocol: str
    cipher: str
    wps_enabled: bool
    pmf_enabled: bool
    default_admin_creds: bool
    base_score: int
    risk_level: str
    scenario_brief: str
    issues: list[str]
    hardening_actions: list[str]


@dataclass(frozen=True)
class PasswordStrengthReport:
    length: int
    entropy_bits: float
    score: int
    rating: str
    weaknesses: list[str]
    improvements: list[str]


LEARNING_MODULES: tuple[LearningModule, ...] = (
    LearningModule(
        "A",
        "Wi-Fi Security Fundamentals",
        "How IEEE 802.11 networks advertise SSIDs/BSSIDs, negotiate associations, and why open RF broadcasts require encryption.",
        [
            "Beacons & Probe Responses broadcast SSID, supported rates, and security capabilities in clear RF frames.",
            "BSSID identifies the radio MAC of an access point; SSID is only a human-readable label.",
            "Passive observation alone cannot confirm upstream router integrity or client isolation.",
        ],
        "Never judge safety by SSID name or signal bars alone; verify encryption and trust boundaries.",
    ),
    LearningModule(
        "B",
        "WPA2 vs WPA3",
        "Architectural differences between WPA2's 4-way PSK handshake and WPA3's Simultaneous Authentication of Equals (SAE).",
        [
            "WPA2-PSK exposes handshake exchanges that enable offline dictionary guessing if the PSK is weak.",
            "WPA3-SAE (Dragonfly) enforces forward secrecy and resists offline password guessing.",
            "WPA3 mandates Protected Management Frames (802.11w / PMF) to reduce deauth spoofing.",
        ],
        "Enable WPA3-SAE where all client devices support it, or WPA2/WPA3 transition with a strong passphrase.",
    ),
    LearningModule(
        "C",
        "Encryption Concepts",
        "Stream vs block ciphers in wireless security: RC4/WEP, TKIP, AES-CCMP, and GCMP-256.",
        [
            "WEP uses 24-bit IVs with RC4, leading to rapid keystream reuse and key recovery.",
            "TKIP was an interim WPA1 wrapper over RC4 and is deprecated due to structural weaknesses.",
            "AES-CCMP (128-bit) and GCMP-256 provide strong authenticated encryption.",
        ],
        "Disable WEP and TKIP completely; require AES-CCMP or GCMP.",
    ),
    LearningModule(
        "D",
        "Password-Strength Analysis",
        "Why passphrase length, randomness, and entropy determine resistance against offline guessing.",
        [
            "Short 8-character common words fall quickly to modern GPU candidate testing.",
            "Each added random character multiplies search space exponentially.",
            "Four unrelated random words or 14+ mixed random characters dramatically raise entropy.",
        ],
        "Use unique 14+ character passphrases for Wi-Fi PSKs and never reuse personal account passwords.",
    ),
    LearningModule(
        "E",
        "Router Security Configuration",
        "Essential defensive controls on SOHO and campus wireless routers.",
        [
            "Change default router admin credentials and disable remote WAN management.",
            "Disable Wi-Fi Protected Setup (WPS) PIN mode to prevent PIN brute-force exposure.",
            "Apply vendor firmware updates and isolate IoT/guest devices on a separate VLAN/SSID.",
        ],
        "Harden management plane settings as rigorously as the wireless cipher.",
    ),
    LearningModule(
        "F",
        "Authentication Concepts",
        "Comparing Pre-Shared Keys (Personal) vs 802.1X/RADIUS (Enterprise) authentication.",
        [
            "Personal (PSK/SAE) shares one secret across all users on the SSID.",
            "Enterprise (802.1X/EAP-TLS) issues per-user credentials or certificates and supports instant revocation.",
        ],
        "Organizations and campuses should prefer 802.1X/RADIUS over shared PSKs.",
    ),
    LearningModule(
        "G",
        "Network Security Risks",
        "Understanding eavesdropping on Open Wi-Fi, rogue/evil-twin APs, and downgrade exposure.",
        [
            "Unencrypted Open Wi-Fi exposes non-TLS metadata and HTTP traffic to any nearby receiver.",
            "Mixed WPA/WPA2 modes can expose clients to legacy cipher negotiation.",
        ],
        "Use HTTPS + a trusted VPN on public networks and disable auto-connect to open SSIDs.",
    ),
    LearningModule(
        "H",
        "Simulated Cybersecurity Scenarios",
        "Hands-on defensive remediation drills on fictional wireless topologies.",
        [
            "Inspect simulated AP misconfigurations safely in an isolated lab.",
            "Measure security score improvements after applying each defensive control.",
        ],
        "Combine strong cryptography, PMF, firmware hygiene, and high-entropy passphrases.",
    ),
)


FICTIONAL_LAB_NETWORKS: tuple[FictionalLabNetwork, ...] = (
    FictionalLabNetwork(
        "lab-campus-wpa3",
        "LabNet-Campus-WPA3",
        "WPA3-Enterprise",
        "GCMP-256",
        wps_enabled=False,
        pmf_enabled=True,
        default_admin_creds=False,
        base_score=96,
        risk_level="Low",
        scenario_brief="Simulated university lab network running WPA3 with 802.1X and PMF enforced.",
        issues=[],
        hardening_actions=["Maintain automated firmware patching and certificate rotation."],
    ),
    FictionalLabNetwork(
        "lab-home-wpa2",
        "LabNet-Home-Router",
        "WPA2-Personal",
        "CCMP (AES)",
        wps_enabled=True,
        pmf_enabled=False,
        default_admin_creds=False,
        base_score=74,
        risk_level="Medium",
        scenario_brief="Simulated home router with AES encryption, but WPS PIN mode is left enabled.",
        issues=["WPS is enabled (PIN brute-force risk).", "PMF (802.11w) is disabled."],
        hardening_actions=["Disable WPS", "Enable PMF (802.11w)", "Upgrade to WPA3-SAE if supported"],
    ),
    FictionalLabNetwork(
        "lab-legacy-tkip",
        "LabNet-Legacy-Office",
        "WPA2-Mixed",
        "TKIP + CCMP",
        wps_enabled=True,
        pmf_enabled=False,
        default_admin_creds=True,
        base_score=44,
        risk_level="High",
        scenario_brief="Simulated small office using mixed TKIP compatibility and default admin login.",
        issues=["Deprecated TKIP cipher active", "Default router admin password", "WPS enabled"],
        hardening_actions=["Switch cipher to AES-CCMP only", "Change router admin password", "Disable WPS"],
    ),
    FictionalLabNetwork(
        "lab-wep-printer",
        "LabNet-OldPrinter-WEP",
        "WEP",
        "RC4-40",
        wps_enabled=False,
        pmf_enabled=False,
        default_admin_creds=True,
        base_score=14,
        risk_level="Critical",
        scenario_brief="Simulated legacy device bridge relying on obsolete WEP encryption.",
        issues=["Broken WEP RC4 cryptography", "Default admin credentials"],
        hardening_actions=["Replace/isolate legacy hardware", "Migrate SSID to WPA2-AES or WPA3"],
    ),
    FictionalLabNetwork(
        "lab-cafe-open",
        "LabNet-Cafe-Public",
        "Open",
        "None",
        wps_enabled=False,
        pmf_enabled=False,
        default_admin_creds=False,
        base_score=10,
        risk_level="Critical",
        scenario_brief="Simulated public coffee-shop hotspot with zero link-layer encryption.",
        issues=["Unencrypted wireless frames", "Client traffic visible passively without TLS/VPN"],
        hardening_actions=["Enable WPA3/OWE (Enhanced Open)", "Require HTTPS + VPN for sensitive work"],
    ),
)

PROTOCOL_COMPARISON_MATRIX: tuple[dict[str, str], ...] = (
    {
        "protocol": "WPA3",
        "auth": "SAE (Dragonfly) / 802.1X",
        "cipher": "AES-CCMP / GCMP-256",
        "forward_secrecy": "Yes",
        "offline_resistance": "High",
        "recommendation": "Recommended standard",
    },
    {
        "protocol": "WPA2 (AES)",
        "auth": "4-Way Handshake (PSK) / 802.1X",
        "cipher": "AES-CCMP",
        "forward_secrecy": "No (PSK)",
        "offline_resistance": "Moderate (needs 14+ char PSK)",
        "recommendation": "Acceptable with strong passphrase",
    },
    {
        "protocol": "WPA1 (TKIP)",
        "auth": "PSK + TKIP",
        "cipher": "RC4 / TKIP",
        "forward_secrecy": "No",
        "offline_resistance": "Low",
        "recommendation": "Deprecated — upgrade",
    },
    {
        "protocol": "WEP",
        "auth": "Open / Shared Key",
        "cipher": "RC4 (24-bit IV)",
        "forward_secrecy": "No",
        "offline_resistance": "Broken",
        "recommendation": "Do not use",
    },
    {
        "protocol": "Open",
        "auth": "None",
        "cipher": "None",
        "forward_secrecy": "No",
        "offline_resistance": "N/A (Unencrypted)",
        "recommendation": "Use VPN + HTTPS only",
    },
)

_COMMON_PATTERNS = {"password", "123456", "qwerty", "admin", "wifi", "letmein", "welcome", "guest"}


def analyze_local_password_strength(candidate: str) -> PasswordStrengthReport:
    """Evaluate password strength locally using entropy & pattern rules (never transmitted)."""
    length = len(candidate)
    if length == 0:
        return PasswordStrengthReport(0, 0.0, 0, "Empty", ["Enter a sample passphrase to test locally."], ["Use 14+ characters mixing upper, lower, digits, and symbols."])

    pool = 0
    has_lower = bool(re.search(r"[a-z]", candidate))
    has_upper = bool(re.search(r"[A-Z]", candidate))
    has_digit = bool(re.search(r"\d", candidate))
    has_sym = bool(re.search(r"[^A-Za-z0-9]", candidate))
    if has_lower:
        pool += 26
    if has_upper:
        pool += 26
    if has_digit:
        pool += 10
    if has_sym:
        pool += 32

    entropy = round(length * math.log2(max(1, pool)), 1)
    weaknesses: list[str] = []
    improvements: list[str] = []

    if length < 12:
        weaknesses.append("Too short (< 12 characters) — vulnerable to fast offline guessing.")
        improvements.append("Increase length to at least 14–16 characters.")
    if not (has_lower and has_upper):
        weaknesses.append("Missing mixed uppercase and lowercase letters.")
        improvements.append("Mix uppercase and lowercase characters.")
    if not has_digit:
        weaknesses.append("No numeric digits included.")
        improvements.append("Add digits or random passphrase words.")
    if not has_sym:
        weaknesses.append("No special symbols included.")
        improvements.append("Include symbols (e.g., !, #, %, @).")
    if any(p in candidate.lower() for p in _COMMON_PATTERNS):
        weaknesses.append("Contains common dictionary word or predictable pattern.")
        improvements.append("Replace dictionary words with unrelated random words.")
    if re.search(r"(.)\1\1", candidate):
        weaknesses.append("Contains repeated character sequences.")
        improvements.append("Avoid repeated characters like 'aaa' or '111'.")

    penalty = len(weaknesses) * 12
    score = max(5, min(100, int(min(100, (entropy / 85.0) * 100)) - penalty + (10 if length >= 16 else 0)))
    if any(p in candidate.lower() for p in _COMMON_PATTERNS):
        score = min(score, 35)

    if score >= 85:
        rating = "Excellent"
    elif score >= 68:
        rating = "Strong"
    elif score >= 45:
        rating = "Moderate"
    elif score >= 25:
        rating = "Weak"
    else:
        rating = "Very Weak"

    if not improvements:
        improvements.append("Strong local passphrase profile; store securely in the AES-256-GCM vault.")

    return PasswordStrengthReport(length, entropy, score, rating, weaknesses, improvements)


def simulate_scenario_remediation(
    net: FictionalLabNetwork,
    upgrade_to_wpa3: bool = False,
    disable_wps: bool = False,
    enable_pmf: bool = False,
    rotate_admin_pw: bool = False,
) -> tuple[int, str, list[str]]:
    """Simulate score improvement on a fictional network after applying defensive controls."""
    score = net.base_score
    notes: list[str] = []
    if upgrade_to_wpa3 and "WPA3" not in net.protocol:
        score = max(score, 84) + 6
        notes.append("Migrated encryption to WPA3-SAE (GCMP/CCMP).")
    if disable_wps and net.wps_enabled:
        score += 10
        notes.append("Disabled WPS PIN setup.")
    if enable_pmf and not net.pmf_enabled:
        score += 6
        notes.append("Enabled Protected Management Frames (802.11w).")
    if rotate_admin_pw and net.default_admin_creds:
        score += 12
        notes.append("Replaced default router admin password.")

    score = max(0, min(100, score))
    risk = "Low" if score >= 80 else ("Medium" if score >= 55 else ("High" if score >= 30 else "Critical"))
    if not notes:
        notes.append("Toggle one or more defensive controls above to simulate remediation.")
    return score, risk, notes
