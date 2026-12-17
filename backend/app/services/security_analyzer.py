"""Deterministic Wi-Fi security analysis engine separating Observed Facts, Inferred Risks, and Unknowns."""

from __future__ import annotations

from app.schemas.analysis import (
    NetworkAnalysisInput,
    NetworkAnalysisResult,
    NetworkComparisonResponse,
    RiskLevel,
)

ENCRYPTION_EXPLANATIONS: dict[str, str] = {
    "WPA3": (
        "WPA3 uses Simultaneous Authentication of Equals (SAE / Dragonfly) with AES-CCMP or GCMP-256, "
        "providing forward secrecy and strong resistance against offline dictionary attacks."
    ),
    "WPA2": (
        "WPA2-Personal uses a 4-way handshake with AES-CCMP (128-bit) when properly configured. "
        "While solid with a strong passphrase, offline handshake cracking is possible if a weak passphrase is used."
    ),
    "WPA": (
        "Legacy WPA (WPA1) relies on TKIP/RC4, which has known cryptographic weaknesses and is deprecated by Wi-Fi Alliance."
    ),
    "WEP": (
        "WEP uses 24-bit initialization vectors with RC4 stream ciphers that can be recovered quickly in practice; "
        "it provides virtually no modern confidentiality."
    ),
    "Open": (
        "Open networks transmit link-layer frames without Wi-Fi encryption; any nearby passive receiver can observe unencrypted traffic."
    ),
    "Unknown": (
        "The exact security suite could not be confirmed from observable beacon metadata."
    ),
}


def _canonical_protocol(raw: str) -> str:
    up = raw.strip().upper()
    if "WPA3" in up or "SAE" in up:
        return "WPA3"
    if "WPA2" in up or "RSN" in up:
        return "WPA2"
    if "WPA" in up:
        return "WPA"
    if "WEP" in up:
        return "WEP"
    if "OPEN" in up or "NONE" in up:
        return "Open"
    return "Unknown"


def _score_to_risk_level(score: int) -> RiskLevel:
    if score >= 80:
        return "Low"
    if score >= 55:
        return "Medium"
    if score >= 30:
        return "High"
    return "Critical"


def analyze_network_configuration(item: NetworkAnalysisInput) -> NetworkAnalysisResult:
    """Analyze observable Wi-Fi metadata without assuming compromise from SSID/signal/type alone."""
    proto = _canonical_protocol(item.security_protocol)
    cipher_up = item.cipher.upper()

    base_scores = {
        "WPA3": 94,
        "WPA2": 82,
        "WPA": 42,
        "WEP": 16,
        "Open": 10,
        "Unknown": 45,
    }
    score = base_scores[proto]

    observed_facts = [
        f"SSID advertised: {item.ssid}",
        f"BSSID observed: {item.bssid}",
        f"Security protocol reported: {proto} (Cipher: {item.cipher})",
        f"Signal strength observed: {item.signal_dbm} dBm",
    ]
    if item.frequency_mhz is not None:
        observed_facts.append(f"Operating frequency: {item.frequency_mhz} MHz (Channel {item.channel or 'N/A'})")
    if item.is_hidden:
        observed_facts.append("Network broadcast uses a hidden/empty SSID.")

    inferred_risks: list[str] = []
    weaknesses: list[str] = []
    recommendations: list[str] = []

    if proto == "WPA3":
        inferred_risks.append("Low protocol-level cryptographic risk based on observable SAE configuration.")
        recommendations.append("Maintain a unique, high-entropy passphrase (14+ characters) and disable WPS.")
    elif proto == "WPA2":
        if "TKIP" in cipher_up:
            score -= 22
            weaknesses.append("Deprecated TKIP cipher enabled alongside WPA2 (downgrade/weakness exposure).")
            inferred_risks.append("Elevated risk due to legacy TKIP cipher support.")
            recommendations.append("Reconfigure AP to AES-CCMP only (disable TKIP / mixed legacy mode).")
        else:
            inferred_risks.append(
                "Moderate offline dictionary exposure if router uses a short or predictable PSK (passphrase strength is unknown passively)."
            )
            recommendations.append("Upgrade to WPA3-SAE if supported, or enforce a 14+ character random passphrase.")
    elif proto == "WPA":
        weaknesses.append("Legacy WPA1 protocol relies on deprecated TKIP/RC4 cryptography.")
        inferred_risks.append("High risk of traffic decryption or session compromise against legacy WPA1.")
        recommendations.append("Migrate router immediately to WPA2-AES or WPA3.")
    elif proto == "WEP":
        weaknesses.append("Broken WEP encryption (RC4 with short IVs).")
        inferred_risks.append("Critical confidentiality risk: WEP encryption does not protect wireless data.")
        recommendations.append("Do not transmit sensitive data; replace or upgrade hardware to WPA2/WPA3.")
    elif proto == "Open":
        weaknesses.append("No link-layer wireless encryption enabled.")
        inferred_risks.append("Critical eavesdropping risk on unencrypted traffic; cannot verify AP legitimacy passively.")
        recommendations.append("Avoid untrusted Open networks or tunnel all traffic over a verified VPN + HTTPS.")
    else:
        weaknesses.append("Unrecognized or incomplete security metadata.")
        inferred_risks.append("Unable to confirm encryption strength from available scan attributes.")
        recommendations.append("Verify AP security configuration manually before connecting.")

    if item.signal_dbm < -80:
        score -= 4
        inferred_risks.append("Weak signal strength (-80 dBm or lower) may cause unstable connections, not compromise.")
    if item.frequency_mhz is not None and item.frequency_mhz < 2500:
        score -= 2
        recommendations.append("Prefer 5 GHz or 6 GHz bands where available to reduce 2.4 GHz interference.")
    if item.is_hidden:
        score -= 3
        weaknesses.append("Hidden SSID relies on obscurity and causes client probe requests.")
        recommendations.append("Enable standard SSID broadcast paired with WPA3/WPA2-AES rather than hiding the SSID.")

    score = max(0, min(100, score))
    risk_level = _score_to_risk_level(score)

    unknown_information = [
        "Router firmware patch level and administrative password strength cannot be observed passively.",
        "Whether client isolation or Protected Management Frames (PMF/802.11w) are enforced is unverified.",
        "Whether the AP is legitimate or an impersonating access point cannot be proved from SSID, signal, or security type alone.",
    ]

    return NetworkAnalysisResult(
        ssid=item.ssid,
        security_protocol=proto,
        security_score=score,
        risk_level=risk_level,
        encryption_explanation=ENCRYPTION_EXPLANATIONS[proto],
        observed_facts=observed_facts,
        inferred_risks=inferred_risks,
        unknown_information=unknown_information,
        configuration_weaknesses=weaknesses,
        recommendations=recommendations,
    )


def compare_networks(items: list[NetworkAnalysisInput]) -> NetworkComparisonResponse:
    """Evaluate and rank multiple networks side-by-side by security posture."""
    results = [analyze_network_configuration(item) for item in items]
    ranked = sorted(results, key=lambda r: r.security_score, reverse=True)
    if not ranked:
        return NetworkComparisonResponse(
            compared_count=0,
            ranked_networks=[],
            best_network_ssid=None,
            comparison_summary="No networks provided for comparison.",
        )

    best = ranked[0]
    worst = ranked[-1]
    summary = (
        f"Compared {len(ranked)} network(s). Highest observed security score: "
        f"{best.ssid} ({best.security_score}/100, {best.risk_level} risk, {best.security_protocol}). "
        f"Lowest observed security score: {worst.ssid} ({worst.security_score}/100, {worst.risk_level} risk, {worst.security_protocol})."
    )
    return NetworkComparisonResponse(
        compared_count=len(ranked),
        ranked_networks=ranked,
        best_network_ssid=best.ssid,
        comparison_summary=summary,
    )
