package com.wifisentinel.ai.domain

import com.wifisentinel.ai.wifi.DiscoveredNetwork
import com.wifisentinel.ai.wifi.SecurityProtocol

data class NetworkSecurityReport(
    val ssid: String,
    val protocol: SecurityProtocol,
    val securityScore: Int,
    val riskLevel: String,
    val encryptionExplanation: String,
    val observedFacts: List<String>,
    val inferredRisks: List<String>,
    val unknownInformation: List<String>,
    val weaknesses: List<String>,
    val recommendations: List<String>
)

/**
 * Deterministic Wi-Fi security analysis engine separating observed facts,
 * inferred risks, and unknown properties.
 */
object WifiSecurityAnalyzer {

    private fun explanationFor(protocol: SecurityProtocol): String = when (protocol) {
        SecurityProtocol.WPA3 ->
            "WPA3 uses SAE (Dragonfly) with AES-CCMP/GCMP-256, providing forward secrecy and offline-attack resistance."
        SecurityProtocol.WPA2 ->
            "WPA2 uses a 4-way handshake with AES-CCMP; strong when paired with a 14+ character random passphrase."
        SecurityProtocol.WPA ->
            "Legacy WPA1 relies on deprecated TKIP/RC4 cryptography and should be upgraded."
        SecurityProtocol.WEP ->
            "WEP uses broken RC4 stream encryption with short IVs and offers virtually no confidentiality."
        SecurityProtocol.OPEN ->
            "Open networks transmit frames unencrypted; passive eavesdropping is trivial."
        SecurityProtocol.UNKNOWN ->
            "Security suite could not be confirmed from observable beacon metadata."
    }

    private fun scoreToRiskLevel(score: Int): String = when {
        score >= 80 -> "Low"
        score >= 55 -> "Medium"
        score >= 30 -> "High"
        else -> "Critical"
    }

    fun analyze(network: DiscoveredNetwork): NetworkSecurityReport {
        var score = when (network.protocol) {
            SecurityProtocol.WPA3 -> 94
            SecurityProtocol.WPA2 -> 82
            SecurityProtocol.WPA -> 42
            SecurityProtocol.WEP -> 16
            SecurityProtocol.OPEN -> 10
            SecurityProtocol.UNKNOWN -> 45
        }

        val observedFacts = listOf(
            "SSID: ${network.ssid}",
            "BSSID: ${network.bssid}",
            "Protocol: ${network.protocol.displayName} (${network.capabilitiesRaw})",
            "Signal: ${network.rssiDbm} dBm",
            "Frequency / Channel: ${network.frequencyMhz} MHz (${network.bandLabel}, Ch ${network.channel})"
        )

        val inferredRisks = mutableListOf<String>()
        val weaknesses = mutableListOf<String>()
        val recommendations = mutableListOf<String>()
        val hasTkip = network.capabilitiesRaw.contains("TKIP", ignoreCase = true)

        when (network.protocol) {
            SecurityProtocol.WPA3 -> {
                inferredRisks += "Low cryptographic risk based on observable SAE configuration."
                recommendations += "Use a unique 14+ character passphrase and keep router firmware updated."
            }
            SecurityProtocol.WPA2 -> {
                if (hasTkip) {
                    score -= 22
                    weaknesses += "Deprecated TKIP cipher detected alongside WPA2."
                    inferredRisks += "Elevated risk due to legacy TKIP compatibility."
                    recommendations += "Disable TKIP and enforce WPA2-AES (CCMP) or WPA3."
                } else {
                    inferredRisks += "Moderate offline passphrase risk if a weak PSK is configured."
                    recommendations += "Enforce a 14+ character random passphrase or upgrade to WPA3."
                }
            }
            SecurityProtocol.WPA -> {
                weaknesses += "Legacy WPA1 relies on deprecated TKIP/RC4."
                inferredRisks += "High risk of decryption against legacy WPA1."
                recommendations += "Upgrade router to WPA2-AES or WPA3."
            }
            SecurityProtocol.WEP -> {
                weaknesses += "Broken WEP encryption."
                inferredRisks += "Critical confidentiality risk: WEP does not protect traffic."
                recommendations += "Avoid sensitive data and replace hardware with WPA2/WPA3."
            }
            SecurityProtocol.OPEN -> {
                weaknesses += "No link-layer wireless encryption enabled."
                inferredRisks += "Critical eavesdropping exposure on unencrypted wireless frames."
                recommendations += "Avoid untrusted Open networks or route traffic through a verified VPN + HTTPS."
            }
            SecurityProtocol.UNKNOWN -> {
                weaknesses += "Unrecognized security metadata."
                inferredRisks += "Unable to verify encryption strength passively."
                recommendations += "Confirm AP configuration before connecting."
            }
        }

        if (network.rssiDbm < -80) {
            score -= 4
            inferredRisks += "Weak signal (-80 dBm or lower) affects stability, not compromise."
        }
        if (network.frequencyMhz in 2400..2499) {
            score -= 2
            recommendations += "Prefer 5 GHz or 6 GHz where available to minimize interference."
        }

        val clamped = score.coerceIn(0, 100)
        val unknowns = listOf(
            "Router firmware patch level and admin credentials are not observable passively.",
            "Client isolation and Protected Management Frames (PMF) are unverified.",
            "Legitimacy vs. impersonation cannot be proved from SSID, signal, or security type alone."
        )

        return NetworkSecurityReport(
            ssid = network.ssid,
            protocol = network.protocol,
            securityScore = clamped,
            riskLevel = scoreToRiskLevel(clamped),
            encryptionExplanation = explanationFor(network.protocol),
            observedFacts = observedFacts,
            inferredRisks = inferredRisks,
            unknownInformation = unknowns,
            weaknesses = weaknesses,
            recommendations = recommendations
        )
    }

    fun compare(networks: List<DiscoveredNetwork>): List<NetworkSecurityReport> =
        networks.map { analyze(it) }.sortedByDescending { it.securityScore }
}
