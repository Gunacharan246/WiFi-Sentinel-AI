package com.wifisentinel.ai.domain

import kotlin.math.log2

data class LearningModule(
    val code: String,
    val title: String,
    val summary: String,
    val takeaway: String
)

data class FictionalLabNetwork(
    val id: String,
    val ssid: String,
    val protocol: String,
    val cipher: String,
    val baseScore: Int,
    val riskLevel: String,
    val scenarioBrief: String
)

data class PasswordStrengthReport(
    val length: Int,
    val entropyBits: Double,
    val score: Int,
    val rating: String,
    val weaknesses: List<String>,
    val improvements: List<String>
)

/**
 * Interactive Cybersecurity Education Lab using strictly fictional networks
 * and local password strength evaluation (zero real-world cracking).
 */
object EducationLabEngine {

    val modules: List<LearningModule> = listOf(
        LearningModule("A", "Wi-Fi Security Fundamentals", "SSID/BSSID beacons, 802.11 frames, and RF visibility.", "Never trust a network solely by SSID or signal bars."),
        LearningModule("B", "WPA2 vs WPA3", "4-way handshake vs SAE (Dragonfly) & forward secrecy.", "Prefer WPA3-SAE with PMF enabled."),
        LearningModule("C", "Encryption Concepts", "Why WEP/RC4 and TKIP are deprecated vs AES-CCMP & GCMP-256.", "Enforce AES-CCMP or GCMP only."),
        LearningModule("D", "Password-Strength Analysis", "Entropy bits, length, and offline dictionary resistance.", "Use unique 14+ char random passphrases."),
        LearningModule("E", "Router Security Configuration", "Disable WPS, update firmware, isolate guest/IoT VLANs.", "Harden router management as well as wireless ciphers."),
        LearningModule("F", "Authentication Concepts", "Personal PSK/SAE vs Enterprise 802.1X/RADIUS.", "Use 802.1X/RADIUS in multi-user organizations."),
        LearningModule("G", "Network Security Risks", "Open network eavesdropping, downgrade & rogue AP concepts.", "Use HTTPS + verified VPN on untrusted hotspots."),
        LearningModule("H", "Simulated Cybersecurity Scenarios", "Practice hardening fictional Wi-Fi topologies safely.", "Combine strong crypto, PMF, and router hygiene.")
    )

    val fictionalNetworks: List<FictionalLabNetwork> = listOf(
        FictionalLabNetwork("lab-wpa3", "LabNet-Campus-WPA3", "WPA3-Enterprise", "GCMP-256", 96, "Low", "Modern campus lab with 802.1X and PMF."),
        FictionalLabNetwork("lab-home", "LabNet-Home-Router", "WPA2-Personal", "CCMP", 74, "Medium", "AES enabled, but WPS PIN mode is still active."),
        FictionalLabNetwork("lab-tkip", "LabNet-Legacy-Office", "WPA2-Mixed", "TKIP + CCMP", 44, "High", "Legacy TKIP mode + default router admin password."),
        FictionalLabNetwork("lab-wep", "LabNet-OldPrinter-WEP", "WEP", "RC4-40", 14, "Critical", "Obsolete WEP cipher on legacy bridge."),
        FictionalLabNetwork("lab-open", "LabNet-Cafe-Public", "Open", "None", 10, "Critical", "Unencrypted public hotspot.")
    )

    private val commonPatterns = setOf("password", "123456", "qwerty", "admin", "wifi", "letmein", "guest")

    fun analyzePasswordStrengthLocal(candidate: String): PasswordStrengthReport {
        val len = candidate.length
        if (len == 0) {
            return PasswordStrengthReport(0, 0.0, 0, "Empty", listOf("Enter a test passphrase."), listOf("Use 14+ characters."))
        }
        val hasLower = candidate.any { it.isLowerCase() }
        val hasUpper = candidate.any { it.isUpperCase() }
        val hasDigit = candidate.any { it.isDigit() }
        val hasSym = candidate.any { !it.isLetterOrDigit() }

        var pool = 0
        if (hasLower) pool += 26
        if (hasUpper) pool += 26
        if (hasDigit) pool += 10
        if (hasSym) pool += 32

        val entropy = ((len * log2(pool.coerceAtLeast(1).toDouble())) * 10.0).toInt() / 10.0
        val weaknesses = mutableListOf<String>()
        val improvements = mutableListOf<String>()

        if (len < 12) {
            weaknesses += "Too short (< 12 characters)."
            improvements += "Increase length to 14–16+ characters."
        }
        if (!(hasLower && hasUpper)) {
            weaknesses += "Missing mixed case letters."
            improvements += "Mix uppercase and lowercase letters."
        }
        if (!hasDigit) {
            weaknesses += "No digits included."
            improvements += "Include numbers."
        }
        if (!hasSym) {
            weaknesses += "No symbols included."
            improvements += "Include special symbols."
        }
        val lower = candidate.lowercase()
        val hasCommon = commonPatterns.any { lower.contains(it) }
        if (hasCommon) {
            weaknesses += "Contains predictable dictionary pattern."
            improvements += "Avoid common words."
        }

        var score = ((entropy / 85.0) * 100.0).toInt().coerceIn(0, 100) - weaknesses.size * 12 + if (len >= 16) 10 else 0
        if (hasCommon) score = minOf(score, 35)
        score = score.coerceIn(5, 100)

        val rating = when {
            score >= 85 -> "Excellent"
            score >= 68 -> "Strong"
            score >= 45 -> "Moderate"
            score >= 25 -> "Weak"
            else -> "Very Weak"
        }
        if (improvements.isEmpty()) {
            improvements += "Strong passphrase profile; store in AES-256-GCM vault."
        }
        return PasswordStrengthReport(len, entropy, score, rating, weaknesses, improvements)
    }

    fun simulateHardening(net: FictionalLabNetwork, upgradeWpa3: Boolean, disableWps: Boolean, enablePmf: Boolean): Pair<Int, String> {
        var score = net.baseScore
        if (upgradeWpa3 && !net.protocol.contains("WPA3")) score = maxOf(score, 84) + 6
        if (disableWps) score += 8
        if (enablePmf) score += 6
        val clamped = score.coerceIn(0, 100)
        val risk = when {
            clamped >= 80 -> "Low"
            clamped >= 55 -> "Medium"
            clamped >= 30 -> "High"
            else -> "Critical"
        }
        return clamped to risk
    }
}
