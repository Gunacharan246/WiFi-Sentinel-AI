package com.wifisentinel.ai.wifi

enum class SecurityProtocol(val displayName: String) {
    WPA3("WPA3"),
    WPA2("WPA2"),
    WPA("WPA"),
    WEP("WEP"),
    OPEN("Open"),
    UNKNOWN("Unknown")
}

enum class ScanState {
    IDLE,
    SUCCESS,
    THROTTLED_CACHED,
    PERMISSION_REQUIRED,
    LOCATION_DISABLED,
    WIFI_DISABLED
}

data class DiscoveredNetwork(
    val ssid: String,
    val bssid: String,
    val rssiDbm: Int,
    val frequencyMhz: Int,
    val channel: Int,
    val protocol: SecurityProtocol,
    val capabilitiesRaw: String,
    val status: String,
    val discoveryTimestampMs: Long,
    val securityWarnings: List<String> = emptyList()
) {
    val bandLabel: String
        get() = when {
            frequencyMhz in 2400..2500 -> "2.4 GHz"
            frequencyMhz in 5000..5900 -> "5 GHz"
            frequencyMhz >= 5925 -> "6 GHz"
            else -> "Unknown"
        }

    val riskHint: String
        get() = when (protocol) {
            SecurityProtocol.OPEN -> "Critical"
            SecurityProtocol.WEP, SecurityProtocol.WPA -> "High"
            SecurityProtocol.WPA2, SecurityProtocol.WPA3 ->
                if (capabilitiesRaw.contains("TKIP", ignoreCase = true)) "High" else "Low"
            SecurityProtocol.UNKNOWN -> "Medium"
        }
}

data class WifiScanBundle(
    val networks: List<DiscoveredNetwork>,
    val state: ScanState,
    val statusMessage: String,
    val timestampMs: Long
)
