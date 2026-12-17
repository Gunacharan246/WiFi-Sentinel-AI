package com.wifisentinel.ai.wifi

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.LocationManager
import android.net.wifi.ScanResult
import android.net.wifi.WifiManager
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * OS-compliant Android Wi-Fi discovery manager.
 * Respects runtime permissions, Location requirements, and Android scan throttling.
 */
object WifiScannerManager {

    fun requiredPermissions(): Array<String> =
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            arrayOf(Manifest.permission.NEARBY_WIFI_DEVICES, Manifest.permission.ACCESS_FINE_LOCATION)
        } else {
            arrayOf(Manifest.permission.ACCESS_FINE_LOCATION)
        }

    fun hasScanPermission(context: Context): Boolean {
        val hasFine = ContextCompat.checkSelfPermission(
            context, Manifest.permission.ACCESS_FINE_LOCATION
        ) == PackageManager.PERMISSION_GRANTED
        val hasNearby = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context, Manifest.permission.NEARBY_WIFI_DEVICES
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
        return hasFine || hasNearby
    }

    fun isLocationEnabled(context: Context): Boolean {
        val lm = context.getSystemService(Context.LOCATION_SERVICE) as? LocationManager ?: return false
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            lm.isLocationEnabled
        } else {
            @Suppress("DEPRECATION")
            lm.isProviderEnabled(LocationManager.GPS_PROVIDER) ||
                lm.isProviderEnabled(LocationManager.NETWORK_PROVIDER)
        }
    }

    fun parseSecurityProtocol(capabilities: String): SecurityProtocol {
        val cap = capabilities.uppercase()
        return when {
            cap.contains("SAE") || cap.contains("WPA3") -> SecurityProtocol.WPA3
            cap.contains("WPA2") || cap.contains("RSN") -> SecurityProtocol.WPA2
            cap.contains("WPA") -> SecurityProtocol.WPA
            cap.contains("WEP") -> SecurityProtocol.WEP
            else -> SecurityProtocol.OPEN
        }
    }

    fun frequencyToChannel(frequencyMhz: Int): Int = when {
        frequencyMhz == 2484 -> 14
        frequencyMhz in 2412..2472 -> (frequencyMhz - 2407) / 5
        frequencyMhz in 5180..5885 -> (frequencyMhz - 5000) / 5
        frequencyMhz in 5955..7115 -> (frequencyMhz - 5950) / 5
        else -> 0
    }

    fun buildWarnings(protocol: SecurityProtocol, capabilities: String, isHidden: Boolean): List<String> {
        val warnings = mutableListOf<String>()
        when (protocol) {
            SecurityProtocol.OPEN -> warnings += "Open network: wireless traffic is unencrypted."
            SecurityProtocol.WEP -> warnings += "Legacy WEP protocol: cryptographically broken."
            SecurityProtocol.WPA -> warnings += "Legacy WPA (WPA1): upgrade to WPA2-AES or WPA3."
            else -> {}
        }
        if (capabilities.contains("TKIP", ignoreCase = true)) {
            warnings += "Deprecated TKIP cipher detected; prefer CCMP/AES."
        }
        if (isHidden) {
            warnings += "Hidden SSID broadcast."
        }
        return warnings
    }

    @SuppressLint("MissingPermission")
    @Suppress("DEPRECATION")
    fun scan(context: Context): WifiScanBundle {
        val now = System.currentTimeMillis()
        if (!hasScanPermission(context)) {
            return WifiScanBundle(
                emptyList(),
                ScanState.PERMISSION_REQUIRED,
                "Grant Nearby Wi-Fi / Location permission to scan nearby networks.",
                now
            )
        }
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU && !isLocationEnabled(context)) {
            return WifiScanBundle(
                emptyList(),
                ScanState.LOCATION_DISABLED,
                "Enable device Location services as required by Android OS for Wi-Fi scans.",
                now
            )
        }

        val wifiManager = context.applicationContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            ?: return WifiScanBundle(emptyList(), ScanState.WIFI_DISABLED, "Wi-Fi service unavailable.", now)

        if (!wifiManager.isWifiEnabled) {
            return WifiScanBundle(emptyList(), ScanState.WIFI_DISABLED, "Wi-Fi is turned off.", now)
        }

        val freshStarted = wifiManager.startScan()
        val connectedBssid = wifiManager.connectionInfo?.bssid?.lowercase()
        val mapped = wifiManager.scanResults.orEmpty().map { sr ->
            toDiscoveredNetwork(sr, connectedBssid, now, isCached = !freshStarted)
        }

        val state = if (freshStarted) ScanState.SUCCESS else ScanState.THROTTLED_CACHED
        val msg = if (freshStarted) {
            "Discovered ${mapped.size} network(s)."
        } else {
            "OS scan throttled; displaying ${mapped.size} cached scan result(s)."
        }
        return WifiScanBundle(mapped, state, msg, now)
    }

    private fun toDiscoveredNetwork(
        sr: ScanResult,
        connectedBssid: String?,
        nowMs: Long,
        isCached: Boolean
    ): DiscoveredNetwork {
        @Suppress("DEPRECATION")
        val rawSsid = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            sr.wifiSsid?.toString()?.trim('"') ?: ""
        } else {
            sr.SSID ?: ""
        }
        val isHidden = rawSsid.isBlank()
        val protocol = parseSecurityProtocol(sr.capabilities ?: "")
        val bssid = (sr.BSSID ?: "Unavailable").lowercase()
        val status = when {
            connectedBssid != null && bssid == connectedBssid -> "Connected"
            isCached -> "Cached"
            else -> "Available"
        }
        return DiscoveredNetwork(
            ssid = if (isHidden) "<Hidden SSID>" else rawSsid,
            bssid = bssid,
            rssiDbm = sr.level,
            frequencyMhz = sr.frequency,
            channel = frequencyToChannel(sr.frequency),
            protocol = protocol,
            capabilitiesRaw = sr.capabilities ?: "",
            status = status,
            discoveryTimestampMs = nowMs,
            securityWarnings = buildWarnings(protocol, sr.capabilities ?: "", isHidden)
        )
    }

    fun filterAndSort(
        networks: List<DiscoveredNetwork>,
        query: String,
        protocolFilter: SecurityProtocol? = null,
        descendingSignal: Boolean = true
    ): List<DiscoveredNetwork> {
        val q = query.trim().lowercase()
        val filtered = networks.filter { net ->
            (q.isEmpty() || net.ssid.lowercase().contains(q) || net.bssid.lowercase().contains(q)) &&
                (protocolFilter == null || net.protocol == protocolFilter)
        }
        return if (descendingSignal) {
            filtered.sortedByDescending { it.rssiDbm }
        } else {
            filtered.sortedBy { it.rssiDbm }
        }
    }
}
