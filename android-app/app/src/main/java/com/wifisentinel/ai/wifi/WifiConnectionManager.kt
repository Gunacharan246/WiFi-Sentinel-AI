package com.wifisentinel.ai.wifi

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.net.wifi.WifiNetworkSpecifier
import android.os.Build

data class AuthorizedNetworkRecord(
    val ssid: String,
    val protocol: SecurityProtocol,
    val addedTimestampMs: Long
)

data class ConnectionAttemptResult(
    val accepted: Boolean,
    val status: String,
    val message: String
)

/**
 * OS-compliant Android Wi-Fi connection manager using WifiNetworkSpecifier.
 * Requires explicit user confirmation and manually entered authorized credentials.
 * Never attempts cracking, guessing, or unauthorized OS credential extraction.
 */
object WifiConnectionManager {

    private var activeCallback: ConnectivityManager.NetworkCallback? = null

    fun validateConnectionRequest(
        network: DiscoveredNetwork,
        passphrase: String,
        userConfirmed: Boolean
    ): ConnectionAttemptResult? {
        if (!userConfirmed) {
            return ConnectionAttemptResult(
                accepted = false,
                status = "Authorization Required",
                message = "Explicit user confirmation is required before connecting."
            )
        }
        if (network.ssid.isBlank() || network.ssid == "<Hidden SSID>") {
            return ConnectionAttemptResult(
                accepted = false,
                status = "Validation Failed",
                message = "A valid visible SSID is required."
            )
        }
        if (network.protocol in listOf(SecurityProtocol.WPA2, SecurityProtocol.WPA3) && passphrase.isEmpty()) {
            return ConnectionAttemptResult(
                accepted = false,
                status = "Validation Failed",
                message = "Authorized passphrase is required for ${network.protocol.displayName}."
            )
        }
        return null
    }

    fun connect(
        context: Context,
        network: DiscoveredNetwork,
        passphrase: String,
        userConfirmed: Boolean,
        onStatusChanged: (ConnectionAttemptResult) -> Unit
    ): ConnectionAttemptResult {
        validateConnectionRequest(network, passphrase, userConfirmed)?.let { rejection ->
            onStatusChanged(rejection)
            return rejection
        }

        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) {
            val unsupported = ConnectionAttemptResult(
                false,
                "OS Version Notice",
                "WifiNetworkSpecifier requires Android 10 (API 29) or higher."
            )
            onStatusChanged(unsupported)
            return unsupported
        }

        val specifierBuilder = WifiNetworkSpecifier.Builder().setSsid(network.ssid)
        when (network.protocol) {
            SecurityProtocol.WPA3 -> specifierBuilder.setWpa3Passphrase(passphrase)
            SecurityProtocol.WPA2 -> specifierBuilder.setWpa2Passphrase(passphrase)
            SecurityProtocol.OPEN -> Unit
            else -> {
                val blocked = ConnectionAttemptResult(
                    false,
                    "Unsupported Protocol",
                    "Automated connection disabled for legacy ${network.protocol.displayName}."
                )
                onStatusChanged(blocked)
                return blocked
            }
        }

        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
            ?: return ConnectionAttemptResult(false, "Unavailable", "ConnectivityManager unavailable.")

        disconnect(context)

        val request = NetworkRequest.Builder()
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .setNetworkSpecifier(specifierBuilder.build())
            .build()

        val callback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(net: Network) {
                cm.bindProcessToNetwork(net)
                onStatusChanged(ConnectionAttemptResult(true, "Connected", "Connected to ${network.ssid}."))
            }

            override fun onUnavailable() {
                onStatusChanged(ConnectionAttemptResult(false, "Unavailable", "User cancelled or network unavailable."))
            }

            override fun onLost(net: Network) {
                cm.bindProcessToNetwork(null)
                onStatusChanged(ConnectionAttemptResult(false, "Disconnected", "Disconnected from ${network.ssid}."))
            }
        }

        activeCallback = callback
        cm.requestNetwork(request, callback)
        return ConnectionAttemptResult(true, "Connecting", "System prompt requested for ${network.ssid}.")
    }

    fun disconnect(context: Context): ConnectionAttemptResult {
        val cm = context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
        if (cm != null) {
            cm.bindProcessToNetwork(null)
            activeCallback?.let { cb ->
                runCatching { cm.unregisterNetworkCallback(cb) }
            }
        }
        activeCallback = null
        return ConnectionAttemptResult(true, "Disconnected", "Disconnected from active network request.")
    }
}
