package com.wifisentinel.ai

import com.wifisentinel.ai.wifi.DiscoveredNetwork
import com.wifisentinel.ai.wifi.SecurityProtocol
import com.wifisentinel.ai.wifi.WifiConnectionManager
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class WifiConnectionManagerTest {
    private val wpa2 = DiscoveredNetwork(
        "Home_WPA2", "aa:bb:cc:11:22:33", -55, 5180, 36, SecurityProtocol.WPA2, "[WPA2-PSK-CCMP]", "Available", 1L
    )

    @Test
    fun rejectsUnconfirmedOrEmptyPassphraseConnections() {
        val unconfirmed = WifiConnectionManager.validateConnectionRequest(wpa2, "StrongPass#123", userConfirmed = false)
        assertNotNull(unconfirmed)
        assertFalse(unconfirmed!!.accepted)

        val emptyPw = WifiConnectionManager.validateConnectionRequest(wpa2, "", userConfirmed = true)
        assertNotNull(emptyPw)
        assertFalse(emptyPw!!.accepted)

        val valid = WifiConnectionManager.validateConnectionRequest(wpa2, "StrongPass#123", userConfirmed = true)
        assertNull(valid)
    }
}
