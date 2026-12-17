package com.wifisentinel.ai

import com.wifisentinel.ai.domain.WifiSecurityAnalyzer
import com.wifisentinel.ai.wifi.DiscoveredNetwork
import com.wifisentinel.ai.wifi.SecurityProtocol
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiSecurityAnalyzerTest {
    @Test
    fun scoresAndRanksProtocolsCorrectly() {
        val wpa3 = DiscoveredNetwork("Home_WPA3", "aa:01", -50, 5180, 36, SecurityProtocol.WPA3, "[WPA3-SAE]", "Available", 1L)
        val wpa2Tkip = DiscoveredNetwork("Mixed_TKIP", "aa:02", -55, 2437, 6, SecurityProtocol.WPA2, "[WPA2-PSK-TKIP]", "Available", 1L)
        val openNet = DiscoveredNetwork("Free_Cafe", "aa:03", -45, 2412, 1, SecurityProtocol.OPEN, "[ESS]", "Available", 1L)

        val ranked = WifiSecurityAnalyzer.compare(listOf(openNet, wpa2Tkip, wpa3))
        assertEquals("Home_WPA3", ranked[0].ssid)
        assertEquals("Low", ranked[0].riskLevel)
        assertEquals("Mixed_TKIP", ranked[1].ssid)
        assertEquals("Free_Cafe", ranked[2].ssid)
        assertEquals("Critical", ranked[2].riskLevel)
        assertTrue(ranked[2].unknownInformation.isNotEmpty())
    }
}
