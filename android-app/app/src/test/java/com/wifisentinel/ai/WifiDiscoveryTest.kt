package com.wifisentinel.ai

import com.wifisentinel.ai.wifi.DiscoveredNetwork
import com.wifisentinel.ai.wifi.SecurityProtocol
import com.wifisentinel.ai.wifi.WifiScannerManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class WifiDiscoveryTest {
    @Test
    fun capabilitiesParseIntoExpectedSecurityProtocols() {
        assertEquals(SecurityProtocol.WPA3, WifiScannerManager.parseSecurityProtocol("[WPA3-SAE-CCMP][ESS]"))
        assertEquals(SecurityProtocol.WPA2, WifiScannerManager.parseSecurityProtocol("[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]"))
        assertEquals(SecurityProtocol.WEP, WifiScannerManager.parseSecurityProtocol("[WEP][ESS]"))
        assertEquals(SecurityProtocol.OPEN, WifiScannerManager.parseSecurityProtocol("[ESS]"))
    }

    @Test
    fun frequencyMapsToStandardWifiChannels() {
        assertEquals(1, WifiScannerManager.frequencyToChannel(2412))
        assertEquals(6, WifiScannerManager.frequencyToChannel(2437))
        assertEquals(36, WifiScannerManager.frequencyToChannel(5180))
        assertEquals(1, WifiScannerManager.frequencyToChannel(5955))
    }

    @Test
    fun filterAndSortOrdersBySignalAndProtocol() {
        val sample = listOf(
            DiscoveredNetwork("Cafe_Open", "aa:bb:cc:11:22:33", -75, 2437, 6, SecurityProtocol.OPEN, "[ESS]", "Available", 1L),
            DiscoveredNetwork("Home_WPA3", "aa:bb:cc:11:22:44", -48, 5180, 36, SecurityProtocol.WPA3, "[SAE]", "Connected", 1L),
            DiscoveredNetwork("Office_WPA2", "aa:bb:cc:11:22:55", -60, 2412, 1, SecurityProtocol.WPA2, "[WPA2-PSK-CCMP]", "Available", 1L)
        )
        val sorted = WifiScannerManager.filterAndSort(sample, query = "", protocolFilter = null, descendingSignal = true)
        assertEquals("Home_WPA3", sorted.first().ssid)

        val openOnly = WifiScannerManager.filterAndSort(sample, query = "Cafe", protocolFilter = SecurityProtocol.OPEN)
        assertEquals(1, openOnly.size)
        assertTrue(openOnly.first().riskHint == "Critical")
    }
}
