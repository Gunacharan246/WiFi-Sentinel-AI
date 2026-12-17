package com.wifisentinel.ai

import com.wifisentinel.ai.domain.EducationLabEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class EducationLabTest {
    @Test
    fun allEightModulesAndFictionalNetworksPresent() {
        assertEquals(8, EducationLabEngine.modules.size)
        assertTrue(EducationLabEngine.fictionalNetworks.all { it.ssid.startsWith("LabNet-") })
    }

    @Test
    fun localPasswordStrengthDifferentiatesWeakAndStrong() {
        val weak = EducationLabEngine.analyzePasswordStrengthLocal("password123")
        val strong = EducationLabEngine.analyzePasswordStrengthLocal("Tr0pic#Quartz!942Lambda")
        assertTrue(weak.score < 40)
        assertTrue(strong.score >= 80)
        assertTrue(strong.entropyBits > weak.entropyBits)
    }

    @Test
    fun scenarioHardeningImprovesScore() {
        val legacy = EducationLabEngine.fictionalNetworks.first { it.id == "lab-tkip" }
        val (newScore, newRisk) = EducationLabEngine.simulateHardening(legacy, upgradeWpa3 = true, disableWps = true, enablePmf = true)
        assertTrue(newScore > legacy.baseScore)
        assertEquals("Low", newRisk)
    }
}
