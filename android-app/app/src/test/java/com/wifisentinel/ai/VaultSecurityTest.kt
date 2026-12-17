package com.wifisentinel.ai

import com.wifisentinel.ai.security.EncryptedPasswordVault
import com.wifisentinel.ai.security.VaultCrypto
import javax.crypto.AEADBadTagException
import javax.crypto.KeyGenerator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VaultSecurityTest {
    private fun testKey() = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun aesGcmRoundTripAndTamperRejection() {
        val key = testKey()
        val (iv, ct) = VaultCrypto.encrypt(key, "id-1", "Home_WPA3", "SuperSecret#2026")
        assertFalse(ct.contains("SuperSecret"))
        assertEquals("SuperSecret#2026", VaultCrypto.decrypt(key, "id-1", "Home_WPA3", iv, ct))

        var tampered = false
        try {
            // Changing AAD (SSID) must fail GCM authentication tag verification
            VaultCrypto.decrypt(key, "id-1", "Evil_SSID", iv, ct)
        } catch (_: AEADBadTagException) {
            tampered = true
        }
        assertTrue(tampered)
    }

    @Test
    fun vaultRequiresUnlockAndAutoLocks() {
        val key = testKey()
        val vault = EncryptedPasswordVault(keyProvider = { key }, autoLockMs = 5_000L)
        vault.unlock(nowMs = 1_000L)
        val entry = vault.addEntry("Lab_Net", "WPA3", "VaultPass#999")
        assertEquals("••••••••••••", vault.listEntries().first().maskedPassword)
        assertEquals("VaultPass#999", vault.revealPassword(entry.entryId, nowMs = 2_000L))

        assertTrue(vault.checkAutoLock(nowMs = 10_000L))
        assertFalse(vault.isUnlocked)
    }
}
