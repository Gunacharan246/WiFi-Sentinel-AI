package com.wifisentinel.ai

import com.wifisentinel.ai.security.AuthSessionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AuthSessionManagerTest {
    @Test
    fun strongPasswordPolicyRejectsWeakAndAcceptsStrong() {
        val mgr = AuthSessionManager()
        assertTrue(mgr.validateMasterPasswordStrength("weak", "analyst").isNotEmpty())
        assertTrue(mgr.validateMasterPasswordStrength("Analyst#123456", "analyst").isNotEmpty())
        assertTrue(mgr.validateMasterPasswordStrength("Cyber!Guard#2026", "analyst").isEmpty())
    }

    @Test
    fun lockoutTriggersAfterFiveFailures() {
        val mgr = AuthSessionManager(maxAttempts = 5, lockoutDurationMs = 60_000L)
        repeat(5) { idx ->
            mgr.recordAttempt(false, "analyst", nowMs = 1_000L + idx)
        }
        assertTrue(mgr.isLockedOut(nowMs = 2_000L))
        assertFalse(mgr.isLockedOut(nowMs = 70_000L))
    }

    @Test
    fun idleTimeoutAutoLocksSession() {
        val mgr = AuthSessionManager(idleTimeoutMs = 300_000L)
        assertTrue(mgr.recordAttempt(true, "analyst", nowMs = 1_000L))
        assertEquals("analyst", mgr.activeUser)
        assertFalse(mgr.checkIdleTimeout(nowMs = 100_000L))
        assertTrue(mgr.checkIdleTimeout(nowMs = 400_000L))
        assertNull(mgr.activeUser)
    }
}
