package com.wifisentinel.ai.security

/**
 * Client-side authentication policy, brute-force lockout, and idle session auto-lock tracker.
 */
class AuthSessionManager(
    private val maxAttempts: Int = 5,
    private val lockoutDurationMs: Long = 15 * 60_000L,
    var idleTimeoutMs: Long = 5 * 60_000L
) {
    private val failedTimestamps = mutableListOf<Long>()
    var activeUser: String? = null
        private set
    private var lastActivityMs: Long = 0L

    fun validateMasterPasswordStrength(password: String, username: String = ""): List<String> {
        val errors = mutableListOf<String>()
        if (password.length < 12) errors += "Must be at least 12 characters."
        if (!password.any { it.isUpperCase() }) errors += "Must include an uppercase letter."
        if (!password.any { it.isLowerCase() }) errors += "Must include a lowercase letter."
        if (!password.any { it.isDigit() }) errors += "Must include a digit."
        if (!password.any { !it.isLetterOrDigit() }) errors += "Must include a special character."
        val cleanUser = username.trim().lowercase()
        if (cleanUser.length >= 3 && password.lowercase().contains(cleanUser)) {
            errors += "Must not contain the username."
        }
        return errors
    }

    fun isLockedOut(nowMs: Long = System.currentTimeMillis()): Boolean {
        failedTimestamps.removeAll { nowMs - it > lockoutDurationMs }
        return failedTimestamps.size >= maxAttempts
    }

    fun recordAttempt(success: Boolean, username: String, nowMs: Long = System.currentTimeMillis()): Boolean {
        if (isLockedOut(nowMs)) return false
        return if (success) {
            failedTimestamps.clear()
            activeUser = username.trim()
            lastActivityMs = nowMs
            true
        } else {
            failedTimestamps += nowMs
            false
        }
    }

    fun markBiometricAuthenticated(username: String, nowMs: Long = System.currentTimeMillis()) {
        failedTimestamps.clear()
        activeUser = username.trim()
        lastActivityMs = nowMs
    }

    fun recordActivity(nowMs: Long = System.currentTimeMillis()) {
        if (activeUser != null) {
            lastActivityMs = nowMs
        }
    }

    fun checkIdleTimeout(nowMs: Long = System.currentTimeMillis()): Boolean {
        if (activeUser == null) return false
        if (nowMs - lastActivityMs > idleTimeoutMs) {
            logout()
            return true
        }
        return false
    }

    fun logout() {
        activeUser = null
    }
}
