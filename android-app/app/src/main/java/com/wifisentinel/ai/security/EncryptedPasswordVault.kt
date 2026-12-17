package com.wifisentinel.ai.security

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Base64
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class VaultEntrySummary(
    val entryId: String,
    val ssid: String,
    val protocol: String,
    val notes: String,
    val updatedAtMs: Long,
    val maskedPassword: String = "••••••••••••"
)

private data class EncryptedVaultRecord(
    val entryId: String,
    val ssid: String,
    val protocol: String,
    val notes: String,
    val ivB64: String,
    val ciphertextB64: String,
    val updatedAtMs: Long
)

object VaultCrypto {
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val IV_BYTES = 12
    private const val TAG_BITS = 128

    fun encrypt(key: SecretKey, entryId: String, ssid: String, passphrase: String): Pair<String, String> {
        val iv = ByteArray(IV_BYTES).also { SecureRandom().nextBytes(it) }
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD("$entryId:$ssid".toByteArray(StandardCharsets.UTF_8))
        val ct = cipher.doFinal(passphrase.toByteArray(StandardCharsets.UTF_8))
        val encoder = Base64.getEncoder()
        return encoder.encodeToString(iv) to encoder.encodeToString(ct)
    }

    fun decrypt(key: SecretKey, entryId: String, ssid: String, ivB64: String, ciphertextB64: String): String {
        val decoder = Base64.getDecoder()
        val iv = decoder.decode(ivB64)
        val ct = decoder.decode(ciphertextB64)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD("$entryId:$ssid".toByteArray(StandardCharsets.UTF_8))
        val pt = cipher.doFinal(ct)
        return String(pt, StandardCharsets.UTF_8)
    }
}

/**
 * Device-local AES-256-GCM Wi-Fi password vault backed by AndroidKeyStore.
 * Never logs, transmits, or exports plaintext credentials.
 */
class EncryptedPasswordVault(
    private val keyProvider: () -> SecretKey = { KeystoreManager.getOrCreateAesKey() },
    private val storageFile: File? = null,
    private val autoLockMs: Long = 3 * 60_000L
) {
    private val records = linkedMapOf<String, EncryptedVaultRecord>()
    var isUnlocked: Boolean = false
        private set
    private var unlockedAtMs: Long = 0L

    fun unlock(nowMs: Long = System.currentTimeMillis()) {
        isUnlocked = true
        unlockedAtMs = nowMs
    }

    fun lock() {
        isUnlocked = false
        unlockedAtMs = 0L
    }

    fun checkAutoLock(nowMs: Long = System.currentTimeMillis()): Boolean {
        if (isUnlocked && nowMs - unlockedAtMs > autoLockMs) {
            lock()
            return true
        }
        return false
    }

    private fun requireUnlocked(nowMs: Long = System.currentTimeMillis()) {
        checkAutoLock(nowMs)
        check(isUnlocked) { "Vault is locked. Re-authentication required." }
    }

    fun addEntry(ssid: String, protocol: String, passphrase: String, notes: String = ""): VaultEntrySummary {
        requireUnlocked()
        require(ssid.isNotBlank()) { "SSID is required." }
        require(passphrase.isNotEmpty()) { "Passphrase is required." }
        val id = UUID.randomUUID().toString()
        val now = System.currentTimeMillis()
        val (ivB64, ctB64) = VaultCrypto.encrypt(keyProvider(), id, ssid.trim(), passphrase)
        val rec = EncryptedVaultRecord(id, ssid.trim(), protocol, notes.trim(), ivB64, ctB64, now)
        records[id] = rec
        persist()
        return VaultEntrySummary(id, rec.ssid, rec.protocol, rec.notes, rec.updatedAtMs)
    }

    fun editEntry(entryId: String, ssid: String, protocol: String, passphrase: String?, notes: String = ""): VaultEntrySummary {
        requireUnlocked()
        val existing = records[entryId] ?: error("Vault entry not found.")
        val secret = if (!passphrase.isNullOrEmpty()) {
            passphrase
        } else {
            VaultCrypto.decrypt(keyProvider(), existing.entryId, existing.ssid, existing.ivB64, existing.ciphertextB64)
        }
        val cleanSsid = ssid.trim().ifBlank { existing.ssid }
        val now = System.currentTimeMillis()
        val (ivB64, ctB64) = VaultCrypto.encrypt(keyProvider(), entryId, cleanSsid, secret)
        val updated = EncryptedVaultRecord(entryId, cleanSsid, protocol, notes.trim(), ivB64, ctB64, now)
        records[entryId] = updated
        persist()
        return VaultEntrySummary(entryId, updated.ssid, updated.protocol, updated.notes, updated.updatedAtMs)
    }

    fun deleteEntry(entryId: String): Boolean {
        requireUnlocked()
        val removed = records.remove(entryId) != null
        if (removed) persist()
        return removed
    }

    fun listEntries(query: String = ""): List<VaultEntrySummary> {
        val q = query.trim().lowercase()
        return records.values
            .filter { q.isEmpty() || it.ssid.lowercase().contains(q) || it.notes.lowercase().contains(q) }
            .map { VaultEntrySummary(it.entryId, it.ssid, it.protocol, it.notes, it.updatedAtMs) }
            .sortedBy { it.ssid.lowercase() }
    }

    fun revealPassword(entryId: String, nowMs: Long = System.currentTimeMillis()): String {
        requireUnlocked(nowMs)
        val rec = records[entryId] ?: error("Vault entry not found.")
        return VaultCrypto.decrypt(keyProvider(), rec.entryId, rec.ssid, rec.ivB64, rec.ciphertextB64)
    }

    private fun persist() {
        storageFile ?: return
        val lines = records.values.joinToString("\n") { r ->
            listOf(r.entryId, r.ssid, r.protocol, r.notes.replace("\n", " "), r.ivB64, r.ciphertextB64, r.updatedAtMs.toString()).joinToString("|")
        }
        storageFile.writeText(lines, StandardCharsets.UTF_8)
    }
}

object SecureClipboardHelper {
    fun copySensitive(context: Context, label: String, secret: String, clearDelayMs: Long = 15_000L) {
        val cm = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager ?: return
        val clip = ClipData.newPlainText(label, secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean("android.content.extra.IS_SENSITIVE", true)
            }
        }
        cm.setPrimaryClip(clip)
        Handler(Looper.getMainLooper()).postDelayed({
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }, clearDelayMs)
    }
}
