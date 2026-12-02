package com.example.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.nio.charset.StandardCharsets
import java.security.KeyStore
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

data class LocalVaultState(
    val deviceId: String,
    val deviceName: String,
    val hardwareBacked: Boolean,
    val activeIdentity: IdentityKeyMaterial,
    val archivedIdentities: List<IdentityKeyMaterial>
)

/**
 * Hardware-backed local private key & secret vault backed by Android Keystore (AES-256-GCM,
 * preferring StrongBox when supported).
 *
 * Raw X25519/Ed25519 private keys and provider tokens are NEVER stored in plaintext
 * SharedPreferences or written to logs.
 */
class HardwareKeyVault(context: Context) {
    private val appContext = context.applicationContext
    private val vaultDir = File(appContext.filesDir, "keystore_vault").apply { mkdirs() }
    private val identityFile = File(vaultDir, "identity_ring.enc")
    private val secretsFile = File(vaultDir, "provider_secrets.enc")

    private var cachedState: LocalVaultState? = null

    fun isHardwareKeystoreAvailable(): Boolean = try {
        ensureMasterKey()
        true
    } catch (_: Exception) {
        false
    }

    @Synchronized
    fun getOrCreateVaultState(userId: String): LocalVaultState {
        cachedState?.let { return it }
        val existing = loadIdentityState(userId)
        if (existing != null) {
            cachedState = existing
            return existing
        }
        val freshIdentity = CipherRelayCryptoEngine.generateIdentityKeyMaterial(keyVersion = 1)
        val devId = "dev_" + UUID.randomUUID().toString().replace("-", "").take(12)
        val devName = "${Build.MANUFACTURER ?: "Android"} ${Build.MODEL ?: "Device"}".trim()
        val state = LocalVaultState(
            deviceId = devId,
            deviceName = devName.take(64).ifBlank { "Android Device" },
            hardwareBacked = isHardwareKeystoreAvailable(),
            activeIdentity = freshIdentity,
            archivedIdentities = emptyList()
        )
        persistIdentityState(userId, state)
        cachedState = state
        return state
    }

    @Synchronized
    fun rotateIdentityKeys(userId: String): LocalVaultState {
        val current = getOrCreateVaultState(userId)
        val nextVersion = current.activeIdentity.keyVersion + 1
        val fresh = CipherRelayCryptoEngine.generateIdentityKeyMaterial(keyVersion = nextVersion)
        val updated = current.copy(
            activeIdentity = fresh,
            archivedIdentities = (listOf(current.activeIdentity) + current.archivedIdentities).take(10)
        )
        persistIdentityState(userId, updated)
        cachedState = updated
        return updated
    }

    @Synchronized
    fun restoreIdentity(userId: String, restored: IdentityKeyMaterial): LocalVaultState {
        val current = getOrCreateVaultState(userId)
        val updated = current.copy(
            activeIdentity = restored,
            archivedIdentities = (listOf(current.activeIdentity) + current.archivedIdentities)
                .distinctBy { it.fingerprint }
                .take(10)
        )
        persistIdentityState(userId, updated)
        cachedState = updated
        return updated
    }

    @Synchronized
    fun getAllLocalIdentities(userId: String): List<IdentityKeyMaterial> {
        val state = getOrCreateVaultState(userId)
        return listOf(state.activeIdentity) + state.archivedIdentities
    }

    @Synchronized
    fun saveProviderSecret(userId: String, keyName: String, secretValue: String) {
        val current = loadProviderSecretsMap(userId).toMutableMap()
        if (secretValue.isBlank()) {
            current.remove(keyName)
        } else {
            current[keyName] = secretValue.trim()
        }
        val json = JSONObject().apply {
            current.forEach { (k, v) -> put(k, v) }
        }.toString()
        val plain = json.toByteArray(StandardCharsets.UTF_8)
        try {
            val wrapped = wrapWithKeystore(plain, "SECRETS|$userId")
            secretsFile.writeBytes(wrapped)
        } finally {
            CipherRelayCryptoEngine.wipe(plain)
        }
    }

    @Synchronized
    fun getProviderSecret(userId: String, keyName: String): String {
        return loadProviderSecretsMap(userId)[keyName].orEmpty()
    }

    @Synchronized
    fun hasProviderSecret(userId: String, keyName: String): Boolean {
        return !loadProviderSecretsMap(userId)[keyName].isNullOrBlank()
    }

    @Synchronized
    fun getOrCreatePairingPassword(userId: String): String {
        val existing = getProviderSecret(userId, PAIRING_PASSWORD_SECRET_KEY)
        if (existing.length >= 4) return existing
        val generated = CipherRelayCryptoEngine.generatePairingPassword()
        saveProviderSecret(userId, PAIRING_PASSWORD_SECRET_KEY, generated)
        return generated
    }

    @Synchronized
    fun setPairingPassword(userId: String, newPassword: String): String {
        val trimmed = newPassword.trim()
        require(trimmed.length >= 4) { "Pairing password must be at least 4 characters" }
        saveProviderSecret(userId, PAIRING_PASSWORD_SECRET_KEY, trimmed)
        return trimmed
    }

    private fun loadProviderSecretsMap(userId: String): Map<String, String> {
        if (!secretsFile.exists()) return emptyMap()
        return try {
            val plain = unwrapWithKeystore(secretsFile.readBytes(), "SECRETS|$userId")
            try {
                val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
                val map = mutableMapOf<String, String>()
                val keys = obj.keys()
                while (keys.hasNext()) {
                    val k = keys.next()
                    map[k] = obj.optString(k, "")
                }
                map
            } finally {
                CipherRelayCryptoEngine.wipe(plain)
            }
        } catch (e: Exception) {
            Log.w(TAG, "Unable to unwrap local provider secrets vault")
            emptyMap()
        }
    }

    private fun persistIdentityState(userId: String, state: LocalVaultState) {
        val obj = JSONObject().apply {
            put("userId", userId)
            put("deviceId", state.deviceId)
            put("deviceName", state.deviceName)
            put("active", serializeIdentity(state.activeIdentity))
            val archived = JSONArray()
            state.archivedIdentities.forEach { archived.put(serializeIdentity(it)) }
            put("archived", archived)
        }
        val plain = obj.toString().toByteArray(StandardCharsets.UTF_8)
        try {
            val wrapped = wrapWithKeystore(plain, "IDENTITY|$userId")
            identityFile.writeBytes(wrapped)
        } finally {
            CipherRelayCryptoEngine.wipe(plain)
        }
    }

    private fun loadIdentityState(userId: String): LocalVaultState? {
        if (!identityFile.exists()) return null
        return try {
            val plain = unwrapWithKeystore(identityFile.readBytes(), "IDENTITY|$userId")
            try {
                val obj = JSONObject(String(plain, StandardCharsets.UTF_8))
                if (obj.optString("userId") != userId) return null
                val active = deserializeIdentity(obj.getJSONObject("active"))
                val archArr = obj.optJSONArray("archived") ?: JSONArray()
                val archived = List(archArr.length()) { i ->
                    deserializeIdentity(archArr.getJSONObject(i))
                }
                LocalVaultState(
                    deviceId = obj.getString("deviceId"),
                    deviceName = obj.getString("deviceName"),
                    hardwareBacked = isHardwareKeystoreAvailable(),
                    activeIdentity = active,
                    archivedIdentities = archived
                )
            } finally {
                CipherRelayCryptoEngine.wipe(plain)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun serializeIdentity(id: IdentityKeyMaterial): JSONObject = JSONObject().apply {
        put("encPriv", CipherRelayCryptoEngine.toB64(id.encPrivateKey))
        put("encPub", CipherRelayCryptoEngine.toB64(id.encPublicKey))
        put("signPriv", CipherRelayCryptoEngine.toB64(id.signPrivateKey))
        put("signPub", CipherRelayCryptoEngine.toB64(id.signPublicKey))
        put("fp", id.fingerprint)
        put("ver", id.keyVersion)
    }

    private fun deserializeIdentity(obj: JSONObject): IdentityKeyMaterial = IdentityKeyMaterial(
        encPrivateKey = CipherRelayCryptoEngine.fromB64(obj.getString("encPriv")),
        encPublicKey = CipherRelayCryptoEngine.fromB64(obj.getString("encPub")),
        signPrivateKey = CipherRelayCryptoEngine.fromB64(obj.getString("signPriv")),
        signPublicKey = CipherRelayCryptoEngine.fromB64(obj.getString("signPub")),
        fingerprint = obj.getString("fp"),
        keyVersion = obj.optInt("ver", 1)
    )

    private fun ensureMasterKey(): SecretKey {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val existing = ks.getKey(KEY_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        val keyGen = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val baseSpec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                baseSpec.setIsStrongBoxBacked(true)
                keyGen.init(baseSpec.build())
                return keyGen.generateKey()
            } catch (_: Exception) {
                // StrongBox unavailable on this device; fall back to standard TEE Android Keystore
            }
        }
        val teeSpec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .build()
        keyGen.init(teeSpec)
        return keyGen.generateKey()
    }

    private fun wrapWithKeystore(plaintext: ByteArray, aadLabel: String): ByteArray {
        val secretKey = ensureMasterKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, secretKey)
        cipher.updateAAD(aadLabel.toByteArray(StandardCharsets.UTF_8))
        val iv = cipher.iv
        val ciphertext = cipher.doFinal(plaintext)
        return ByteArray(1 + iv.size + ciphertext.size).apply {
            this[0] = iv.size.toByte()
            System.arraycopy(iv, 0, this, 1, iv.size)
            System.arraycopy(ciphertext, 0, this, 1 + iv.size, ciphertext.size)
        }
    }

    private fun unwrapWithKeystore(blob: ByteArray, aadLabel: String): ByteArray {
        if (blob.size < 14) throw CryptographicIntegrityException("Corrupted local keystore blob")
        val ivLen = blob[0].toInt() and 0xFF
        val iv = blob.copyOfRange(1, 1 + ivLen)
        val ciphertext = blob.copyOfRange(1 + ivLen, blob.size)
        val secretKey = ensureMasterKey()
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
        cipher.updateAAD(aadLabel.toByteArray(StandardCharsets.UTF_8))
        return cipher.doFinal(ciphertext)
    }

    fun clearMemoryCache() {
        cachedState = null
    }

    companion object {
        private const val TAG = "HardwareKeyVault"
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val KEY_ALIAS = "cipherrelay_master_wrap_v1"
        private const val PAIRING_PASSWORD_SECRET_KEY = "pairing_password"
    }
}
