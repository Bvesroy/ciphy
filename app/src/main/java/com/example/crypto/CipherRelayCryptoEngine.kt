package com.example.crypto

import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.Blake2bDigest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.Ed25519KeyPairGenerator
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.Ed25519KeyGenerationParameters
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import org.bouncycastle.util.encoders.Base64

class CryptographicIntegrityException(message: String, cause: Throwable? = null) :
    SecurityException(message, cause)

data class IdentityKeyMaterial(
    val encPrivateKey: ByteArray,
    val encPublicKey: ByteArray,
    val signPrivateKey: ByteArray,
    val signPublicKey: ByteArray,
    val fingerprint: String,
    val keyVersion: Int = 1
)

data class RecipientKeyInput(
    val recipientId: String,
    val encPublicKeyB64: String,
    val expectedFingerprint: String? = null
)

data class RecipientKeyEnvelope(
    val recipientId: String,
    val ephemeralPubKeyB64: String,
    val wrappedDekB64: String,
    val recipientFingerprint: String
)

data class PasscodeKeyEnvelope(
    val saltB64: String,
    val nonceB64: String,
    val wrappedDekB64: String,
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int
)

data class ObjectManifest(
    val protocolVersion: Int = 1,
    val objectId: String,
    val ciphertextHashB64: String,
    val encryptionFormat: String = CIPHER_SUITE_NAME,
    val senderId: String,
    val senderSignPubKeyB64: String,
    val senderFingerprint: String,
    val recipientEnvelopeIds: List<String>,
    val captureType: String,
    val securityLevel: Int,
    val mimeType: String,
    val displayName: String,
    val exifStripped: Boolean,
    val createdEpochMs: Long,
    val expiresAtMs: Long,
    val singleUse: Boolean,
    val passcodeRequired: Boolean,
    val contextPolicySummary: String = ""
) {
    /**
     * Produces a deterministic canonical JSON representation with fixed key order
     * so Ed25519 signing and verification are strictly reproducible across platforms.
     */
    fun toCanonicalJson(): String {
        val sb = StringBuilder(512)
        sb.append('{')
        appendField(sb, "captureType", captureType); sb.append(',')
        appendField(sb, "ciphertextHashB64", ciphertextHashB64); sb.append(',')
        appendField(sb, "contextPolicySummary", contextPolicySummary); sb.append(',')
        appendNumField(sb, "createdEpochMs", createdEpochMs); sb.append(',')
        appendField(sb, "displayName", displayName); sb.append(',')
        appendField(sb, "encryptionFormat", encryptionFormat); sb.append(',')
        appendBoolField(sb, "exifStripped", exifStripped); sb.append(',')
        appendNumField(sb, "expiresAtMs", expiresAtMs); sb.append(',')
        appendField(sb, "mimeType", mimeType); sb.append(',')
        appendField(sb, "objectId", objectId); sb.append(',')
        appendBoolField(sb, "passcodeRequired", passcodeRequired); sb.append(',')
        appendNumField(sb, "protocolVersion", protocolVersion.toLong()); sb.append(',')
        sb.append("\"recipientEnvelopeIds\":[")
        val sortedIds = recipientEnvelopeIds.sorted()
        sortedIds.forEachIndexed { idx, id ->
            if (idx > 0) sb.append(',')
            sb.append(JSONObject.quote(id))
        }
        sb.append("],")
        appendNumField(sb, "securityLevel", securityLevel.toLong()); sb.append(',')
        appendField(sb, "senderFingerprint", senderFingerprint); sb.append(',')
        appendField(sb, "senderId", senderId); sb.append(',')
        appendField(sb, "senderSignPubKeyB64", senderSignPubKeyB64); sb.append(',')
        appendBoolField(sb, "singleUse", singleUse)
        sb.append('}')
        return sb.toString()
    }

    companion object {
        const val CIPHER_SUITE_NAME = "XCHACHA20_POLY1305_SECRETSTREAM"

        private fun appendField(sb: StringBuilder, key: String, value: String) {
            sb.append(JSONObject.quote(key)).append(':').append(JSONObject.quote(value))
        }

        private fun appendNumField(sb: StringBuilder, key: String, value: Long) {
            sb.append(JSONObject.quote(key)).append(':').append(value)
        }

        private fun appendBoolField(sb: StringBuilder, key: String, value: Boolean) {
            sb.append(JSONObject.quote(key)).append(':').append(value)
        }

        fun fromJson(json: String): ObjectManifest {
            val obj = JSONObject(json)
            val idsArray = obj.getJSONArray("recipientEnvelopeIds")
            val ids = List(idsArray.length()) { i -> idsArray.getString(i) }
            return ObjectManifest(
                protocolVersion = obj.getInt("protocolVersion"),
                objectId = obj.getString("objectId"),
                ciphertextHashB64 = obj.getString("ciphertextHashB64"),
                encryptionFormat = obj.getString("encryptionFormat"),
                senderId = obj.getString("senderId"),
                senderSignPubKeyB64 = obj.getString("senderSignPubKeyB64"),
                senderFingerprint = obj.getString("senderFingerprint"),
                recipientEnvelopeIds = ids,
                captureType = obj.getString("captureType"),
                securityLevel = obj.getInt("securityLevel"),
                mimeType = obj.getString("mimeType"),
                displayName = obj.getString("displayName"),
                exifStripped = obj.getBoolean("exifStripped"),
                createdEpochMs = obj.getLong("createdEpochMs"),
                expiresAtMs = obj.getLong("expiresAtMs"),
                singleUse = obj.getBoolean("singleUse"),
                passcodeRequired = obj.getBoolean("passcodeRequired"),
                contextPolicySummary = obj.optString("contextPolicySummary", "")
            )
        }
    }
}

data class SealedPackageBundle(
    val objectId: String,
    val ciphertext: ByteArray,
    val ciphertextHashB64: String,
    val manifest: ObjectManifest,
    val canonicalManifestJson: String,
    val signatureB64: String,
    val recipientEnvelopes: List<RecipientKeyEnvelope>,
    val passcodeEnvelope: PasscodeKeyEnvelope?,
    val envelopesJson: String
)

data class DecryptedPackageResult(
    val plaintext: ByteArray,
    val manifest: ObjectManifest,
    val senderVerified: Boolean,
    val ciphertextIntegrityVerified: Boolean
)

/**
 * Pure, independently testable cryptographic core built exclusively on reviewed open-source
 * primitives (BouncyCastle RFC 8439 ChaCha20-Poly1305 + HChaCha20 XChaCha20-Poly1305,
 * RFC 7748 X25519, RFC 8032 Ed25519, RFC 9106 Argon2id, RFC 7693 BLAKE2b, OS SecureRandom).
 */
object CipherRelayCryptoEngine {
    const val KEY_BYTES = 32
    const val XCHACHA_NONCE_BYTES = 24
    const val POLY1305_TAG_BYTES = 16
    const val DEFAULT_CHUNK_SIZE = 64 * 1024 // 64 KiB authenticated chunks
    const val REKEY_INTERVAL_CHUNKS = 64 // Automatic periodic subkey rekeying

    private const val STREAM_MAGIC = 0x43525331 // "CRS1"
    private const val TAG_MESSAGE: Byte = 0x00
    private const val TAG_REKEY: Byte = 0x02
    private const val TAG_FINAL: Byte = 0x03

    private const val CROCKFORD_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
    private val secureRandom: SecureRandom = SecureRandom()

    // --- 1. OS CSPRNG Randomness ---

    fun randomBytes(length: Int): ByteArray {
        require(length > 0) { "Length must be positive" }
        return ByteArray(length).also { secureRandom.nextBytes(it) }
    }

    fun generateDek(): ByteArray = randomBytes(KEY_BYTES)

    fun generateObjectId(): String {
        val raw = randomBytes(16)
        return "obj_" + raw.joinToString("") { "%02x".format(it) }
    }

    /**
     * Generates a 140-bit CSPRNG human-readable passcode (28 Crockford Base32 characters
     * grouped in 7 blocks of 4: XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX).
     */
    fun generateHighEntropyPasscode(): String {
        val chars = CharArray(28)
        for (i in chars.indices) {
            chars[i] = CROCKFORD_ALPHABET[secureRandom.nextInt(CROCKFORD_ALPHABET.length)]
        }
        return buildString(34) {
            for (i in chars.indices) {
                if (i > 0 && i % 4 == 0) append('-')
                append(chars[i])
            }
        }
    }

    /**
     * Generates a 256-bit CSPRNG recovery key formatted as 16 hex groups.
     */
    fun generateRecoveryKey(): String {
        val raw = randomBytes(32)
        return raw.toList().chunked(2).joinToString("-") { pair ->
            pair.joinToString("") { "%02X".format(it) }
        }
    }

    /**
     * Generates a 60-bit CSPRNG shareable pairing password (XXXX-XXXX-XXXX) for mutual
     * authenticated peer pairing without ever storing the password in plaintext on servers.
     */
    fun generatePairingPassword(): String {
        val chars = CharArray(12)
        for (i in chars.indices) {
            chars[i] = CROCKFORD_ALPHABET[secureRandom.nextInt(CROCKFORD_ALPHABET.length)]
        }
        return buildString(14) {
            for (i in chars.indices) {
                if (i > 0 && i % 4 == 0) append('-')
                append(chars[i])
            }
        }
    }

    /**
     * Computes a zero-knowledge pairing verifier binding a user's pairing password to their
     * X25519 + Ed25519 public keys via Argon2id + BLAKE2b-256.
     * Returns Pair(saltB64, verifierB64).
     */
    fun createPairingVerifier(
        pairingPassword: String,
        publicEncKeyB64: String,
        publicSignKeyB64: String,
        memoryKiB: Int = 16384,
        iterations: Int = 2
    ): Pair<String, String> {
        val normalized = pairingPassword.trim()
        require(normalized.length >= 4) { "Pairing password must be at least 4 characters" }
        val salt = randomBytes(16)
        val derived = deriveArgon2idKey(normalized, salt, memoryKiB, iterations, 1)
        return try {
            val verifier = blake2bMulti(
                256,
                "CIPHERRELAY-PAIRING-V1".toByteArray(StandardCharsets.UTF_8),
                derived,
                publicEncKeyB64.trim().toByteArray(StandardCharsets.UTF_8),
                publicSignKeyB64.trim().toByteArray(StandardCharsets.UTF_8)
            )
            toB64(salt) to toB64(verifier)
        } finally {
            wipe(derived)
        }
    }

    /**
     * Constant-time verification of a peer's pairing password against their published
     * zero-knowledge verifier and public keys (prevents MitM key substitution).
     */
    fun verifyPairingPassword(
        candidatePassword: String,
        saltB64: String,
        expectedVerifierB64: String,
        publicEncKeyB64: String,
        publicSignKeyB64: String,
        memoryKiB: Int = 16384,
        iterations: Int = 2
    ): Boolean {
        val normalized = candidatePassword.trim()
        if (normalized.isEmpty() || saltB64.isBlank() || expectedVerifierB64.isBlank()) return false
        val salt = runCatching { fromB64(saltB64) }.getOrNull() ?: return false
        val expected = runCatching { fromB64(expectedVerifierB64) }.getOrNull() ?: return false
        val derived = deriveArgon2idKey(normalized, salt, memoryKiB, iterations, 1)
        return try {
            val computed = blake2bMulti(
                256,
                "CIPHERRELAY-PAIRING-V1".toByteArray(StandardCharsets.UTF_8),
                derived,
                publicEncKeyB64.trim().toByteArray(StandardCharsets.UTF_8),
                publicSignKeyB64.trim().toByteArray(StandardCharsets.UTF_8)
            )
            constantTimeEquals(computed, expected)
        } finally {
            wipe(derived)
        }
    }

    // --- 2. BLAKE2b-256 Hashing & Fingerprints ---

    fun blake2b(input: ByteArray, outBits: Int = 256): ByteArray {
        val digest = Blake2bDigest(outBits)
        digest.update(input, 0, input.size)
        val out = ByteArray(outBits / 8)
        digest.doFinal(out, 0)
        return out
    }

    fun blake2bMulti(outBits: Int = 256, vararg parts: ByteArray): ByteArray {
        val digest = Blake2bDigest(outBits)
        for (part in parts) {
            digest.update(part, 0, part.size)
        }
        val out = ByteArray(outBits / 8)
        digest.doFinal(out, 0)
        return out
    }

    fun computeKeyFingerprint(encPublicKey: ByteArray, signPublicKey: ByteArray): String {
        val hash = blake2bMulti(
            256,
            "CIPHERRELAY-KEY-FP-V1".toByteArray(StandardCharsets.UTF_8),
            encPublicKey,
            signPublicKey
        )
        // Format first 16 bytes (128 bits) as 8 uppercase hex groups
        return hash.take(16).chunked(2).joinToString("-") { pair ->
            pair.joinToString("") { "%02X".format(it) }
        }
    }

    fun computeSingleKeyFingerprint(encPublicKey: ByteArray): String {
        val hash = blake2bMulti(
            256,
            "CIPHERRELAY-ENC-FP-V1".toByteArray(StandardCharsets.UTF_8),
            encPublicKey
        )
        return hash.take(16).chunked(2).joinToString("-") { pair ->
            pair.joinToString("") { "%02X".format(it) }
        }
    }

    // --- 3. Independent Identity Key Pairs (X25519 + Ed25519) ---

    fun generateIdentityKeyMaterial(keyVersion: Int = 1): IdentityKeyMaterial {
        val xGen = X25519KeyPairGenerator()
        xGen.init(X25519KeyGenerationParameters(secureRandom))
        val xPair = xGen.generateKeyPair()
        val xPriv = (xPair.private as X25519PrivateKeyParameters).encoded
        val xPub = (xPair.public as X25519PublicKeyParameters).encoded

        val edGen = Ed25519KeyPairGenerator()
        edGen.init(Ed25519KeyGenerationParameters(secureRandom))
        val edPair = edGen.generateKeyPair()
        val edPriv = (edPair.private as Ed25519PrivateKeyParameters).encoded
        val edPub = (edPair.public as Ed25519PublicKeyParameters).encoded

        val fp = computeKeyFingerprint(xPub, edPub)
        return IdentityKeyMaterial(
            encPrivateKey = xPriv,
            encPublicKey = xPub,
            signPrivateKey = edPriv,
            signPublicKey = edPub,
            fingerprint = fp,
            keyVersion = keyVersion
        )
    }

    // --- 4. Standard HChaCha20 (draft-irtf-cfrg-xchacha) + XChaCha20-Poly1305 AEAD ---

    internal fun hChaCha20(key: ByteArray, nonce16: ByteArray): ByteArray {
        require(key.size == 32) { "HChaCha20 requires 32-byte key" }
        require(nonce16.size == 16) { "HChaCha20 requires 16-byte input" }

        val state = IntArray(16)
        // ChaCha20 constants: "expand 32-byte k"
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574

        val keyBuf = ByteBuffer.wrap(key).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 8) {
            state[4 + i] = keyBuf.int
        }
        val nonceBuf = ByteBuffer.wrap(nonce16).order(ByteOrder.LITTLE_ENDIAN)
        for (i in 0 until 4) {
            state[12 + i] = nonceBuf.int
        }

        // 20 rounds (10 column/diagonal double-rounds)
        for (r in 0 until 10) {
            quarterRound(state, 0, 4, 8, 12)
            quarterRound(state, 1, 5, 9, 13)
            quarterRound(state, 2, 6, 10, 14)
            quarterRound(state, 3, 7, 11, 15)
            quarterRound(state, 0, 5, 10, 15)
            quarterRound(state, 1, 6, 11, 12)
            quarterRound(state, 2, 7, 8, 13)
            quarterRound(state, 3, 4, 9, 14)
        }

        val out = ByteBuffer.allocate(32).order(ByteOrder.LITTLE_ENDIAN)
        out.putInt(state[0]); out.putInt(state[1]); out.putInt(state[2]); out.putInt(state[3])
        out.putInt(state[12]); out.putInt(state[13]); out.putInt(state[14]); out.putInt(state[15])
        state.fill(0)
        return out.array()
    }

    private fun quarterRound(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 7)
    }

    fun xChaCha20Poly1305Encrypt(
        key: ByteArray,
        nonce24: ByteArray,
        plaintext: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key.size == KEY_BYTES) { "XChaCha20-Poly1305 requires 32-byte key" }
        require(nonce24.size == XCHACHA_NONCE_BYTES) { "XChaCha20-Poly1305 requires 24-byte nonce" }

        val subKey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val chachaNonce12 = ByteArray(12)
        System.arraycopy(nonce24, 16, chachaNonce12, 4, 8)
        return try {
            chacha20Poly1305Process(true, subKey, chachaNonce12, plaintext, aad)
        } finally {
            wipe(subKey)
            wipe(chachaNonce12)
        }
    }

    fun xChaCha20Poly1305Decrypt(
        key: ByteArray,
        nonce24: ByteArray,
        ciphertext: ByteArray,
        aad: ByteArray = ByteArray(0)
    ): ByteArray {
        require(key.size == KEY_BYTES) { "XChaCha20-Poly1305 requires 32-byte key" }
        require(nonce24.size == XCHACHA_NONCE_BYTES) { "XChaCha20-Poly1305 requires 24-byte nonce" }
        if (ciphertext.size < POLY1305_TAG_BYTES) {
            throw CryptographicIntegrityException("Ciphertext truncated: shorter than authentication tag")
        }

        val subKey = hChaCha20(key, nonce24.copyOfRange(0, 16))
        val chachaNonce12 = ByteArray(12)
        System.arraycopy(nonce24, 16, chachaNonce12, 4, 8)
        return try {
            chacha20Poly1305Process(false, subKey, chachaNonce12, ciphertext, aad)
        } catch (e: Exception) {
            throw CryptographicIntegrityException("XChaCha20-Poly1305 authentication failed", e)
        } finally {
            wipe(subKey)
            wipe(chachaNonce12)
        }
    }

    private fun chacha20Poly1305Process(
        forEncryption: Boolean,
        key32: ByteArray,
        nonce12: ByteArray,
        input: ByteArray,
        aad: ByteArray
    ): ByteArray {
        val cipher = ChaCha20Poly1305()
        val params = AEADParameters(KeyParameter(key32), POLY1305_TAG_BYTES * 8, nonce12, aad)
        cipher.init(forEncryption, params)
        val out = ByteArray(cipher.getOutputSize(input.size))
        var len = cipher.processBytes(input, 0, input.size, out, 0)
        len += cipher.doFinal(out, len)
        return if (len == out.size) out else out.copyOf(len)
    }

    // --- 5. Chunked Authenticated SecretStream (XChaCha20-Poly1305) ---

    /**
     * Encrypts an arbitrarily large stream using chunked XChaCha20-Poly1305 with:
     * - 24-byte random header (16-byte HChaCha20 input + 8-byte nonce prefix)
     * - Authenticated chunk counters and explicit final-stream tag (TAG_FINAL)
     * - Automatic subkey rekeying every REKEY_INTERVAL_CHUNKS chunks
     * - Domain-separated AAD binding objectId, chunk index, and tag
     */
    fun encryptSecretStream(
        input: InputStream,
        output: OutputStream,
        dek: ByteArray,
        objectId: String,
        chunkSize: Int = DEFAULT_CHUNK_SIZE
    ) {
        require(dek.size == KEY_BYTES) { "DEK must be 32 bytes" }
        require(chunkSize in 1024..(4 * 1024 * 1024)) { "Chunk size out of safe bounds" }

        val header = randomBytes(XCHACHA_NONCE_BYTES)
        var currentKey = hChaCha20(dek, header.copyOfRange(0, 16))
        val noncePrefix = header.copyOfRange(16, 24)

        val preamble = ByteBuffer.allocate(8 + XCHACHA_NONCE_BYTES).order(ByteOrder.BIG_ENDIAN)
        preamble.putInt(STREAM_MAGIC)
        preamble.putInt(chunkSize)
        preamble.put(header)
        output.write(preamble.array())

        val buffer = ByteArray(chunkSize)
        var chunkIndex = 0L
        var finished = false

        try {
            // Read ahead by 1 byte to accurately detect exact EOF for TAG_FINAL
            var pendingByte = input.read()
            if (pendingByte == -1) {
                // Empty plaintext still emits an authenticated TAG_FINAL chunk
                writeEncryptedChunk(output, currentKey, noncePrefix, chunkIndex, TAG_FINAL, ByteArray(0), objectId)
                finished = true
            }

            while (!finished) {
                buffer[0] = pendingByte.toByte()
                var bytesRead = 1
                while (bytesRead < chunkSize) {
                    val r = input.read(buffer, bytesRead, chunkSize - bytesRead)
                    if (r == -1) break
                    bytesRead += r
                }
                pendingByte = input.read()
                val isFinal = (pendingByte == -1)
                val shouldRekey = !isFinal && ((chunkIndex + 1) % REKEY_INTERVAL_CHUNKS == 0L)
                val tag = when {
                    isFinal -> TAG_FINAL
                    shouldRekey -> TAG_REKEY
                    else -> TAG_MESSAGE
                }

                val chunkPlain = if (bytesRead == buffer.size) buffer else buffer.copyOf(bytesRead)
                writeEncryptedChunk(output, currentKey, noncePrefix, chunkIndex, tag, chunkPlain, objectId)
                if (chunkPlain !== buffer) wipe(chunkPlain)

                if (shouldRekey) {
                    val nextKey = deriveRekeyedSubkey(currentKey, noncePrefix, chunkIndex)
                    wipe(currentKey)
                    currentKey = nextKey
                }
                chunkIndex++
                if (isFinal) finished = true
            }
        } finally {
            wipe(buffer)
            wipe(currentKey)
            wipe(noncePrefix)
        }
    }

    fun decryptSecretStream(
        input: InputStream,
        output: OutputStream,
        dek: ByteArray,
        objectId: String
    ) {
        require(dek.size == KEY_BYTES) { "DEK must be 32 bytes" }

        val preambleBytes = readExactOrFail(input, 8 + XCHACHA_NONCE_BYTES)
        val preamble = ByteBuffer.wrap(preambleBytes).order(ByteOrder.BIG_ENDIAN)
        val magic = preamble.int
        if (magic != STREAM_MAGIC) {
            throw CryptographicIntegrityException("Invalid secretstream header magic")
        }
        val chunkSize = preamble.int
        if (chunkSize !in 1024..(4 * 1024 * 1024)) {
            throw CryptographicIntegrityException("Invalid secretstream chunk size: $chunkSize")
        }
        val header = ByteArray(XCHACHA_NONCE_BYTES)
        preamble.get(header)

        var currentKey = hChaCha20(dek, header.copyOfRange(0, 16))
        val noncePrefix = header.copyOfRange(16, 24)
        var chunkIndex = 0L
        var sawFinal = false

        try {
            while (true) {
                val frameHeader = ByteArray(5)
                val firstRead = input.read()
                if (firstRead == -1) {
                    break
                }
                if (sawFinal) {
                    throw CryptographicIntegrityException("Unexpected trailing data after TAG_FINAL")
                }
                frameHeader[0] = firstRead.toByte()
                val rest = readExactOrFail(input, 4)
                System.arraycopy(rest, 0, frameHeader, 1, 4)

                val fhBuf = ByteBuffer.wrap(frameHeader).order(ByteOrder.BIG_ENDIAN)
                val ctLen = fhBuf.int
                val tag = fhBuf.get()

                if (ctLen < POLY1305_TAG_BYTES || ctLen > chunkSize + POLY1305_TAG_BYTES) {
                    throw CryptographicIntegrityException("Invalid chunk ciphertext length: $ctLen")
                }
                if (tag != TAG_MESSAGE && tag != TAG_REKEY && tag != TAG_FINAL) {
                    throw CryptographicIntegrityException("Unknown secretstream chunk tag: $tag")
                }

                val ctChunk = readExactOrFail(input, ctLen)
                val nonce12 = buildChunkNonce(chunkIndex, noncePrefix)
                val aad = buildChunkAad(objectId, chunkIndex, tag)
                val plainChunk = try {
                    chacha20Poly1305Process(false, currentKey, nonce12, ctChunk, aad)
                } catch (e: Exception) {
                    throw CryptographicIntegrityException(
                        "Authenticated chunk #$chunkIndex failed verification (tampered or wrong key)",
                        e
                    )
                } finally {
                    wipe(nonce12)
                }

                output.write(plainChunk)
                wipe(plainChunk)

                if (tag == TAG_REKEY) {
                    val nextKey = deriveRekeyedSubkey(currentKey, noncePrefix, chunkIndex)
                    wipe(currentKey)
                    currentKey = nextKey
                } else if (tag == TAG_FINAL) {
                    sawFinal = true
                }
                chunkIndex++
            }

            if (!sawFinal) {
                throw CryptographicIntegrityException("Truncated encrypted stream: missing TAG_FINAL")
            }
        } finally {
            wipe(currentKey)
            wipe(noncePrefix)
        }
    }

    private fun writeEncryptedChunk(
        output: OutputStream,
        subKey: ByteArray,
        noncePrefix: ByteArray,
        chunkIndex: Long,
        tag: Byte,
        plainChunk: ByteArray,
        objectId: String
    ) {
        val nonce12 = buildChunkNonce(chunkIndex, noncePrefix)
        val aad = buildChunkAad(objectId, chunkIndex, tag)
        val ctChunk = try {
            chacha20Poly1305Process(true, subKey, nonce12, plainChunk, aad)
        } finally {
            wipe(nonce12)
        }
        val frameHeader = ByteBuffer.allocate(5).order(ByteOrder.BIG_ENDIAN)
        frameHeader.putInt(ctChunk.size)
        frameHeader.put(tag)
        output.write(frameHeader.array())
        output.write(ctChunk)
    }

    private fun buildChunkNonce(chunkIndex: Long, noncePrefix8: ByteArray): ByteArray {
        val nonce12 = ByteArray(12)
        val bb = ByteBuffer.wrap(nonce12).order(ByteOrder.LITTLE_ENDIAN)
        bb.putInt((chunkIndex and 0xFFFFFFFFL).toInt())
        System.arraycopy(noncePrefix8, 0, nonce12, 4, 8)
        return nonce12
    }

    private fun buildChunkAad(objectId: String, chunkIndex: Long, tag: Byte): ByteArray {
        val idBytes = objectId.toByteArray(StandardCharsets.UTF_8)
        val bb = ByteBuffer.allocate(idBytes.size + 9).order(ByteOrder.BIG_ENDIAN)
        bb.put(idBytes)
        bb.putLong(chunkIndex)
        bb.put(tag)
        return bb.array()
    }

    private fun deriveRekeyedSubkey(currentKey: ByteArray, noncePrefix: ByteArray, chunkIndex: Long): ByteArray {
        val idxBytes = ByteBuffer.allocate(8).order(ByteOrder.BIG_ENDIAN).putLong(chunkIndex).array()
        return blake2bMulti(
            256,
            "CIPHERRELAY-REKEY-V1".toByteArray(StandardCharsets.UTF_8),
            currentKey,
            noncePrefix,
            idxBytes
        )
    }

    private fun readExactOrFail(input: InputStream, count: Int): ByteArray {
        val buf = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val read = input.read(buf, offset, count - offset)
            if (read == -1) {
                throw CryptographicIntegrityException("Unexpected EOF while reading encrypted stream", EOFException())
            }
            offset += read
        }
        return buf
    }

    // --- 6. Recipient-Specific Sealed Key Envelopes (X25519 + BLAKE2b + XChaCha20-Poly1305) ---

    fun sealDekForRecipient(
        dek: ByteArray,
        recipientEncPubKey: ByteArray,
        recipientId: String,
        objectId: String
    ): RecipientKeyEnvelope {
        require(dek.size == KEY_BYTES) { "DEK must be 32 bytes" }
        require(recipientEncPubKey.size == 32) { "X25519 recipient public key must be 32 bytes" }

        val ephGen = X25519KeyPairGenerator()
        ephGen.init(X25519KeyGenerationParameters(secureRandom))
        val ephPair = ephGen.generateKeyPair()
        val ephPrivParams = ephPair.private as X25519PrivateKeyParameters
        val ephPubBytes = (ephPair.public as X25519PublicKeyParameters).encoded

        val agreement = X25519Agreement()
        agreement.init(ephPrivParams)
        val sharedSecret = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(recipientEncPubKey, 0), sharedSecret, 0)

        val nonce24 = blake2bMulti(192, ephPubBytes, recipientEncPubKey)
        val kek = blake2bMulti(
            256,
            "CIPHERRELAY-SEAL-V1".toByteArray(StandardCharsets.UTF_8),
            sharedSecret,
            ephPubBytes,
            recipientEncPubKey
        )
        val aad = "ENVELOPE-V1|$objectId|$recipientId".toByteArray(StandardCharsets.UTF_8)

        return try {
            val wrapped = xChaCha20Poly1305Encrypt(kek, nonce24, dek, aad)
            RecipientKeyEnvelope(
                recipientId = recipientId,
                ephemeralPubKeyB64 = toB64(ephPubBytes),
                wrappedDekB64 = toB64(wrapped),
                recipientFingerprint = computeSingleKeyFingerprint(recipientEncPubKey)
            )
        } finally {
            wipe(sharedSecret)
            wipe(kek)
            wipe(nonce24)
        }
    }

    fun unsealDekForRecipient(
        envelope: RecipientKeyEnvelope,
        recipientEncPrivKey: ByteArray,
        recipientEncPubKey: ByteArray,
        objectId: String
    ): ByteArray {
        require(recipientEncPrivKey.size == 32) { "X25519 private key must be 32 bytes" }
        require(recipientEncPubKey.size == 32) { "X25519 public key must be 32 bytes" }

        val ephPubBytes = fromB64(envelope.ephemeralPubKeyB64)
        val wrappedBytes = fromB64(envelope.wrappedDekB64)
        if (ephPubBytes.size != 32) {
            throw CryptographicIntegrityException("Invalid ephemeral X25519 public key length")
        }

        val agreement = X25519Agreement()
        agreement.init(X25519PrivateKeyParameters(recipientEncPrivKey, 0))
        val sharedSecret = ByteArray(agreement.agreementSize)
        agreement.calculateAgreement(X25519PublicKeyParameters(ephPubBytes, 0), sharedSecret, 0)

        val nonce24 = blake2bMulti(192, ephPubBytes, recipientEncPubKey)
        val kek = blake2bMulti(
            256,
            "CIPHERRELAY-SEAL-V1".toByteArray(StandardCharsets.UTF_8),
            sharedSecret,
            ephPubBytes,
            recipientEncPubKey
        )
        val aad = "ENVELOPE-V1|$objectId|${envelope.recipientId}".toByteArray(StandardCharsets.UTF_8)

        return try {
            xChaCha20Poly1305Decrypt(kek, nonce24, wrappedBytes, aad)
        } finally {
            wipe(sharedSecret)
            wipe(kek)
            wipe(nonce24)
        }
    }

    // --- 7. Argon2id Passcode / Passphrase Wrapping ---

    fun deriveArgon2idKey(
        passcode: String,
        salt: ByteArray,
        memoryKiB: Int = 32768,
        iterations: Int = 3,
        parallelism: Int = 1
    ): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withSalt(salt)
            .withMemoryAsKB(memoryKiB)
            .withIterations(iterations)
            .withParallelism(parallelism)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val passBytes = passcode.toByteArray(StandardCharsets.UTF_8)
        val out = ByteArray(KEY_BYTES)
        return try {
            gen.generateBytes(passBytes, out)
            out
        } finally {
            wipe(passBytes)
        }
    }

    fun wrapDekWithPasscode(
        dek: ByteArray,
        passcode: String,
        objectId: String,
        memoryKiB: Int = 32768,
        iterations: Int = 3,
        parallelism: Int = 1
    ): PasscodeKeyEnvelope {
        require(dek.size == KEY_BYTES) { "DEK must be 32 bytes" }
        require(passcode.isNotEmpty()) { "Passcode must not be empty" }

        val salt = randomBytes(16)
        val nonce = randomBytes(XCHACHA_NONCE_BYTES)
        val kek = deriveArgon2idKey(passcode, salt, memoryKiB, iterations, parallelism)
        val aad = "PASSCODE-V1|$objectId".toByteArray(StandardCharsets.UTF_8)
        return try {
            val wrapped = xChaCha20Poly1305Encrypt(kek, nonce, dek, aad)
            PasscodeKeyEnvelope(
                saltB64 = toB64(salt),
                nonceB64 = toB64(nonce),
                wrappedDekB64 = toB64(wrapped),
                memoryKiB = memoryKiB,
                iterations = iterations,
                parallelism = parallelism
            )
        } finally {
            wipe(kek)
        }
    }

    fun unwrapDekWithPasscode(
        envelope: PasscodeKeyEnvelope,
        passcode: String,
        objectId: String
    ): ByteArray {
        val salt = fromB64(envelope.saltB64)
        val nonce = fromB64(envelope.nonceB64)
        val wrapped = fromB64(envelope.wrappedDekB64)
        val kek = deriveArgon2idKey(
            passcode = passcode,
            salt = salt,
            memoryKiB = envelope.memoryKiB,
            iterations = envelope.iterations,
            parallelism = envelope.parallelism
        )
        val aad = "PASSCODE-V1|$objectId".toByteArray(StandardCharsets.UTF_8)
        return try {
            xChaCha20Poly1305Decrypt(kek, nonce, wrapped, aad)
        } finally {
            wipe(kek)
        }
    }

    // --- 8. Ed25519 Digital Signatures ---

    fun signCanonicalManifest(canonicalManifestJson: String, signPrivateKey: ByteArray): ByteArray {
        require(signPrivateKey.size == 32) { "Ed25519 private key must be 32 bytes" }
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(signPrivateKey, 0))
        val bytes = canonicalManifestJson.toByteArray(StandardCharsets.UTF_8)
        signer.update(bytes, 0, bytes.size)
        return signer.generateSignature()
    }

    fun verifyCanonicalManifest(
        canonicalManifestJson: String,
        signature: ByteArray,
        signPublicKey: ByteArray
    ): Boolean {
        if (signPublicKey.size != 32 || signature.size != 64) return false
        val verifier = Ed25519Signer()
        verifier.init(false, Ed25519PublicKeyParameters(signPublicKey, 0))
        val bytes = canonicalManifestJson.toByteArray(StandardCharsets.UTF_8)
        verifier.update(bytes, 0, bytes.size)
        return verifier.verifySignature(signature)
    }

    // --- 9. High-Level End-to-End Seal & Open Pipeline ---

    fun sealPackage(
        plaintext: ByteArray,
        senderId: String,
        senderIdentity: IdentityKeyMaterial,
        recipients: List<RecipientKeyInput>,
        captureType: String,
        securityLevel: Int,
        mimeType: String,
        displayName: String,
        exifStripped: Boolean,
        expiresAtMs: Long,
        singleUse: Boolean,
        passcode: String? = null,
        contextPolicySummary: String = "",
        argon2MemoryKiB: Int = 32768,
        argon2Iterations: Int = 3
    ): SealedPackageBundle {
        val objectId = generateObjectId()
        val dek = generateDek()

        return try {
            val ctOut = ByteArrayOutputStream(plaintext.size + 256)
            encryptSecretStream(ByteArrayInputStream(plaintext), ctOut, dek, objectId)
            val ciphertext = ctOut.toByteArray()
            val ciphertextHashB64 = toB64(blake2b(ciphertext, 256))

            // Always wrap for each intended recipient (and self if included in recipients list)
            val envelopes = recipients.distinctBy { it.recipientId }.map { recipient ->
                val pubKey = fromB64(recipient.encPublicKeyB64)
                sealDekForRecipient(dek, pubKey, recipient.recipientId, objectId)
            }

            val passcodeEnv = if (!passcode.isNullOrEmpty()) {
                wrapDekWithPasscode(
                    dek = dek,
                    passcode = passcode,
                    objectId = objectId,
                    memoryKiB = argon2MemoryKiB,
                    iterations = argon2Iterations
                )
            } else null

            // Level 2+ minimizes metadata; Level 8+ redacts MIME & display name strictly
            val safeDisplayName = when {
                securityLevel >= 2 -> objectId
                else -> displayName
            }
            val safeMimeType = when {
                securityLevel >= 8 -> "application/octet-stream"
                else -> mimeType
            }

            val manifest = ObjectManifest(
                protocolVersion = 1,
                objectId = objectId,
                ciphertextHashB64 = ciphertextHashB64,
                encryptionFormat = ObjectManifest.CIPHER_SUITE_NAME,
                senderId = senderId,
                senderSignPubKeyB64 = toB64(senderIdentity.signPublicKey),
                senderFingerprint = senderIdentity.fingerprint,
                recipientEnvelopeIds = envelopes.map { it.recipientId }.sorted(),
                captureType = captureType,
                securityLevel = securityLevel,
                mimeType = safeMimeType,
                displayName = safeDisplayName,
                exifStripped = exifStripped,
                createdEpochMs = System.currentTimeMillis(),
                expiresAtMs = expiresAtMs,
                singleUse = singleUse,
                passcodeRequired = passcodeEnv != null,
                contextPolicySummary = contextPolicySummary
            )

            val canonicalJson = manifest.toCanonicalJson()
            val signatureBytes = signCanonicalManifest(canonicalJson, senderIdentity.signPrivateKey)
            val envelopesJson = serializeEnvelopes(envelopes, passcodeEnv)

            SealedPackageBundle(
                objectId = objectId,
                ciphertext = ciphertext,
                ciphertextHashB64 = ciphertextHashB64,
                manifest = manifest,
                canonicalManifestJson = canonicalJson,
                signatureB64 = toB64(signatureBytes),
                recipientEnvelopes = envelopes,
                passcodeEnvelope = passcodeEnv,
                envelopesJson = envelopesJson
            )
        } finally {
            wipe(dek)
        }
    }

    fun openPackage(
        ciphertext: ByteArray,
        canonicalManifestJson: String,
        signatureB64: String,
        envelopesJson: String,
        recipientId: String? = null,
        recipientIdentity: IdentityKeyMaterial? = null,
        passcode: String? = null,
        expectedSenderSignPubKeyB64: String? = null,
        nowEpochMs: Long = System.currentTimeMillis()
    ): DecryptedPackageResult {
        val manifest = try {
            ObjectManifest.fromJson(canonicalManifestJson)
        } catch (e: Exception) {
            throw CryptographicIntegrityException("Malformed package manifest", e)
        }

        // 1. Verify expiry before unlocking
        if (manifest.expiresAtMs > 0L && nowEpochMs > manifest.expiresAtMs) {
            throw CryptographicIntegrityException("Package has expired")
        }

        // 2. Verify Ed25519 sender signature BEFORE trusting manifest contents
        val senderSignPubKey = fromB64(manifest.senderSignPubKeyB64)
        if (expectedSenderSignPubKeyB64 != null && expectedSenderSignPubKeyB64 != manifest.senderSignPubKeyB64) {
            throw CryptographicIntegrityException("Sender signing key mismatch (possible key change or impersonation)")
        }
        val sigBytes = fromB64(signatureB64)
        val senderVerified = verifyCanonicalManifest(canonicalManifestJson, sigBytes, senderSignPubKey)
        if (!senderVerified) {
            throw CryptographicIntegrityException("Invalid Ed25519 sender signature — package tampered or unauthentic")
        }

        // 3. Verify BLAKE2b-256 ciphertext hash matches signed manifest
        val actualHashB64 = toB64(blake2b(ciphertext, 256))
        if (actualHashB64 != manifest.ciphertextHashB64) {
            throw CryptographicIntegrityException("Ciphertext BLAKE2b-256 hash mismatch — payload corrupted or substituted")
        }

        // 4. Unwrap DEK according to security level & available factors
        val (recEnvelopes, passEnvelope) = deserializeEnvelopes(envelopesJson)

        var dekFromKey: ByteArray? = null
        var dekFromPasscode: ByteArray? = null

        try {
            // Level 8+ requires BOTH recipient private key AND independent passcode if both exist
            val requireDualFactor = manifest.securityLevel >= 8 && passEnvelope != null

            if (recipientId != null && recipientIdentity != null) {
                val matchedEnv = recEnvelopes.firstOrNull { it.recipientId == recipientId }
                if (matchedEnv != null) {
                    dekFromKey = unsealDekForRecipient(
                        envelope = matchedEnv,
                        recipientEncPrivKey = recipientIdentity.encPrivateKey,
                        recipientEncPubKey = recipientIdentity.encPublicKey,
                        objectId = manifest.objectId
                    )
                }
            }

            if (passEnvelope != null && !passcode.isNullOrEmpty()) {
                dekFromPasscode = unwrapDekWithPasscode(passEnvelope, passcode, manifest.objectId)
            }

            val dek: ByteArray = when {
                requireDualFactor -> {
                    if (dekFromKey == null || dekFromPasscode == null) {
                        throw CryptographicIntegrityException(
                            "Level ${manifest.securityLevel} requires both authorized recipient key and independent passcode"
                        )
                    }
                    if (!constantTimeEquals(dekFromKey, dekFromPasscode)) {
                        throw CryptographicIntegrityException("Dual-factor DEK verification mismatch")
                    }
                    dekFromKey
                }
                manifest.passcodeRequired && dekFromPasscode == null -> {
                    throw CryptographicIntegrityException("Passcode required to unlock this package")
                }
                dekFromPasscode != null -> dekFromPasscode
                dekFromKey != null -> dekFromKey
                else -> throw CryptographicIntegrityException("No authorized recipient envelope or valid passcode provided")
            }

            // 5. Decrypt & authenticate chunked XChaCha20-Poly1305 stream
            val plainOut = ByteArrayOutputStream(ciphertext.size)
            decryptSecretStream(ByteArrayInputStream(ciphertext), plainOut, dek, manifest.objectId)

            return DecryptedPackageResult(
                plaintext = plainOut.toByteArray(),
                manifest = manifest,
                senderVerified = true,
                ciphertextIntegrityVerified = true
            )
        } finally {
            dekFromKey?.let { wipe(it) }
            dekFromPasscode?.let { wipe(it) }
        }
    }

    // --- 10. Encrypted Identity Backup & Recovery ---

    fun exportEncryptedIdentityBackup(
        identity: IdentityKeyMaterial,
        recoverySecret: String,
        argon2MemoryKiB: Int = 32768,
        argon2Iterations: Int = 3
    ): String {
        val payloadJson = JSONObject().apply {
            put("encPrivateKeyB64", toB64(identity.encPrivateKey))
            put("encPublicKeyB64", toB64(identity.encPublicKey))
            put("signPrivateKeyB64", toB64(identity.signPrivateKey))
            put("signPublicKeyB64", toB64(identity.signPublicKey))
            put("fingerprint", identity.fingerprint)
            put("keyVersion", identity.keyVersion)
        }.toString()

        val salt = randomBytes(16)
        val nonce = randomBytes(XCHACHA_NONCE_BYTES)
        val kek = deriveArgon2idKey(recoverySecret, salt, argon2MemoryKiB, argon2Iterations, 1)
        val plainBytes = payloadJson.toByteArray(StandardCharsets.UTF_8)
        return try {
            val ct = xChaCha20Poly1305Encrypt(
                kek,
                nonce,
                plainBytes,
                "IDENTITY-BACKUP-V1".toByteArray(StandardCharsets.UTF_8)
            )
            JSONObject().apply {
                put("format", "CIPHERRELAY_IDENTITY_BACKUP_V1")
                put("saltB64", toB64(salt))
                put("nonceB64", toB64(nonce))
                put("memoryKiB", argon2MemoryKiB)
                put("iterations", argon2Iterations)
                put("ciphertextB64", toB64(ct))
            }.toString()
        } finally {
            wipe(kek)
            wipe(plainBytes)
        }
    }

    fun importEncryptedIdentityBackup(backupJson: String, recoverySecret: String): IdentityKeyMaterial {
        val obj = JSONObject(backupJson)
        if (obj.optString("format") != "CIPHERRELAY_IDENTITY_BACKUP_V1") {
            throw CryptographicIntegrityException("Unsupported identity backup format")
        }
        val salt = fromB64(obj.getString("saltB64"))
        val nonce = fromB64(obj.getString("nonceB64"))
        val ct = fromB64(obj.getString("ciphertextB64"))
        val mem = obj.getInt("memoryKiB")
        val iters = obj.getInt("iterations")
        val kek = deriveArgon2idKey(recoverySecret, salt, mem, iters, 1)
        val plain = try {
            xChaCha20Poly1305Decrypt(kek, nonce, ct, "IDENTITY-BACKUP-V1".toByteArray(StandardCharsets.UTF_8))
        } finally {
            wipe(kek)
        }
        return try {
            val inner = JSONObject(String(plain, StandardCharsets.UTF_8))
            val encPub = fromB64(inner.getString("encPublicKeyB64"))
            val signPub = fromB64(inner.getString("signPublicKeyB64"))
            val computedFp = computeKeyFingerprint(encPub, signPub)
            IdentityKeyMaterial(
                encPrivateKey = fromB64(inner.getString("encPrivateKeyB64")),
                encPublicKey = encPub,
                signPrivateKey = fromB64(inner.getString("signPrivateKeyB64")),
                signPublicKey = signPub,
                fingerprint = computedFp,
                keyVersion = inner.optInt("keyVersion", 1)
            )
        } finally {
            wipe(plain)
        }
    }

    // --- Serialization & Utilities ---

    fun serializeEnvelopes(
        recipientEnvelopes: List<RecipientKeyEnvelope>,
        passcodeEnvelope: PasscodeKeyEnvelope?
    ): String {
        val root = JSONObject()
        val arr = JSONArray()
        for (env in recipientEnvelopes) {
            arr.put(JSONObject().apply {
                put("recipientId", env.recipientId)
                put("ephemeralPubKeyB64", env.ephemeralPubKeyB64)
                put("wrappedDekB64", env.wrappedDekB64)
                put("recipientFingerprint", env.recipientFingerprint)
            })
        }
        root.put("recipients", arr)
        if (passcodeEnvelope != null) {
            root.put("passcode", JSONObject().apply {
                put("saltB64", passcodeEnvelope.saltB64)
                put("nonceB64", passcodeEnvelope.nonceB64)
                put("wrappedDekB64", passcodeEnvelope.wrappedDekB64)
                put("memoryKiB", passcodeEnvelope.memoryKiB)
                put("iterations", passcodeEnvelope.iterations)
                put("parallelism", passcodeEnvelope.parallelism)
            })
        }
        return root.toString()
    }

    fun deserializeEnvelopes(json: String): Pair<List<RecipientKeyEnvelope>, PasscodeKeyEnvelope?> {
        val root = JSONObject(json)
        val arr = root.optJSONArray("recipients") ?: JSONArray()
        val list = List(arr.length()) { i ->
            val o = arr.getJSONObject(i)
            RecipientKeyEnvelope(
                recipientId = o.getString("recipientId"),
                ephemeralPubKeyB64 = o.getString("ephemeralPubKeyB64"),
                wrappedDekB64 = o.getString("wrappedDekB64"),
                recipientFingerprint = o.optString("recipientFingerprint", "")
            )
        }
        val pObj = root.optJSONObject("passcode")
        val pass = if (pObj != null) {
            PasscodeKeyEnvelope(
                saltB64 = pObj.getString("saltB64"),
                nonceB64 = pObj.getString("nonceB64"),
                wrappedDekB64 = pObj.getString("wrappedDekB64"),
                memoryKiB = pObj.getInt("memoryKiB"),
                iterations = pObj.getInt("iterations"),
                parallelism = pObj.getInt("parallelism")
            )
        } else null
        return list to pass
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    fun wipe(bytes: ByteArray) {
        bytes.fill(0)
    }

    fun toB64(bytes: ByteArray): String = Base64.toBase64String(bytes)

    fun fromB64(b64: String): ByteArray = Base64.decode(b64)
}
