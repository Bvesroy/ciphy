package com.example.crypto

import com.example.data.MediaCipherAlgorithm
import org.bouncycastle.crypto.agreement.X25519Agreement
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.Argon2Parameters
import org.bouncycastle.crypto.params.HKDFParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.crypto.params.X25519KeyGenerationParameters
import org.bouncycastle.crypto.params.X25519PrivateKeyParameters
import org.bouncycastle.crypto.params.X25519PublicKeyParameters
import org.bouncycastle.crypto.generators.X25519KeyPairGenerator
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Independent, authenticated multimedia encryption engine supporting both
 * XChaCha20-Poly1305 (192-bit nonce) and AES-256-GCM (96-bit nonce),
 * with X25519 ephemeral key agreement, HKDF-SHA256 subkey derivation,
 * optional Argon2id passphrase wrapping, and SHA-256 plaintext integrity verification.
 *
 * Used independently of steganography so that EVERY embedded steganographic or encoded
 * multimedia payload is cryptographically authenticated before embedding/encoding.
 */
data class MediaEncryptedBlob(
    val serializedBytes: ByteArray,
    val algorithm: MediaCipherAlgorithm,
    val plaintextSha256Hex: String,
    val payloadMimeType: String,
    val payloadName: String
)

data class MediaDecryptedPayload(
    val plaintext: ByteArray,
    val algorithm: MediaCipherAlgorithm,
    val plaintextSha256Hex: String,
    val mimeType: String,
    val fileName: String,
    val isMultiBundle: Boolean = false
)

object MediaCryptoEngine {
    private val MAGIC = byteArrayOf('C'.code.toByte(), 'R'.code.toByte(), 'M'.code.toByte(), '2'.code.toByte())
    private const val VERSION: Byte = 2
    private const val FLAG_X25519_WRAPPED: Int = 0x01
    private const val FLAG_PASSCODE_WRAPPED: Int = 0x02
    private const val FLAG_MULTI_BUNDLE: Int = 0x04

    private val secureRandom = SecureRandom()

    fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }

    fun encrypt(
        plaintext: ByteArray,
        mimeType: String,
        fileName: String,
        algorithm: MediaCipherAlgorithm = MediaCipherAlgorithm.XCHACHA20_POLY1305,
        recipientEncPubKeys: List<Pair<String, ByteArray>> = emptyList(),
        passphrase: String? = null,
        isMultiBundle: Boolean = false
    ): MediaEncryptedBlob {
        require(recipientEncPubKeys.isNotEmpty() || !passphrase.isNullOrBlank()) {
            "At least one recipient public key or passphrase is required to encrypt multimedia payload."
        }
        val cek = ByteArray(32).also { secureRandom.nextBytes(it) }
        val salt = ByteArray(16).also { secureRandom.nextBytes(it) }
        val plaintextHash = MessageDigest.getInstance("SHA-256").digest(plaintext)
        val plaintextHashHex = plaintextHash.joinToString("") { "%02x".format(it) }

        val algByte: Byte = when (algorithm) {
            MediaCipherAlgorithm.XCHACHA20_POLY1305 -> 1
            MediaCipherAlgorithm.AES_256_GCM -> 2
        }
        val flags = (if (recipientEncPubKeys.isNotEmpty()) FLAG_X25519_WRAPPED else 0) or
            (if (!passphrase.isNullOrBlank()) FLAG_PASSCODE_WRAPPED else 0) or
            (if (isMultiBundle) FLAG_MULTI_BUNDLE else 0)

        try {
            val contentKey = hkdfSha256(cek, salt, "CIPHERRELAY-MEDIA-CONTENT-V2", 32)
            val nonceSize = if (algorithm == MediaCipherAlgorithm.XCHACHA20_POLY1305) 24 else 12
            val contentNonce = ByteArray(nonceSize).also { secureRandom.nextBytes(it) }

            val metaBytes = "$mimeType\n$fileName".toByteArray(StandardCharsets.UTF_8)
            val aad = buildAad(algByte, flags.toByte(), salt, plaintextHash, metaBytes)

            val ciphertext = when (algorithm) {
                MediaCipherAlgorithm.XCHACHA20_POLY1305 ->
                    aeadXChaCha20Encrypt(contentKey, contentNonce, plaintext, aad)
                MediaCipherAlgorithm.AES_256_GCM ->
                    aeadAes256GcmEncrypt(contentKey, contentNonce, plaintext, aad)
            }
            CipherRelayCryptoEngine.wipe(contentKey)

            val out = ByteArrayOutputStream(256 + ciphertext.size)
            DataOutputStream(out).use { dos ->
                dos.write(MAGIC)
                dos.writeByte(VERSION.toInt())
                dos.writeByte(algByte.toInt())
                dos.writeByte(flags)
                dos.write(salt)
                dos.write(plaintextHash)
                dos.writeShort(metaBytes.size)
                dos.write(metaBytes)

                // Recipient X25519 key envelopes (each gets fresh ephemeral key + HKDF-SHA256 wrap key)
                dos.writeShort(recipientEncPubKeys.size)
                for ((recId, recPub) in recipientEncPubKeys) {
                    require(recPub.size == 32) { "Recipient X25519 key must be 32 bytes" }
                    val ephGen = X25519KeyPairGenerator()
                    ephGen.init(X25519KeyGenerationParameters(secureRandom))
                    val ephPair = ephGen.generateKeyPair()
                    val ephPriv = ephPair.private as X25519PrivateKeyParameters
                    val ephPubBytes = (ephPair.public as X25519PublicKeyParameters).encoded

                    val agreement = X25519Agreement()
                    agreement.init(ephPriv)
                    val shared = ByteArray(agreement.agreementSize)
                    agreement.calculateAgreement(X25519PublicKeyParameters(recPub, 0), shared, 0)

                    val kek = hkdfSha256(shared, salt, "CIPHERRELAY-MEDIA-WRAP-V2|$recId", 32)
                    val wrapNonce = ByteArray(12).also { secureRandom.nextBytes(it) }
                    val wrappedCek = aeadAes256GcmEncrypt(kek, wrapNonce, cek, recId.toByteArray(StandardCharsets.UTF_8))

                    CipherRelayCryptoEngine.wipe(shared)
                    CipherRelayCryptoEngine.wipe(kek)

                    val idBytes = recId.toByteArray(StandardCharsets.UTF_8)
                    dos.writeShort(idBytes.size)
                    dos.write(idBytes)
                    dos.write(ephPubBytes) // 32 bytes
                    dos.write(wrapNonce) // 12 bytes
                    dos.writeShort(wrappedCek.size)
                    dos.write(wrappedCek)
                }

                // Optional Argon2id passphrase envelope
                if (!passphrase.isNullOrBlank()) {
                    val passSalt = ByteArray(16).also { secureRandom.nextBytes(it) }
                    val passKey = deriveArgon2idKey(passphrase, passSalt)
                    val wrapNonce = ByteArray(12).also { secureRandom.nextBytes(it) }
                    val wrappedCek = aeadAes256GcmEncrypt(passKey, wrapNonce, cek, "PASSCODE-WRAP-V2".toByteArray(StandardCharsets.UTF_8))
                    CipherRelayCryptoEngine.wipe(passKey)
                    dos.write(passSalt) // 16 bytes
                    dos.write(wrapNonce) // 12 bytes
                    dos.writeShort(wrappedCek.size)
                    dos.write(wrappedCek)
                }

                dos.writeByte(contentNonce.size)
                dos.write(contentNonce)
                dos.writeInt(ciphertext.size)
                dos.write(ciphertext)
            }

            return MediaEncryptedBlob(
                serializedBytes = out.toByteArray(),
                algorithm = algorithm,
                plaintextSha256Hex = plaintextHashHex,
                payloadMimeType = mimeType,
                payloadName = fileName
            )
        } finally {
            CipherRelayCryptoEngine.wipe(cek)
        }
    }

    fun isMediaEncryptedBlob(bytes: ByteArray): Boolean =
        bytes.size > 64 &&
            bytes[0] == MAGIC[0] &&
            bytes[1] == MAGIC[1] &&
            bytes[2] == MAGIC[2] &&
            bytes[3] == MAGIC[3]

    fun decrypt(
        serializedBytes: ByteArray,
        recipientId: String? = null,
        recipientEncPrivKey: ByteArray? = null,
        passphrase: String? = null
    ): MediaDecryptedPayload {
        if (!isMediaEncryptedBlob(serializedBytes)) {
            throw CryptographicIntegrityException("Not a valid CipherRelay Media v2 encrypted envelope")
        }
        val dis = DataInputStream(ByteArrayInputStream(serializedBytes))
        val magic = ByteArray(4).also { dis.readFully(it) }
        if (!magic.contentEquals(MAGIC)) throw CryptographicIntegrityException("Invalid envelope magic")
        val version = dis.readByte()
        if (version != VERSION) throw CryptographicIntegrityException("Unsupported media envelope version: $version")

        val algByte = dis.readByte()
        val algorithm = when (algByte.toInt()) {
            1 -> MediaCipherAlgorithm.XCHACHA20_POLY1305
            2 -> MediaCipherAlgorithm.AES_256_GCM
            else -> throw CryptographicIntegrityException("Unknown cipher algorithm ID: $algByte")
        }
        val flags = dis.readUnsignedByte()
        val salt = ByteArray(16).also { dis.readFully(it) }
        val expectedHash = ByteArray(32).also { dis.readFully(it) }
        val metaLen = dis.readUnsignedShort()
        if (metaLen > 4096) throw CryptographicIntegrityException("Oversized metadata header")
        val metaBytes = ByteArray(metaLen).also { dis.readFully(it) }
        val metaParts = String(metaBytes, StandardCharsets.UTF_8).split("\n", limit = 2)
        val mimeType = metaParts.getOrNull(0).orEmpty().ifBlank { "application/octet-stream" }
        val fileName = metaParts.getOrNull(1).orEmpty().ifBlank { "payload.bin" }

        val recCount = dis.readUnsignedShort()
        if (recCount > 64) throw CryptographicIntegrityException("Too many recipient envelopes")

        var recoveredCek: ByteArray? = null
        for (i in 0 until recCount) {
            val idLen = dis.readUnsignedShort()
            if (idLen > 256) throw CryptographicIntegrityException("Oversized recipient ID")
            val idStr = String(ByteArray(idLen).also { dis.readFully(it) }, StandardCharsets.UTF_8)
            val ephPub = ByteArray(32).also { dis.readFully(it) }
            val wrapNonce = ByteArray(12).also { dis.readFully(it) }
            val wrapLen = dis.readUnsignedShort()
            if (wrapLen > 128) throw CryptographicIntegrityException("Invalid wrapped key length")
            val wrapped = ByteArray(wrapLen).also { dis.readFully(it) }

            if (recoveredCek == null && recipientEncPrivKey != null && recipientEncPrivKey.size == 32 &&
                (recipientId == null || recipientId == idStr)
            ) {
                val agreement = X25519Agreement()
                agreement.init(X25519PrivateKeyParameters(recipientEncPrivKey, 0))
                val shared = ByteArray(agreement.agreementSize)
                agreement.calculateAgreement(X25519PublicKeyParameters(ephPub, 0), shared, 0)
                val kek = hkdfSha256(shared, salt, "CIPHERRELAY-MEDIA-WRAP-V2|$idStr", 32)
                CipherRelayCryptoEngine.wipe(shared)
                try {
                    recoveredCek = aeadAes256GcmDecrypt(kek, wrapNonce, wrapped, idStr.toByteArray(StandardCharsets.UTF_8))
                } catch (_: Exception) {
                    // Try next matching envelope if key rotated
                } finally {
                    CipherRelayCryptoEngine.wipe(kek)
                }
            }
        }

        if ((flags and FLAG_PASSCODE_WRAPPED) != 0) {
            val passSalt = ByteArray(16).also { dis.readFully(it) }
            val wrapNonce = ByteArray(12).also { dis.readFully(it) }
            val wrapLen = dis.readUnsignedShort()
            if (wrapLen > 128) throw CryptographicIntegrityException("Invalid passcode wrap length")
            val wrapped = ByteArray(wrapLen).also { dis.readFully(it) }

            if (recoveredCek == null && !passphrase.isNullOrBlank()) {
                val passKey = deriveArgon2idKey(passphrase, passSalt)
                try {
                    recoveredCek = aeadAes256GcmDecrypt(passKey, wrapNonce, wrapped, "PASSCODE-WRAP-V2".toByteArray(StandardCharsets.UTF_8))
                } catch (e: Exception) {
                    throw CryptographicIntegrityException("Invalid passphrase for encrypted multimedia payload", e)
                } finally {
                    CipherRelayCryptoEngine.wipe(passKey)
                }
            }
        }

        val cek = recoveredCek
            ?: throw CryptographicIntegrityException("No authorized key or passphrase could unwrap this media payload")

        try {
            val nonceLen = dis.readUnsignedByte()
            if (nonceLen != 12 && nonceLen != 24) throw CryptographicIntegrityException("Invalid nonce length: $nonceLen")
            val contentNonce = ByteArray(nonceLen).also { dis.readFully(it) }
            val ctLen = dis.readInt()
            if (ctLen < 16 || ctLen > 64 * 1024 * 1024) throw CryptographicIntegrityException("Invalid ciphertext size: $ctLen")
            val ciphertext = ByteArray(ctLen).also { dis.readFully(it) }

            val contentKey = hkdfSha256(cek, salt, "CIPHERRELAY-MEDIA-CONTENT-V2", 32)
            val aad = buildAad(algByte, flags.toByte(), salt, expectedHash, metaBytes)
            val plaintext = try {
                when (algorithm) {
                    MediaCipherAlgorithm.XCHACHA20_POLY1305 ->
                        aeadXChaCha20Decrypt(contentKey, contentNonce, ciphertext, aad)
                    MediaCipherAlgorithm.AES_256_GCM ->
                        aeadAes256GcmDecrypt(contentKey, contentNonce, ciphertext, aad)
                }
            } finally {
                CipherRelayCryptoEngine.wipe(contentKey)
            }

            val actualHash = MessageDigest.getInstance("SHA-256").digest(plaintext)
            if (!MessageDigest.isEqual(actualHash, expectedHash)) {
                CipherRelayCryptoEngine.wipe(plaintext)
                throw CryptographicIntegrityException("SHA-256 plaintext integrity mismatch after decryption")
            }

            return MediaDecryptedPayload(
                plaintext = plaintext,
                algorithm = algorithm,
                plaintextSha256Hex = actualHash.joinToString("") { "%02x".format(it) },
                mimeType = mimeType,
                fileName = fileName,
                isMultiBundle = (flags and FLAG_MULTI_BUNDLE) != 0
            )
        } finally {
            CipherRelayCryptoEngine.wipe(cek)
        }
    }

    private fun buildAad(
        algByte: Byte,
        flagsByte: Byte,
        salt: ByteArray,
        plaintextHash: ByteArray,
        metaBytes: ByteArray
    ): ByteArray {
        val out = ByteArrayOutputStream(64 + metaBytes.size)
        out.write(MAGIC)
        out.write(VERSION.toInt())
        out.write(algByte.toInt())
        out.write(flagsByte.toInt())
        out.write(salt)
        out.write(plaintextHash)
        out.write(metaBytes)
        return out.toByteArray()
    }

    private fun hkdfSha256(ikm: ByteArray, salt: ByteArray, info: String, length: Int): ByteArray {
        val hkdf = HKDFBytesGenerator(SHA256Digest())
        hkdf.init(HKDFParameters(ikm, salt, info.toByteArray(StandardCharsets.UTF_8)))
        return ByteArray(length).also { hkdf.generateBytes(it, 0, length) }
    }

    private fun deriveArgon2idKey(passphrase: String, salt: ByteArray): ByteArray {
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withMemoryAsKB(16_384)
            .withIterations(3)
            .withParallelism(1)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val passBytes = passphrase.toByteArray(StandardCharsets.UTF_8)
        return try {
            ByteArray(32).also { gen.generateBytes(passBytes, it) }
        } finally {
            CipherRelayCryptoEngine.wipe(passBytes)
        }
    }

    private fun aeadAes256GcmEncrypt(key: ByteArray, nonce12: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce12))
        cipher.updateAAD(aad)
        return cipher.doFinal(plain)
    }

    private fun aeadAes256GcmDecrypt(key: ByteArray, nonce12: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(128, nonce12))
        cipher.updateAAD(aad)
        return cipher.doFinal(ct)
    }

    private fun aeadXChaCha20Encrypt(key32: ByteArray, nonce24: ByteArray, plain: ByteArray, aad: ByteArray): ByteArray {
        val subKey = hChaCha20(key32, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12).apply { System.arraycopy(nonce24, 16, this, 4, 8) }
        try {
            val cipher = ChaCha20Poly1305()
            cipher.init(true, AEADParameters(KeyParameter(subKey), 128, nonce12, aad))
            val out = ByteArray(cipher.getOutputSize(plain.size))
            val len = cipher.processBytes(plain, 0, plain.size, out, 0)
            val fin = cipher.doFinal(out, len)
            return out.copyOf(len + fin)
        } finally {
            CipherRelayCryptoEngine.wipe(subKey)
        }
    }

    private fun aeadXChaCha20Decrypt(key32: ByteArray, nonce24: ByteArray, ct: ByteArray, aad: ByteArray): ByteArray {
        val subKey = hChaCha20(key32, nonce24.copyOfRange(0, 16))
        val nonce12 = ByteArray(12).apply { System.arraycopy(nonce24, 16, this, 4, 8) }
        try {
            val cipher = ChaCha20Poly1305()
            cipher.init(false, AEADParameters(KeyParameter(subKey), 128, nonce12, aad))
            val out = ByteArray(cipher.getOutputSize(ct.size))
            val len = cipher.processBytes(ct, 0, ct.size, out, 0)
            val fin = cipher.doFinal(out, len)
            return out.copyOf(len + fin)
        } finally {
            CipherRelayCryptoEngine.wipe(subKey)
        }
    }

    /** Standard HChaCha20 (draft-irtf-cfrg-xchacha) deriving 32-byte subkey from 32-byte key + 16-byte nonce prefix. */
    private fun hChaCha20(key32: ByteArray, nonce16: ByteArray): ByteArray {
        val state = IntArray(16)
        state[0] = 0x61707865
        state[1] = 0x3320646e
        state[2] = 0x79622d32
        state[3] = 0x6b206574
        for (i in 0 until 8) state[4 + i] = le32(key32, i * 4)
        for (i in 0 until 4) state[12 + i] = le32(nonce16, i * 4)

        repeat(10) {
            qr(state, 0, 4, 8, 12); qr(state, 1, 5, 9, 13); qr(state, 2, 6, 10, 14); qr(state, 3, 7, 11, 15)
            qr(state, 0, 5, 10, 15); qr(state, 1, 6, 11, 12); qr(state, 2, 7, 8, 13); qr(state, 3, 4, 9, 14)
        }
        val out = ByteArray(32)
        for (i in 0 until 4) putLe32(out, i * 4, state[i])
        for (i in 0 until 4) putLe32(out, 16 + i * 4, state[12 + i])
        state.fill(0)
        return out
    }

    private fun qr(s: IntArray, a: Int, b: Int, c: Int, d: Int) {
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 16)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 12)
        s[a] += s[b]; s[d] = Integer.rotateLeft(s[d] xor s[a], 8)
        s[c] += s[d]; s[b] = Integer.rotateLeft(s[b] xor s[c], 7)
    }

    private fun le32(b: ByteArray, off: Int): Int =
        (b[off].toInt() and 0xFF) or
            ((b[off + 1].toInt() and 0xFF) shl 8) or
            ((b[off + 2].toInt() and 0xFF) shl 16) or
            ((b[off + 3].toInt() and 0xFF) shl 24)

    private fun putLe32(b: ByteArray, off: Int, v: Int) {
        b[off] = (v and 0xFF).toByte()
        b[off + 1] = ((v ushr 8) and 0xFF).toByte()
        b[off + 2] = ((v ushr 16) and 0xFF).toByte()
        b[off + 3] = ((v ushr 24) and 0xFF).toByte()
    }
}
