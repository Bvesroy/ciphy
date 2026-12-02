package com.example.audio

import android.graphics.Bitmap
import com.example.crypto.MediaCryptoEngine
import com.example.crypto.MediaDecryptedPayload
import com.example.data.AudioEncodingFormat
import com.example.data.ImageStegoMethod
import com.example.data.MediaCipherAlgorithm
import com.example.stego.ImageStegoEngine
import com.example.stego.StegoEmbedResult
import com.example.stego.StegoMultiPayloadBundle
import com.example.stego.StegoSecretItem

enum class ConversionFidelity {
    REVERSIBLE_EXACT,
    STEGANOGRAPHIC_LOSSLESS_PNG,
    LOSSY_EXPERIMENTAL
}

data class MultimediaConversionOutput(
    val outputBytes: ByteArray,
    val outputMimeType: String,
    val outputFileName: String,
    val fidelity: ConversionFidelity,
    val cipherUsed: MediaCipherAlgorithm,
    val plaintextSha256Hex: String,
    val textPreview: String? = null,
    val details: String
)

/**
 * Unified Multimedia Encoding Engine transforming encrypted payloads cleanly across
 * compatible carrier types:
 * - Image / Audio / Text / File -> Steganographic Image Carrier (PNG)
 * - Image / Audio / Text / File -> Audio Carrier (WAV LSB / DTMF / BFSK / BPSK / 4-QAM / Echo)
 * - Audio / Binary -> Image Matrix PNG (exact reversible) or Spectrogram PNG (experimental)
 * - Any Binary / Video -> Encrypted Payload / Numeric-Text Representation (Binary / Hex / Base64 / Morse)
 *
 * Strictly separates cryptography, reversible binary encoding, lossless steganography,
 * and lossy experimental media transformations.
 */
object MultimediaEncodingEngine {

    /**
     * Encrypts 1 or more secret items (image, audio, text, or file) and embeds them inside
     * a lossless PNG cover image using automatic or manual steganography + RS-ECC.
     */
    fun encryptAndEmbedInImage(
        coverBitmap: Bitmap,
        secrets: List<StegoSecretItem>,
        recipientEncPubKeys: List<Pair<String, ByteArray>>,
        passphrase: String? = null,
        cipher: MediaCipherAlgorithm = MediaCipherAlgorithm.XCHACHA20_POLY1305,
        autoSelectStego: Boolean = true,
        preferredMethod: ImageStegoMethod = ImageStegoMethod.ADAPTIVE_LSB,
        enableReedSolomon: Boolean = true,
        verifyRoundTrip: Boolean = true
    ): Result<Pair<MultimediaConversionOutput, StegoEmbedResult>> = runCatching {
        require(secrets.isNotEmpty()) { "At least one secret payload is required." }
        val isMulti = secrets.size > 1
        val plainBytes = if (isMulti) StegoMultiPayloadBundle.pack(secrets) else secrets.first().data
        val mime = if (isMulti) "application/x-cipherrelay-bundle" else secrets.first().mimeType
        val name = if (isMulti) "multi_secret_bundle_${secrets.size}.bin" else secrets.first().fileName

        val encrypted = MediaCryptoEngine.encrypt(
            plaintext = plainBytes,
            mimeType = mime,
            fileName = name,
            algorithm = cipher,
            recipientEncPubKeys = recipientEncPubKeys,
            passphrase = passphrase,
            isMultiBundle = isMulti
        )

        val embedRes = ImageStegoEngine.embedEncryptedPayload(
            coverBitmap = coverBitmap,
            encryptedPayload = encrypted.serializedBytes,
            autoSelect = autoSelectStego,
            preferredMethod = preferredMethod,
            enableReedSolomon = enableReedSolomon,
            verifyExtraction = verifyRoundTrip
        ).getOrThrow()

        val out = MultimediaConversionOutput(
            outputBytes = embedRes.carrierPngBytes,
            outputMimeType = "image/png",
            outputFileName = "stego_carrier_${System.currentTimeMillis()}.png",
            fidelity = ConversionFidelity.STEGANOGRAPHIC_LOSSLESS_PNG,
            cipherUsed = cipher,
            plaintextSha256Hex = encrypted.plaintextSha256Hex,
            details = "${embedRes.selectionRationale} | Cipher: ${cipher.displayName} | Verified: ${embedRes.verifiedRoundTrip}"
        )
        out to embedRes
    }

    /**
     * Encrypts any binary payload (audio, image, text, or file) and encodes it into any of the
     * 12 audio/numeric/image representations.
     */
    fun encryptAndEncodeMultimedia(
        plaintext: ByteArray,
        inputMimeType: String,
        inputFileName: String,
        targetFormat: AudioEncodingFormat,
        recipientEncPubKeys: List<Pair<String, ByteArray>>,
        passphrase: String? = null,
        cipher: MediaCipherAlgorithm = MediaCipherAlgorithm.XCHACHA20_POLY1305,
        coverWavBytes: ByteArray? = null,
        enableReedSolomon: Boolean = true
    ): Result<MultimediaConversionOutput> = runCatching {
        val encrypted = MediaCryptoEngine.encrypt(
            plaintext = plaintext,
            mimeType = inputMimeType,
            fileName = inputFileName,
            algorithm = cipher,
            recipientEncPubKeys = recipientEncPubKeys,
            passphrase = passphrase
        )
        val encoded = AudioEncodingEngine.encode(
            encryptedPayload = encrypted.serializedBytes,
            format = targetFormat,
            coverWavBytes = coverWavBytes,
            useReedSolomon = enableReedSolomon
        ).getOrThrow()

        MultimediaConversionOutput(
            outputBytes = encoded.outputBytes,
            outputMimeType = encoded.outputMimeType,
            outputFileName = encoded.outputFileName,
            fidelity = if (encoded.isReversibleExact) ConversionFidelity.REVERSIBLE_EXACT else ConversionFidelity.LOSSY_EXPERIMENTAL,
            cipherUsed = cipher,
            plaintextSha256Hex = encrypted.plaintextSha256Hex,
            textPreview = encoded.textPreview,
            details = "${encoded.notes} | Cipher: ${cipher.displayName}"
        )
    }

    /**
     * Reconstructs and decrypts an encoded audio/matrix/text representation and verifies
     * its SHA-256 cryptographic hash automatically.
     */
    fun decodeAndDecryptMultimedia(
        encodedBytes: ByteArray,
        format: AudioEncodingFormat,
        recipientId: String? = null,
        recipientEncPrivKeys: List<ByteArray> = emptyList(),
        passphrase: String? = null
    ): Result<MediaDecryptedPayload> = runCatching {
        val encryptedBlob = AudioEncodingEngine.decode(encodedBytes, format).getOrThrow()
        decryptWithAnyKey(encryptedBlob, recipientId, recipientEncPrivKeys, passphrase)
    }

    /**
     * Extracts and decrypts a steganographic PNG carrier across all registered image stego
     * engines automatically.
     */
    fun extractAndDecryptStegoImage(
        carrierBytes: ByteArray,
        recipientId: String? = null,
        recipientEncPrivKeys: List<ByteArray> = emptyList(),
        passphrase: String? = null
    ): Result<Pair<MediaDecryptedPayload, String>> = runCatching {
        val extracted = ImageStegoEngine.detectAndExtract(carrierBytes)
            ?: error("No valid CipherRelay steganographic payload detected in this image.")
        val decrypted = decryptWithAnyKey(extracted.encryptedPayload, recipientId, recipientEncPrivKeys, passphrase)
        val engineInfo = "${extracted.methodDetected.displayName}${if (extracted.reedSolomonRecovered) " + RS-ECC" else ""}"
        decrypted to engineInfo
    }

    private fun decryptWithAnyKey(
        blob: ByteArray,
        recipientId: String?,
        privKeys: List<ByteArray>,
        passphrase: String?
    ): MediaDecryptedPayload {
        var lastErr: Exception? = null
        for (priv in privKeys) {
            try {
                return MediaCryptoEngine.decrypt(blob, recipientId, priv, passphrase)
            } catch (e: Exception) {
                lastErr = e
            }
        }
        if (!passphrase.isNullOrBlank()) {
            return MediaCryptoEngine.decrypt(blob, null, null, passphrase)
        }
        throw (lastErr ?: IllegalStateException("No authorized key available to decrypt payload"))
    }
}
