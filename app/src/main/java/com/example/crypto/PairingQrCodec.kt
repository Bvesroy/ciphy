package com.example.crypto

import android.graphics.Bitmap
import android.graphics.Color
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import org.json.JSONObject
import java.net.URLDecoder
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

/**
 * Structured peer pairing payload encoded inside a CipherRelay QR code.
 */
data class PairingQrPayload(
    val userId: String,
    val pairingPassword: String,
    val displayHandle: String = "",
    val publicEncKeyB64: String? = null,
    val publicSignKeyB64: String? = null
)

/**
 * Encodes and decodes CipherRelay peer pairing QR codes (`cipherrelay://pair?v=1&...`),
 * generates crisp high-contrast QR bitmaps, and decodes QR codes from both live CameraX
 * YUV_420_888 frames and imported Bitmap screenshots using pure-JVM ZXing (zero Play Services).
 */
object PairingQrCodec {
    private const val SCHEME_PREFIX = "cipherrelay://pair"

    fun encode(payload: PairingQrPayload): String {
        val sb = StringBuilder(SCHEME_PREFIX).append("?v=1")
        sb.append("&u=").append(urlEnc(payload.userId.trim()))
        sb.append("&p=").append(urlEnc(payload.pairingPassword.trim()))
        if (payload.displayHandle.isNotBlank()) {
            sb.append("&h=").append(urlEnc(payload.displayHandle.trim().take(48)))
        }
        if (!payload.publicEncKeyB64.isNullOrBlank()) {
            sb.append("&e=").append(urlEnc(payload.publicEncKeyB64.trim()))
        }
        if (!payload.publicSignKeyB64.isNullOrBlank()) {
            sb.append("&s=").append(urlEnc(payload.publicSignKeyB64.trim()))
        }
        return sb.toString()
    }

    /**
     * Parses a scanned QR string into a [PairingQrPayload].
     * Supports:
     * 1. Canonical URI: `cipherrelay://pair?v=1&u=...&p=...&h=...&e=...&s=...`
     * 2. JSON object: `{"uid":"...","pass":"...","handle":"...","enc":"...","sign":"..."}`
     * 3. Plain-text copied invite: `CipherRelay User ID: ...\nPairing Password: ...`
     */
    fun decode(rawText: String): PairingQrPayload? {
        val trimmed = rawText.trim()
        if (trimmed.isEmpty()) return null

        // 1. Canonical URI format
        if (trimmed.startsWith(SCHEME_PREFIX, ignoreCase = true)) {
            val queryIdx = trimmed.indexOf('?')
            if (queryIdx < 0 || queryIdx >= trimmed.length - 1) return null
            val params = mutableMapOf<String, String>()
            trimmed.substring(queryIdx + 1).split("&").forEach { part ->
                val eq = part.indexOf('=')
                if (eq > 0) {
                    val key = urlDec(part.substring(0, eq))
                    val value = urlDec(part.substring(eq + 1))
                    params[key] = value
                }
            }
            val uid = params["u"]?.trim().orEmpty()
            val pass = params["p"]?.trim().orEmpty()
            if (uid.isBlank() || pass.length < 4) return null
            return PairingQrPayload(
                userId = uid,
                pairingPassword = pass,
                displayHandle = params["h"]?.trim().orEmpty(),
                publicEncKeyB64 = params["e"]?.trim()?.takeIf { it.isNotBlank() },
                publicSignKeyB64 = params["s"]?.trim()?.takeIf { it.isNotBlank() }
            )
        }

        // 2. JSON fallback format
        if (trimmed.startsWith("{") && trimmed.endsWith("}")) {
            return runCatching {
                val obj = JSONObject(trimmed)
                val uid = obj.optString("u", obj.optString("uid", obj.optString("userId", ""))).trim()
                val pass = obj.optString("p", obj.optString("pass", obj.optString("pairingPassword", ""))).trim()
                if (uid.isBlank() || pass.length < 4) return null
                PairingQrPayload(
                    userId = uid,
                    pairingPassword = pass,
                    displayHandle = obj.optString("h", obj.optString("handle", "")).trim(),
                    publicEncKeyB64 = obj.optString("e", obj.optString("enc", "")).trim().takeIf { it.isNotBlank() },
                    publicSignKeyB64 = obj.optString("s", obj.optString("sign", "")).trim().takeIf { it.isNotBlank() }
                )
            }.getOrNull()
        }

        // 3. Plaintext copied invite fallback
        var parsedUid = ""
        var parsedPass = ""
        trimmed.lines().forEach { line ->
            val l = line.trim()
            if (l.startsWith("CipherRelay User ID:", ignoreCase = true)) {
                parsedUid = l.substringAfter(":").trim()
            } else if (l.startsWith("Pairing Password:", ignoreCase = true)) {
                parsedPass = l.substringAfter(":").trim()
            }
        }
        if (parsedUid.isNotBlank() && parsedPass.length >= 4) {
            return PairingQrPayload(userId = parsedUid, pairingPassword = parsedPass)
        }

        return null
    }

    /**
     * Generates a crisp high-contrast QR Code [Bitmap] suitable for on-screen display & scanning.
     */
    fun generateQrBitmap(content: String, sizePx: Int = 640): Bitmap {
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.CHARACTER_SET to "UTF-8",
            EncodeHintType.MARGIN to 2
        )
        val bitMatrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sizePx, sizePx, hints)
        val width = bitMatrix.width
        val height = bitMatrix.height
        val pixels = IntArray(width * height)
        for (y in 0 until height) {
            val offset = y * width
            for (x in 0 until width) {
                pixels[offset + x] = if (bitMatrix[x, y]) Color.BLACK else Color.WHITE
            }
        }
        val bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bitmap.setPixels(pixels, 0, width, 0, 0, width, height)
        return bitmap
    }

    /**
     * Decodes a QR code directly from a CameraX YUV_420_888 luminance (Y) plane with zero Bitmap allocation.
     * Supports both normal and inverted luminance (for dark-mode screens if needed).
     */
    fun decodeFromYuvPlane(
        yData: ByteArray,
        width: Int,
        height: Int
    ): String? {
        if (width <= 0 || height <= 0 || yData.size < width * height) return null
        val reader = createQrReader()
        val source = PlanarYUVLuminanceSource(
            yData,
            width,
            height,
            0,
            0,
            width,
            height,
            false
        )
        return runCatching {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
        }.getOrNull() ?: runCatching {
            reader.reset()
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source.invert()))).text
        }.getOrNull()
    }

    /**
     * Decodes a QR code from an Android [Bitmap] (e.g., imported via Android Photo Picker).
     */
    fun decodeFromBitmap(bitmap: Bitmap): String? {
        // Scale down overly large photos so ZXing runs in < 50ms without OOM
        val scaled = if (bitmap.width > 1200 || bitmap.height > 1200) {
            val scale = 1200f / maxOf(bitmap.width, bitmap.height)
            Bitmap.createScaledBitmap(
                bitmap,
                (bitmap.width * scale).toInt().coerceAtLeast(1),
                (bitmap.height * scale).toInt().coerceAtLeast(1),
                true
            )
        } else {
            bitmap
        }
        val width = scaled.width
        val height = scaled.height
        val pixels = IntArray(width * height)
        scaled.getPixels(pixels, 0, width, 0, 0, width, height)
        val source = RGBLuminanceSource(width, height, pixels)
        val reader = createQrReader()
        return runCatching {
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text
        }.getOrNull() ?: runCatching {
            reader.reset()
            reader.decodeWithState(BinaryBitmap(HybridBinarizer(source.invert()))).text
        }.getOrNull()
    }

    private fun createQrReader(): MultiFormatReader = MultiFormatReader().apply {
        setHints(
            mapOf(
                DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
                DecodeHintType.TRY_HARDER to true,
                DecodeHintType.CHARACTER_SET to "UTF-8"
            )
        )
    }

    private fun urlEnc(s: String): String = URLEncoder.encode(s, StandardCharsets.UTF_8.name())
    private fun urlDec(s: String): String = URLDecoder.decode(s, StandardCharsets.UTF_8.name())
}
