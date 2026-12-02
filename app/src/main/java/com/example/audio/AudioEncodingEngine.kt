package com.example.audio

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Color
import com.example.data.AudioEncodingFormat
import com.example.stego.ErrorCorrectionEngine
import org.bouncycastle.util.encoders.Base64
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import kotlin.math.PI
import kotlin.math.ceil
import kotlin.math.cos
import kotlin.math.ln
import kotlin.math.sin
import kotlin.math.sqrt

/**
 * Pure-Kotlin 16-bit Signed PCM WAV reader/writer (lossless carrier format for audio steganography
 * and acoustic modulation).
 */
data class WavPcmData(
    val sampleRate: Int,
    val channels: Int,
    val samples: ShortArray
)

object WavPcmCodec {
    fun encodePcm16ToWav(samples: ShortArray, sampleRate: Int = 16000, channels: Int = 1): ByteArray {
        val dataSize = samples.size * 2
        val byteRate = sampleRate * channels * 2
        val blockAlign = channels * 2
        val out = ByteBuffer.allocate(44 + dataSize).order(ByteOrder.LITTLE_ENDIAN)
        out.put("RIFF".toByteArray(StandardCharsets.US_ASCII))
        out.putInt(36 + dataSize)
        out.put("WAVE".toByteArray(StandardCharsets.US_ASCII))
        out.put("fmt ".toByteArray(StandardCharsets.US_ASCII))
        out.putInt(16) // PCM fmt chunk size
        out.putShort(1) // PCM format
        out.putShort(channels.toShort())
        out.putInt(sampleRate)
        out.putInt(byteRate)
        out.putShort(blockAlign.toShort())
        out.putShort(16) // bits per sample
        out.put("data".toByteArray(StandardCharsets.US_ASCII))
        out.putInt(dataSize)
        for (s in samples) out.putShort(s)
        return out.array()
    }

    fun decodeWavToPcm16(wavBytes: ByteArray): WavPcmData? {
        if (wavBytes.size < 44) return null
        val bb = ByteBuffer.wrap(wavBytes).order(ByteOrder.LITTLE_ENDIAN)
        val riff = ByteArray(4).also { bb.get(it) }
        if (!riff.contentEquals("RIFF".toByteArray(StandardCharsets.US_ASCII))) return null
        bb.int // chunk size
        val wave = ByteArray(4).also { bb.get(it) }
        if (!wave.contentEquals("WAVE".toByteArray(StandardCharsets.US_ASCII))) return null

        var sampleRate = 16000
        var channels = 1
        var bitsPerSample = 16
        var pcmOffset = -1
        var pcmSize = 0

        while (bb.remaining() >= 8) {
            val id = ByteArray(4).also { bb.get(it) }
            val size = bb.int
            if (size < 0 || size > bb.remaining()) break
            val idStr = String(id, StandardCharsets.US_ASCII)
            if (idStr == "fmt ") {
                val startPos = bb.position()
                val audioFormat = bb.short.toInt() and 0xFFFF
                if (audioFormat != 1) return null // PCM only
                channels = bb.short.toInt() and 0xFFFF
                sampleRate = bb.int
                bb.int // byte rate
                bb.short // block align
                bitsPerSample = bb.short.toInt() and 0xFFFF
                bb.position(startPos + size)
            } else if (idStr == "data") {
                pcmOffset = bb.position()
                pcmSize = size
                break
            } else {
                bb.position(bb.position() + size)
            }
        }
        if (pcmOffset < 0 || bitsPerSample != 16 || pcmSize < 2) return null
        val count = pcmSize / 2
        val samples = ShortArray(count)
        bb.position(pcmOffset)
        for (i in 0 until count) samples[i] = bb.short
        return WavPcmData(sampleRate, channels, samples)
    }

    /** Generates a pleasant ambient carrier WAV when user doesn't supply a custom cover WAV. */
    fun generateAmbientCoverWav(minSamples: Int, sampleRate: Int = 16000): WavPcmData {
        val count = maxOf(minSamples, sampleRate * 2)
        val samples = ShortArray(count)
        for (i in 0 until count) {
            val t = i.toDouble() / sampleRate
            // Gentle harmonic chord (A3 + E4 + C#5) with smooth envelope
            val env = minOf(1.0, i / 800.0) * minOf(1.0, (count - i) / 800.0)
            val sig = 0.45 * sin(2.0 * PI * 220.0 * t) +
                0.30 * sin(2.0 * PI * 329.63 * t) +
                0.20 * sin(2.0 * PI * 440.0 * t)
            samples[i] = (sig * env * 9000.0).toInt().coerceIn(-32767, 32767).toShort()
        }
        return WavPcmData(sampleRate, 1, samples)
    }
}

data class AudioEncodingResult(
    val format: AudioEncodingFormat,
    val outputBytes: ByteArray,
    val outputMimeType: String,
    val outputFileName: String,
    val textPreview: String? = null,
    val isReversibleExact: Boolean,
    val payloadSha256Hex: String,
    val notes: String
)

/**
 * Complete Audio & Binary Multi-Format Encoding, Acoustic Modulation, and Audio Steganography Engine.
 *
 * Supports all 12 requested formats on encrypted payloads:
 * 1. Binary (`0101...`)
 * 2. Hexadecimal (`a3f9...`)
 * 3. Base64
 * 4. Morse Code (ITU-R M.1677 reversible text + playable Morse WAV audio)
 * 5. DTMF Tones (ITU-T Q.23 dual-tone synthesis + Goertzel decoder)
 * 6. BFSK (1200 Hz / 2200 Hz coherent FSK modulator + Goertzel demodulator)
 * 7. BPSK (1600 Hz 0°/180° phase-shift modulator + matched-carrier demodulator)
 * 8. 4-QAM (1600 Hz I/Q 2-bit/symbol modulator + matched I/Q demodulator)
 * 9. Spectrogram-Domain Representation (STFT visual spectrogram PNG)
 * 10. WAV PCM LSB Steganography + Reed-Solomon ECC (also supports Audio-in-Audio)
 * 11. Image-Based Structured Matrix Representation of Encrypted Audio (lossless PNG, exact round-trip)
 * 12. Echo Hiding WAV (experimental acoustic echo-delay kernel modulation)
 */
object AudioEncodingEngine {
    private val MAGIC_WAV_LSB = byteArrayOf('C'.code.toByte(), 'W'.code.toByte(), 'A'.code.toByte(), 'V'.code.toByte())
    private val MAGIC_IMG_MTX = byteArrayOf('C'.code.toByte(), 'A'.code.toByte(), 'I'.code.toByte(), 'M'.code.toByte())
    private const val SAMPLE_RATE = 16000

    // ITU-T Q.23 DTMF 4x4 frequency matrix for hex nibbles 0x0..0xF
    private val DTMF_LOW = doubleArrayOf(697.0, 770.0, 852.0, 941.0)
    private val DTMF_HIGH = doubleArrayOf(1209.0, 1336.0, 1477.0, 1633.0)

    private val HEX_TO_MORSE = mapOf(
        '0' to "-----", '1' to ".----", '2' to "..---", '3' to "...--",
        '4' to "....-", '5' to ".....", '6' to "-....", '7' to "--...",
        '8' to "---..", '9' to "----.", 'A' to ".-", 'B' to "-...",
        'C' to "-.-.", 'D' to "-..", 'E' to ".", 'F' to "..-."
    )
    private val MORSE_TO_HEX = HEX_TO_MORSE.entries.associate { (k, v) -> v to k }

    /**
     * Encodes an already-encrypted binary payload into the selected representation.
     */
    fun encode(
        encryptedPayload: ByteArray,
        format: AudioEncodingFormat,
        coverWavBytes: ByteArray? = null,
        useReedSolomon: Boolean = true
    ): Result<AudioEncodingResult> = runCatching {
        val sha = sha256Hex(encryptedPayload)
        val ts = System.currentTimeMillis()
        when (format) {
            AudioEncodingFormat.BINARY_TEXT -> {
                val sb = StringBuilder(encryptedPayload.size * 8)
                for (b in encryptedPayload) {
                    val v = b.toInt() and 0xFF
                    for (bit in 7 downTo 0) sb.append(if (((v ushr bit) and 1) == 1) '1' else '0')
                }
                val text = sb.toString()
                AudioEncodingResult(
                    format = format,
                    outputBytes = text.toByteArray(StandardCharsets.UTF_8),
                    outputMimeType = "text/plain",
                    outputFileName = "encrypted_binary_$ts.txt",
                    textPreview = text.take(320),
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Reversible exact bit-string representation (${text.length} bits)."
                )
            }

            AudioEncodingFormat.HEX_TEXT -> {
                val hex = encryptedPayload.joinToString("") { "%02x".format(it) }
                AudioEncodingResult(
                    format = format,
                    outputBytes = hex.toByteArray(StandardCharsets.UTF_8),
                    outputMimeType = "text/plain",
                    outputFileName = "encrypted_hex_$ts.txt",
                    textPreview = hex.take(320),
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Reversible exact hexadecimal representation (${hex.length} chars)."
                )
            }

            AudioEncodingFormat.BASE64_TEXT -> {
                val b64 = Base64.toBase64String(encryptedPayload)
                AudioEncodingResult(
                    format = format,
                    outputBytes = b64.toByteArray(StandardCharsets.UTF_8),
                    outputMimeType = "text/plain",
                    outputFileName = "encrypted_b64_$ts.txt",
                    textPreview = b64.take(320),
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Reversible exact Base64 representation (${b64.length} chars)."
                )
            }

            AudioEncodingFormat.MORSE_TEXT -> {
                val hexUpper = encryptedPayload.joinToString("") { "%02X".format(it) }
                val morse = hexUpper.map { HEX_TO_MORSE.getValue(it) }.joinToString(" ")
                AudioEncodingResult(
                    format = format,
                    outputBytes = morse.toByteArray(StandardCharsets.UTF_8),
                    outputMimeType = "text/plain",
                    outputFileName = "encrypted_morse_$ts.txt",
                    textPreview = morse.take(320),
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Reversible ITU-R Morse representation of hex-encoded ciphertext (${hexUpper.length} symbols)."
                )
            }

            AudioEncodingFormat.DTMF_WAV -> {
                val wav = encodeDtmfWav(encryptedPayload)
                AudioEncodingResult(
                    format = format,
                    outputBytes = wav,
                    outputMimeType = "audio/wav",
                    outputFileName = "encrypted_dtmf_$ts.wav",
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "ITU-T Q.23 dual-tone DTMF PCM WAV (${encryptedPayload.size * 2} tones, reversible via Goertzel bank)."
                )
            }

            AudioEncodingFormat.BFSK_WAV -> {
                val wav = encodeBfskWav(encryptedPayload)
                AudioEncodingResult(
                    format = format,
                    outputBytes = wav,
                    outputMimeType = "audio/wav",
                    outputFileName = "encrypted_bfsk_$ts.wav",
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Coherent 1200/2200 Hz BFSK modem PCM WAV (exact reversible demodulation)."
                )
            }

            AudioEncodingFormat.BPSK_WAV -> {
                val wav = encodeBpskWav(encryptedPayload)
                AudioEncodingResult(
                    format = format,
                    outputBytes = wav,
                    outputMimeType = "audio/wav",
                    outputFileName = "encrypted_bpsk_$ts.wav",
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Coherent 1600 Hz 0°/180° BPSK PCM WAV (exact reversible demodulation)."
                )
            }

            AudioEncodingFormat.QAM4_WAV -> {
                val wav = encodeQam4Wav(encryptedPayload)
                AudioEncodingResult(
                    format = format,
                    outputBytes = wav,
                    outputMimeType = "audio/wav",
                    outputFileName = "encrypted_4qam_$ts.wav",
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "4-QAM I/Q quadrature carrier PCM WAV (2 bits/symbol, exact reversible demodulation)."
                )
            }

            AudioEncodingFormat.WAV_LSB -> {
                val wav = embedInWavLsb(encryptedPayload, coverWavBytes, useReedSolomon)
                AudioEncodingResult(
                    format = format,
                    outputBytes = wav,
                    outputMimeType = "audio/wav",
                    outputFileName = "stego_audio_$ts.wav",
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Lossless 16-bit PCM WAV sample LSB embedding${if (useReedSolomon) " + RS-ECC" else ""} (supports Audio-in-Audio & Image-in-Audio)."
                )
            }

            AudioEncodingFormat.IMAGE_MATRIX -> {
                val png = encodeBytesToMatrixPng(encryptedPayload, useReedSolomon)
                AudioEncodingResult(
                    format = format,
                    outputBytes = png,
                    outputMimeType = "image/png",
                    outputFileName = "encrypted_audio_matrix_$ts.png",
                    isReversibleExact = true,
                    payloadSha256Hex = sha,
                    notes = "Exact lossless RGB PNG matrix carrier of encrypted audio/binary${if (useReedSolomon) " + RS-ECC" else ""}."
                )
            }

            AudioEncodingFormat.SPECTROGRAM_PNG -> {
                // Render real STFT visual spectrogram PNG from PCM audio (or BFSK-modulated encrypted bytes if non-WAV)
                val pcm = WavPcmCodec.decodeWavToPcm16(encryptedPayload)
                    ?: WavPcmCodec.decodeWavToPcm16(encodeBfskWav(encryptedPayload.copyOf(minOf(encryptedPayload.size, 512))))!!
                val png = renderSpectrogramPng(pcm)
                AudioEncodingResult(
                    format = format,
                    outputBytes = png,
                    outputMimeType = "image/png",
                    outputFileName = "audio_spectrogram_$ts.png",
                    isReversibleExact = false,
                    payloadSha256Hex = sha,
                    notes = "Experimental visual STFT spectrogram PNG (lossy visual representation — use Audio → PNG Matrix for exact reversible reconstruction)."
                )
            }

            AudioEncodingFormat.ECHO_HIDING_WAV -> {
                val wav = embedEchoHidingWav(encryptedPayload, coverWavBytes)
                AudioEncodingResult(
                    format = format,
                    outputBytes = wav,
                    outputMimeType = "audio/wav",
                    outputFileName = "echo_hiding_$ts.wav",
                    isReversibleExact = false,
                    payloadSha256Hex = sha,
                    notes = "Experimental single-echo kernel WAV hiding (d0=44 / d1=88 samples). Use WAV PCM LSB for exact lossless reliability."
                )
            }
        }
    }

    /**
     * Decodes an encoded representation back into the exact original encrypted payload bytes.
     */
    fun decode(encodedBytes: ByteArray, format: AudioEncodingFormat): Result<ByteArray> = runCatching {
        when (format) {
            AudioEncodingFormat.BINARY_TEXT -> {
                val clean = String(encodedBytes, StandardCharsets.UTF_8).filter { it == '0' || it == '1' }
                require(clean.isNotEmpty() && clean.length % 8 == 0) { "Invalid binary bit string length" }
                ByteArray(clean.length / 8) { i ->
                    clean.substring(i * 8, i * 8 + 8).toInt(2).toByte()
                }
            }
            AudioEncodingFormat.HEX_TEXT -> {
                val clean = String(encodedBytes, StandardCharsets.UTF_8).filter { !it.isWhitespace() }
                require(clean.length >= 2 && clean.length % 2 == 0) { "Invalid hexadecimal string" }
                ByteArray(clean.length / 2) { i ->
                    clean.substring(i * 2, i * 2 + 2).toInt(16).toByte()
                }
            }
            AudioEncodingFormat.BASE64_TEXT -> {
                val clean = String(encodedBytes, StandardCharsets.UTF_8).trim()
                Base64.decode(clean)
            }
            AudioEncodingFormat.MORSE_TEXT -> {
                val tokens = String(encodedBytes, StandardCharsets.UTF_8).trim().split(Regex("\\s+"))
                val hex = buildString {
                    for (t in tokens) {
                        val c = MORSE_TO_HEX[t] ?: error("Unknown Morse symbol: $t")
                        append(c)
                    }
                }
                require(hex.length % 2 == 0) { "Odd number of decoded Morse hex nibbles" }
                ByteArray(hex.length / 2) { i -> hex.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            }
            AudioEncodingFormat.DTMF_WAV -> decodeDtmfWav(encodedBytes)
            AudioEncodingFormat.BFSK_WAV -> decodeBfskWav(encodedBytes)
            AudioEncodingFormat.BPSK_WAV -> decodeBpskWav(encodedBytes)
            AudioEncodingFormat.QAM4_WAV -> decodeQam4Wav(encodedBytes)
            AudioEncodingFormat.WAV_LSB -> extractFromWavLsb(encodedBytes)
            AudioEncodingFormat.IMAGE_MATRIX -> decodeBytesFromMatrixPng(encodedBytes)
            AudioEncodingFormat.ECHO_HIDING_WAV -> extractEchoHidingWav(encodedBytes)
            AudioEncodingFormat.SPECTROGRAM_PNG ->
                error("Visual Spectrogram PNG is a lossy visualization. Use Audio → PNG Matrix for exact reversible decoding.")
        }
    }

    // --- 1. DTMF Modulation & Goertzel Demodulation ---

    private fun encodeDtmfWav(payload: ByteArray): ByteArray {
        val framed = frameSimple(payload)
        val nibbleCount = framed.size * 2
        val samplesPerTone = 320 // 20ms @ 16kHz — cleanly separates 697/770/852/941Hz DTMF tones
        val samples = ShortArray(nibbleCount * samplesPerTone)
        var outIdx = 0
        for (b in framed) {
            val hi = (b.toInt() ushr 4) and 0x0F
            val lo = b.toInt() and 0x0F
            for (nibble in intArrayOf(hi, lo)) {
                val fLow = DTMF_LOW[nibble ushr 2]
                val fHigh = DTMF_HIGH[nibble and 0x03]
                for (s in 0 until samplesPerTone) {
                    val t = s.toDouble() / SAMPLE_RATE
                    val v = 0.48 * sin(2.0 * PI * fLow * t) + 0.48 * sin(2.0 * PI * fHigh * t)
                    samples[outIdx++] = (v * 28000.0).toInt().toShort()
                }
            }
        }
        return WavPcmCodec.encodePcm16ToWav(samples, SAMPLE_RATE, 1)
    }

    private fun decodeDtmfWav(wavBytes: ByteArray): ByteArray {
        val pcm = WavPcmCodec.decodeWavToPcm16(wavBytes) ?: error("Invalid WAV file")
        val samplesPerTone = 320
        val totalNibbles = pcm.samples.size / samplesPerTone
        val byteCount = totalNibbles / 2
        val raw = ByteArray(byteCount)
        for (i in 0 until byteCount) {
            val hi = detectDtmfNibble(pcm.samples, (i * 2) * samplesPerTone, samplesPerTone, pcm.sampleRate)
            val lo = detectDtmfNibble(pcm.samples, (i * 2 + 1) * samplesPerTone, samplesPerTone, pcm.sampleRate)
            raw[i] = ((hi shl 4) or lo).toByte()
        }
        return unframeSimple(raw)
    }

    private fun detectDtmfNibble(samples: ShortArray, offset: Int, len: Int, sr: Int): Int {
        var bestLow = 0
        var bestLowMag = -1.0
        for (i in DTMF_LOW.indices) {
            val mag = goertzelPower(samples, offset, len, DTMF_LOW[i], sr)
            if (mag > bestLowMag) { bestLowMag = mag; bestLow = i }
        }
        var bestHigh = 0
        var bestHighMag = -1.0
        for (i in DTMF_HIGH.indices) {
            val mag = goertzelPower(samples, offset, len, DTMF_HIGH[i], sr)
            if (mag > bestHighMag) { bestHighMag = mag; bestHigh = i }
        }
        return (bestLow shl 2) or bestHigh
    }

    // --- 2. BFSK Modulation & Goertzel Demodulation ---

    private fun encodeBfskWav(payload: ByteArray): ByteArray {
        val framed = frameSimple(payload)
        val totalBits = framed.size * 8
        val spb = 40 // 400 bps @ 16kHz (1200Hz = 3 cycles, 2200Hz = 5.5 cycles)
        val samples = ShortArray(totalBits * spb)
        var outIdx = 0
        for (bitIdx in 0 until totalBits) {
            val bit = (framed[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1
            val freq = if (bit == 1) 2200.0 else 1200.0
            for (s in 0 until spb) {
                val t = s.toDouble() / SAMPLE_RATE
                samples[outIdx++] = (sin(2.0 * PI * freq * t) * 26000.0).toInt().toShort()
            }
        }
        return WavPcmCodec.encodePcm16ToWav(samples, SAMPLE_RATE, 1)
    }

    private fun decodeBfskWav(wavBytes: ByteArray): ByteArray {
        val pcm = WavPcmCodec.decodeWavToPcm16(wavBytes) ?: error("Invalid WAV file")
        val spb = 40
        val totalBits = pcm.samples.size / spb
        val raw = ByteArray(totalBits / 8)
        for (bitIdx in 0 until raw.size * 8) {
            val off = bitIdx * spb
            val p0 = goertzelPower(pcm.samples, off, spb, 1200.0, pcm.sampleRate)
            val p1 = goertzelPower(pcm.samples, off, spb, 2200.0, pcm.sampleRate)
            if (p1 > p0) {
                raw[bitIdx ushr 3] = (raw[bitIdx ushr 3].toInt() or (1 shl (7 - (bitIdx and 7)))).toByte()
            }
        }
        return unframeSimple(raw)
    }

    // --- 3. BPSK Modulation & Coherent Demodulation ---

    private fun encodeBpskWav(payload: ByteArray): ByteArray {
        val framed = frameSimple(payload)
        val totalBits = framed.size * 8
        val spb = 20 // 800 bps @ 16kHz (2 full carrier cycles of 1600Hz per bit)
        val carrier = 1600.0
        val samples = ShortArray(totalBits * spb)
        var outIdx = 0
        for (bitIdx in 0 until totalBits) {
            val bit = (framed[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1
            val sign = if (bit == 1) 1.0 else -1.0
            for (s in 0 until spb) {
                val t = s.toDouble() / SAMPLE_RATE
                samples[outIdx++] = (sign * sin(2.0 * PI * carrier * t) * 26000.0).toInt().toShort()
            }
        }
        return WavPcmCodec.encodePcm16ToWav(samples, SAMPLE_RATE, 1)
    }

    private fun decodeBpskWav(wavBytes: ByteArray): ByteArray {
        val pcm = WavPcmCodec.decodeWavToPcm16(wavBytes) ?: error("Invalid WAV file")
        val spb = 20
        val carrier = 1600.0
        val totalBits = pcm.samples.size / spb
        val raw = ByteArray(totalBits / 8)
        for (bitIdx in 0 until raw.size * 8) {
            val off = bitIdx * spb
            var corr = 0.0
            for (s in 0 until spb) {
                val t = s.toDouble() / pcm.sampleRate
                corr += pcm.samples[off + s] * sin(2.0 * PI * carrier * t)
            }
            if (corr >= 0.0) {
                raw[bitIdx ushr 3] = (raw[bitIdx ushr 3].toInt() or (1 shl (7 - (bitIdx and 7)))).toByte()
            }
        }
        return unframeSimple(raw)
    }

    // --- 4. 4-QAM Modulation & Quadrature I/Q Demodulation ---

    private fun encodeQam4Wav(payload: ByteArray): ByteArray {
        val framed = frameSimple(payload)
        val totalSymbols = framed.size * 4 // 2 bits per symbol
        val sps = 20 // 2 cycles of 1600Hz per symbol -> 1600 bps!
        val carrier = 1600.0
        val samples = ShortArray(totalSymbols * sps)
        var outIdx = 0
        for (b in framed) {
            val v = b.toInt() and 0xFF
            for (sym in 3 downTo 0) {
                val dibit = (v ushr (sym * 2)) and 0x03
                val iSign = if ((dibit and 0x02) != 0) 1.0 else -1.0
                val qSign = if ((dibit and 0x01) != 0) 1.0 else -1.0
                for (s in 0 until sps) {
                    val t = s.toDouble() / SAMPLE_RATE
                    val wave = iSign * cos(2.0 * PI * carrier * t) + qSign * sin(2.0 * PI * carrier * t)
                    samples[outIdx++] = (wave * 17000.0).toInt().toShort()
                }
            }
        }
        return WavPcmCodec.encodePcm16ToWav(samples, SAMPLE_RATE, 1)
    }

    private fun decodeQam4Wav(wavBytes: ByteArray): ByteArray {
        val pcm = WavPcmCodec.decodeWavToPcm16(wavBytes) ?: error("Invalid WAV file")
        val sps = 20
        val carrier = 1600.0
        val byteCount = (pcm.samples.size / sps) / 4
        val raw = ByteArray(byteCount)
        for (bi in 0 until byteCount) {
            var byteVal = 0
            for (sym in 0 until 4) {
                val off = (bi * 4 + sym) * sps
                var corrI = 0.0
                var corrQ = 0.0
                for (s in 0 until sps) {
                    val t = s.toDouble() / pcm.sampleRate
                    val smp = pcm.samples[off + s].toDouble()
                    corrI += smp * cos(2.0 * PI * carrier * t)
                    corrQ += smp * sin(2.0 * PI * carrier * t)
                }
                val dibit = (if (corrI >= 0.0) 2 else 0) or (if (corrQ >= 0.0) 1 else 0)
                byteVal = (byteVal shl 2) or dibit
            }
            raw[bi] = byteVal.toByte()
        }
        return unframeSimple(raw)
    }

    // --- 5. WAV PCM 16-bit LSB Audio Steganography (supports Audio-in-Audio & Image-in-Audio) ---

    private fun embedInWavLsb(
        payload: ByteArray,
        coverWavBytes: ByteArray?,
        useReedSolomon: Boolean
    ): ByteArray {
        val body = if (useReedSolomon) ErrorCorrectionEngine.encode(payload) else payload
        val header = ByteBuffer.allocate(10)
            .put(MAGIC_WAV_LSB)
            .put((if (useReedSolomon) 1 else 0).toByte())
            .put(0)
            .putInt(body.size)
            .array()
        val framed = header + body
        val neededSamples = framed.size * 8

        val cover = coverWavBytes?.let { WavPcmCodec.decodeWavToPcm16(it) }
            ?: WavPcmCodec.generateAmbientCoverWav(neededSamples + 4096, SAMPLE_RATE)

        require(cover.samples.size >= neededSamples) {
            "Cover WAV has ${cover.samples.size} samples, need $neededSamples samples for this encrypted payload."
        }
        val stegoSamples = cover.samples.copyOf()
        for (bitIdx in 0 until neededSamples) {
            val bit = (framed[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1
            stegoSamples[bitIdx] = ((stegoSamples[bitIdx].toInt() and 0xFFFE) or bit).toShort()
        }
        return WavPcmCodec.encodePcm16ToWav(stegoSamples, cover.sampleRate, cover.channels)
    }

    private fun extractFromWavLsb(wavBytes: ByteArray): ByteArray {
        val pcm = WavPcmCodec.decodeWavToPcm16(wavBytes) ?: error("Invalid WAV carrier")
        require(pcm.samples.size >= 80) { "WAV too short to hold steganographic header" }
        val header = extractWavLsbBytes(pcm.samples, 0, 10)
        require(header.copyOfRange(0, 4).contentEquals(MAGIC_WAV_LSB)) { "No CipherRelay WAV LSB payload detected" }
        val useRs = (header[4].toInt() and 1) == 1
        val bodyLen = ByteBuffer.wrap(header, 6, 4).int
        require(bodyLen in 1..(32 * 1024 * 1024) && (10 + bodyLen) * 8 <= pcm.samples.size) {
            "Invalid WAV LSB payload length ($bodyLen)"
        }
        val body = extractWavLsbBytes(pcm.samples, 10, bodyLen)
        return if (useRs) ErrorCorrectionEngine.decode(body).getOrThrow() else body
    }

    private fun extractWavLsbBytes(samples: ShortArray, byteOffset: Int, byteCount: Int): ByteArray {
        val out = ByteArray(byteCount)
        val startBit = byteOffset * 8
        for (i in 0 until byteCount * 8) {
            val bit = samples[startBit + i].toInt() and 1
            if (bit == 1) {
                out[i ushr 3] = (out[i ushr 3].toInt() or (1 shl (7 - (i and 7)))).toByte()
            }
        }
        return out
    }

    // --- 6. Experimental Echo Hiding WAV ---

    private fun embedEchoHidingWav(payload: ByteArray, coverWavBytes: ByteArray?): ByteArray {
        val framed = frameSimple(payload)
        val totalBits = framed.size * 8
        val segLen = 512
        val d0 = 44
        val d1 = 88
        val alpha = 0.45
        val needed = totalBits * segLen
        val cover = coverWavBytes?.let { WavPcmCodec.decodeWavToPcm16(it) }
            ?: WavPcmCodec.generateAmbientCoverWav(needed, SAMPLE_RATE)
        val base = if (cover.samples.size >= needed) cover.samples else {
            ShortArray(needed) { i -> cover.samples[i % cover.samples.size] }
        }
        val out = ShortArray(needed)
        for (bitIdx in 0 until totalBits) {
            val bit = (framed[bitIdx ushr 3].toInt() ushr (7 - (bitIdx and 7))) and 1
            val delay = if (bit == 1) d1 else d0
            val start = bitIdx * segLen
            for (s in 0 until segLen) {
                val orig = base[start + s].toDouble()
                val echo = if (s >= delay) base[start + s - delay].toDouble() * alpha else 0.0
                out[start + s] = (orig + echo).toInt().coerceIn(-32767, 32767).toShort()
            }
        }
        return WavPcmCodec.encodePcm16ToWav(out, cover.sampleRate, cover.channels)
    }

    private fun extractEchoHidingWav(wavBytes: ByteArray): ByteArray {
        val pcm = WavPcmCodec.decodeWavToPcm16(wavBytes) ?: error("Invalid WAV file")
        val segLen = 512
        val d0 = 44
        val d1 = 88
        val totalBits = pcm.samples.size / segLen
        val raw = ByteArray(totalBits / 8)
        for (bitIdx in 0 until raw.size * 8) {
            val start = bitIdx * segLen
            var corr0 = 0.0
            var corr1 = 0.0
            for (s in d1 until segLen) {
                val x = pcm.samples[start + s].toDouble()
                corr0 += x * pcm.samples[start + s - d0].toDouble()
                corr1 += x * pcm.samples[start + s - d1].toDouble()
            }
            if (corr1 > corr0) {
                raw[bitIdx ushr 3] = (raw[bitIdx ushr 3].toInt() or (1 shl (7 - (bitIdx and 7)))).toByte()
            }
        }
        return unframeSimple(raw)
    }

    // --- 7. Reversible Audio/Binary -> Structured RGB PNG Matrix ---

    private fun encodeBytesToMatrixPng(payload: ByteArray, useReedSolomon: Boolean): ByteArray {
        val body = if (useReedSolomon) ErrorCorrectionEngine.encode(payload) else payload
        val sha = MessageDigest.getInstance("SHA-256").digest(payload)
        val framed = ByteBuffer.allocate(42 + body.size)
            .put(MAGIC_IMG_MTX)
            .put((if (useReedSolomon) 1 else 0).toByte())
            .put(0)
            .putInt(body.size)
            .put(sha)
            .put(body)
            .array()

        val pixelsNeeded = (framed.size + 2) / 3
        val side = ceil(sqrt(pixelsNeeded.toDouble())).toInt().coerceAtLeast(32)
        val pixels = IntArray(side * side) { Color.rgb(12, 16, 26) }
        var bi = 0
        for (p in 0 until pixelsNeeded) {
            val r = if (bi < framed.size) framed[bi++].toInt() and 0xFF else 0
            val g = if (bi < framed.size) framed[bi++].toInt() and 0xFF else 0
            val b = if (bi < framed.size) framed[bi++].toInt() and 0xFF else 0
            pixels[p] = Color.rgb(r, g, b)
        }
        val bmp = Bitmap.createBitmap(side, side, Bitmap.Config.ARGB_8888)
        bmp.setPixels(pixels, 0, side, 0, 0, side, side)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    private fun decodeBytesFromMatrixPng(pngBytes: ByteArray): ByteArray {
        val opts = BitmapFactory.Options().apply {
            inPreferredConfig = Bitmap.Config.ARGB_8888
            inScaled = false
            inPremultiplied = false
        }
        val bmp = BitmapFactory.decodeByteArray(pngBytes, 0, pngBytes.size, opts)
            ?: error("Invalid PNG matrix image")
        val pixels = IntArray(bmp.width * bmp.height)
        bmp.getPixels(pixels, 0, bmp.width, 0, 0, bmp.width, bmp.height)
        val allBytes = ByteArray(pixels.size * 3)
        var bi = 0
        for (p in pixels) {
            allBytes[bi++] = ((p shr 16) and 0xFF).toByte()
            allBytes[bi++] = ((p shr 8) and 0xFF).toByte()
            allBytes[bi++] = (p and 0xFF).toByte()
        }
        require(allBytes.size >= 42 && allBytes.copyOfRange(0, 4).contentEquals(MAGIC_IMG_MTX)) {
            "Image is not a CipherRelay Audio/Binary Matrix PNG"
        }
        val useRs = (allBytes[4].toInt() and 1) == 1
        val bodyLen = ByteBuffer.wrap(allBytes, 6, 4).int
        val expectedSha = allBytes.copyOfRange(10, 42)
        require(bodyLen in 1..(allBytes.size - 42)) { "Invalid matrix payload length" }
        val body = allBytes.copyOfRange(42, 42 + bodyLen)
        val recovered = if (useRs) ErrorCorrectionEngine.decode(body).getOrThrow() else body
        val actualSha = MessageDigest.getInstance("SHA-256").digest(recovered)
        require(MessageDigest.isEqual(actualSha, expectedSha)) {
            "SHA-256 hash mismatch after decoding Audio Matrix PNG"
        }
        return recovered
    }

    // --- 8. Visual STFT Spectrogram PNG Renderer ---

    private fun renderSpectrogramPng(pcm: WavPcmData): ByteArray {
        val width = 256
        val height = 128
        val winSize = 256
        val hop = ((pcm.samples.size - winSize).coerceAtLeast(1) / width).coerceAtLeast(1)
        val pixels = IntArray(width * height)
        val freqBins = DoubleArray(height) { b -> (b + 1) * (pcm.sampleRate / 2.0) / height }

        for (x in 0 until width) {
            val start = (x * hop).coerceAtMost((pcm.samples.size - winSize).coerceAtLeast(0))
            val len = minOf(winSize, pcm.samples.size - start)
            for (yBin in 0 until height) {
                val pwr = if (len > 8) goertzelPower(pcm.samples, start, len, freqBins[yBin], pcm.sampleRate) else 0.0
                val norm = (ln(1.0 + pwr) / 24.0).coerceIn(0.0, 1.0)
                val r = (norm * 255).toInt().coerceIn(0, 255)
                val g = (sin(norm * PI) * 230).toInt().coerceIn(0, 255)
                val b = ((1.0 - norm) * 140 + 40).toInt().coerceIn(0, 255)
                val py = height - 1 - yBin
                pixels[py * width + x] = Color.rgb(r, g, b)
            }
        }
        val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
        bmp.setPixels(pixels, 0, width, 0, 0, width, height)
        val out = ByteArrayOutputStream()
        bmp.compress(Bitmap.CompressFormat.PNG, 100, out)
        return out.toByteArray()
    }

    // --- Helpers ---

    private fun goertzelPower(samples: ShortArray, offset: Int, len: Int, targetFreq: Double, sr: Int): Double {
        val omega = (2.0 * PI * targetFreq) / sr
        val cosW = cos(omega)
        val sinW = sin(omega)
        val coeff = 2.0 * cosW
        var q0: Double
        var q1 = 0.0
        var q2 = 0.0
        for (i in 0 until len) {
            q0 = coeff * q1 - q2 + samples[offset + i].toDouble()
            q2 = q1
            q1 = q0
        }
        val real = q1 - q2 * cosW
        val imag = q2 * sinW
        return real * real + imag * imag
    }

    private fun frameSimple(payload: ByteArray): ByteArray {
        val sha4 = MessageDigest.getInstance("SHA-256").digest(payload).copyOf(4)
        return ByteBuffer.allocate(8 + payload.size)
            .putInt(payload.size)
            .put(sha4)
            .put(payload)
            .array()
    }

    private fun unframeSimple(raw: ByteArray): ByteArray {
        require(raw.size >= 8) { "Decoded acoustic frame too short" }
        val len = ByteBuffer.wrap(raw, 0, 4).int
        require(len in 1..(raw.size - 8)) { "Decoded acoustic payload length out of range ($len)" }
        val expectedSha4 = raw.copyOfRange(4, 8)
        val payload = raw.copyOfRange(8, 8 + len)
        val actualSha4 = MessageDigest.getInstance("SHA-256").digest(payload).copyOf(4)
        require(actualSha4.contentEquals(expectedSha4)) { "Checksum mismatch in demodulated acoustic frame" }
        return payload
    }

    private fun sha256Hex(data: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(data).joinToString("") { "%02x".format(it) }
}
