package com.example.stego

import com.google.zxing.common.reedsolomon.GenericGF
import com.google.zxing.common.reedsolomon.ReedSolomonDecoder
import com.google.zxing.common.reedsolomon.ReedSolomonEncoder
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer

/**
 * Reed-Solomon forward error correction engine backed by open-source ZXing
 * `com.google.zxing.common.reedsolomon` over GF(2^8) (`QR_CODE_FIELD_256`).
 *
 * Splits arbitrary payloads into RS(dataBlock + eccBytes, dataBlock) codewords
 * (default RS(255, 223): 32 parity bytes per 223 data bytes -> corrects up to 16
 * arbitrary corrupted bytes per block!).
 */
object ErrorCorrectionEngine {
    private val FIELD = GenericGF.QR_CODE_FIELD_256
    const val DEFAULT_DATA_BLOCK_SIZE = 223
    const val DEFAULT_ECC_BYTES = 32
    private const val MAGIC_RS: Short = 0x5253 // "RS"

    fun encode(
        payload: ByteArray,
        eccBytesPerBlock: Int = DEFAULT_ECC_BYTES
    ): ByteArray {
        require(eccBytesPerBlock in 2..64 && eccBytesPerBlock % 2 == 0) {
            "ECC parity bytes must be an even number between 2 and 64"
        }
        val dataBlockSize = (255 - eccBytesPerBlock).coerceAtLeast(32)
        val encoder = ReedSolomonEncoder(FIELD)
        val out = ByteArrayOutputStream(payload.size + (payload.size / dataBlockSize + 2) * eccBytesPerBlock + 12)

        // 8-byte header: 2B magic + 1B eccBytes + 1B reserved + 4B original payload length
        val header = ByteBuffer.allocate(8)
            .putShort(MAGIC_RS)
            .put(eccBytesPerBlock.toByte())
            .put(0)
            .putInt(payload.size)
            .array()
        // Protect header itself with a tiny RS(8 + 8 = 16, 8) codeword so header survives up to 4 byte errors!
        val headerCodeword = IntArray(16)
        for (i in 0 until 8) headerCodeword[i] = header[i].toInt() and 0xFF
        encoder.encode(headerCodeword, 8)
        for (v in headerCodeword) out.write(v and 0xFF)

        var offset = 0
        while (offset < payload.size) {
            val chunkLen = minOf(dataBlockSize, payload.size - offset)
            val codeword = IntArray(chunkLen + eccBytesPerBlock)
            for (i in 0 until chunkLen) {
                codeword[i] = payload[offset + i].toInt() and 0xFF
            }
            encoder.encode(codeword, eccBytesPerBlock)
            for (v in codeword) out.write(v and 0xFF)
            offset += chunkLen
        }
        return out.toByteArray()
    }

    fun decode(encoded: ByteArray): Result<ByteArray> = runCatching {
        require(encoded.size >= 16) { "Reed-Solomon stream too short (${encoded.size} bytes)" }
        val decoder = ReedSolomonDecoder(FIELD)

        // Recover & validate 16-byte RS-protected header
        val headerCodeword = IntArray(16) { encoded[it].toInt() and 0xFF }
        decoder.decode(headerCodeword, 8)
        val headerBytes = ByteArray(8) { headerCodeword[it].toByte() }
        val hb = ByteBuffer.wrap(headerBytes)
        val magic = hb.short
        require(magic == MAGIC_RS) { "Invalid Reed-Solomon header magic" }
        val eccBytes = hb.get().toInt() and 0xFF
        hb.get() // reserved
        val originalLen = hb.int
        require(eccBytes in 2..64 && originalLen >= 0 && originalLen <= 64 * 1024 * 1024) {
            "Corrupted Reed-Solomon metadata (len=$originalLen, ecc=$eccBytes)"
        }

        val dataBlockSize = (255 - eccBytes).coerceAtLeast(32)
        val out = ByteArrayOutputStream(originalLen)
        var inOffset = 16
        var remaining = originalLen

        while (remaining > 0) {
            val chunkLen = minOf(dataBlockSize, remaining)
            val cwLen = chunkLen + eccBytes
            require(inOffset + cwLen <= encoded.size) {
                "Truncated Reed-Solomon codeword at offset $inOffset (need $cwLen bytes)"
            }
            val codeword = IntArray(cwLen) { i -> encoded[inOffset + i].toInt() and 0xFF }
            decoder.decode(codeword, eccBytes)
            for (i in 0 until chunkLen) out.write(codeword[i] and 0xFF)
            inOffset += cwLen
            remaining -= chunkLen
        }
        out.toByteArray()
    }

    fun estimatedEncodedSize(rawSize: Int, eccBytesPerBlock: Int = DEFAULT_ECC_BYTES): Int {
        val dataBlockSize = (255 - eccBytesPerBlock).coerceAtLeast(32)
        val blocks = if (rawSize == 0) 0 else (rawSize + dataBlockSize - 1) / dataBlockSize
        return 16 + rawSize + blocks * eccBytesPerBlock
    }
}
