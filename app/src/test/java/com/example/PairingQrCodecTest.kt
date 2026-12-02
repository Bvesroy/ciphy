package com.example

import android.graphics.Color
import com.example.crypto.CipherRelayCryptoEngine
import com.example.crypto.PairingQrCodec
import com.example.crypto.PairingQrPayload
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class PairingQrCodecTest {

    @Test
    fun qrBitmapAndYuvScan_roundTripsAndVerifiesAgainstArgon2idVerifier() {
        val peerIdentity = CipherRelayCryptoEngine.generateIdentityKeyMaterial(keyVersion = 1)
        val encPubB64 = CipherRelayCryptoEngine.toB64(peerIdentity.encPublicKey)
        val signPubB64 = CipherRelayCryptoEngine.toB64(peerIdentity.signPublicKey)
        val pairingPassword = CipherRelayCryptoEngine.generatePairingPassword()
        val (saltB64, verifierB64) = CipherRelayCryptoEngine.createPairingVerifier(
            pairingPassword = pairingPassword,
            publicEncKeyB64 = encPubB64,
            publicSignKeyB64 = signPubB64
        )

        val encodedUri = PairingQrCodec.encode(
            PairingQrPayload(
                userId = "uid_peer_alpha_99",
                pairingPassword = pairingPassword,
                displayHandle = "alice.relay",
                publicEncKeyB64 = encPubB64,
                publicSignKeyB64 = signPubB64
            )
        )

        // 1. Render real QR Bitmap (exact path used by MyPairingQrDialog / PairingQrBitmapCard)
        val qrBitmap = PairingQrCodec.generateQrBitmap(encodedUri, sizePx = 512)
        assertEquals(512, qrBitmap.width)
        assertEquals(512, qrBitmap.height)

        // 2. Decode from Bitmap (exact path used by Photo Picker QR import)
        val decodedFromPhoto = PairingQrCodec.decodeFromBitmap(qrBitmap)
        assertEquals(encodedUri, decodedFromPhoto)

        // 3. Convert bitmap pixels to CameraX YUV_420_888 luminance plane & decode (exact live camera path)
        val w = qrBitmap.width
        val h = qrBitmap.height
        val pixels = IntArray(w * h)
        qrBitmap.getPixels(pixels, 0, w, 0, 0, w, h)
        val yPlane = ByteArray(w * h) { i ->
            val r = Color.red(pixels[i])
            r.toByte()
        }
        val decodedFromCamera = PairingQrCodec.decodeFromYuvPlane(yPlane, w, h)
        assertEquals(encodedUri, decodedFromCamera)

        // 4. Parse payload & cryptographically verify against peer's Argon2id + BLAKE2b verifier
        val parsed = PairingQrCodec.decode(decodedFromCamera!!)
        assertNotNull(parsed)
        assertEquals("uid_peer_alpha_99", parsed!!.userId)
        assertEquals(pairingPassword, parsed.pairingPassword)
        assertEquals("alice.relay", parsed.displayHandle)
        assertEquals(encPubB64, parsed.publicEncKeyB64)
        assertEquals(signPubB64, parsed.publicSignKeyB64)

        assertTrue(
            CipherRelayCryptoEngine.verifyPairingPassword(
                candidatePassword = parsed.pairingPassword,
                saltB64 = saltB64,
                expectedVerifierB64 = verifierB64,
                publicEncKeyB64 = parsed.publicEncKeyB64!!,
                publicSignKeyB64 = parsed.publicSignKeyB64!!
            )
        )
        assertFalse(
            CipherRelayCryptoEngine.verifyPairingPassword(
                candidatePassword = "WRONG-PASS-9999",
                saltB64 = saltB64,
                expectedVerifierB64 = verifierB64,
                publicEncKeyB64 = parsed.publicEncKeyB64!!,
                publicSignKeyB64 = parsed.publicSignKeyB64!!
            )
        )
    }

    @Test
    fun decode_supportsPlaintextInviteAndRejectsGarbageQr() {
        val inviteText = "CipherRelay User ID: peer_12345\nPairing Password: AB12-CD34-EF56"
        val parsed = PairingQrCodec.decode(inviteText)
        assertNotNull(parsed)
        assertEquals("peer_12345", parsed!!.userId)
        assertEquals("AB12-CD34-EF56", parsed.pairingPassword)

        assertNull(PairingQrCodec.decode("https://example.com/not-a-pairing-code"))
        assertNull(PairingQrCodec.decode("cipherrelay://pair?v=1&u=only_uid_no_pass"))
    }
}
