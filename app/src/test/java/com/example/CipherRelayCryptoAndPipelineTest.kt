package com.example

import com.example.crypto.CipherRelayCryptoEngine
import com.example.crypto.ContextPolicyEvaluator
import com.example.crypto.CryptographicIntegrityException
import com.example.crypto.EnvironmentalPolicy
import com.example.crypto.EnvironmentalSnapshot
import com.example.crypto.RecipientKeyInput
import com.example.crypto.SecurityProfileCatalog
import com.example.delivery.BrowserDecryptorExporter
import com.example.delivery.DeliveryAdapter
import com.example.delivery.DeliveryChannelType
import com.example.delivery.DeliveryRequest
import com.example.delivery.DeliveryResult
import com.example.delivery.DeliveryRouterEngine
import com.example.delivery.RoutingPolicy
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [36])
class CipherRelayCryptoAndPipelineTest {

    // --- 1. Known-Answer & Primitive Tests ---

    @Test
    fun hChaCha20_matchesIetfDraftTestVector() {
        // Official test vector from draft-irtf-cfrg-xchacha Section 2.2.1
        val key = hexToBytes(
            "000102030405060708090a0b0c0d0e0f" +
                "101112131415161718191a1b1c1d1e1f"
        )
        val nonce16 = hexToBytes("000000090000004a0000000031415927")
        val expected = hexToBytes(
            "82413b4227b27bfed30e42508a877d73" +
                "a0f9e4d58a74a853c12ec41326d3ecdc"
        )

        val actual = CipherRelayCryptoEngine.hChaCha20(key, nonce16)
        assertArrayEquals(expected, actual)
    }

    @Test
    fun randomnessAndEntropy_generatesUniqueDeksObjectIdsAndHighEntropyPasscodes() {
        val deks = (1..20).map { CipherRelayCryptoEngine.toB64(CipherRelayCryptoEngine.generateDek()) }.toSet()
        assertEquals(20, deks.size)

        val objectIds = (1..20).map { CipherRelayCryptoEngine.generateObjectId() }.toSet()
        assertEquals(20, objectIds.size)

        val passcodes = (1..20).map { CipherRelayCryptoEngine.generateHighEntropyPasscode() }.toSet()
        assertEquals(20, passcodes.size)
        // 28 Crockford chars + 6 dashes = 34 chars (>= 140 bits entropy)
        assertTrue(passcodes.all { it.length == 34 && it.count { ch -> ch == '-' } == 6 })
    }

    @Test
    fun secretStream_largeMultiChunkPayloadWithAutomaticRekeying_roundTripsAccurately() {
        val dek = CipherRelayCryptoEngine.generateDek()
        val objectId = CipherRelayCryptoEngine.generateObjectId()
        // 100 KiB payload with 1024-byte chunks -> 100 chunks, triggers automatic TAG_REKEY at chunk 63
        val plaintext = CipherRelayCryptoEngine.randomBytes(100 * 1024 + 37)

        val ctOut = ByteArrayOutputStream()
        CipherRelayCryptoEngine.encryptSecretStream(
            input = ByteArrayInputStream(plaintext),
            output = ctOut,
            dek = dek,
            objectId = objectId,
            chunkSize = 1024
        )
        val ciphertext = ctOut.toByteArray()

        val ptOut = ByteArrayOutputStream()
        CipherRelayCryptoEngine.decryptSecretStream(
            input = ByteArrayInputStream(ciphertext),
            output = ptOut,
            dek = dek,
            objectId = objectId
        )

        assertArrayEquals(plaintext, ptOut.toByteArray())
    }

    @Test
    fun secretStream_tamperedTruncatedAndTrailingData_areAllRejected() {
        val dek = CipherRelayCryptoEngine.generateDek()
        val objectId = "obj_integrity_test"
        val plaintext = "Sensitive investigative photo payload".toByteArray(StandardCharsets.UTF_8)

        val ctOut = ByteArrayOutputStream()
        CipherRelayCryptoEngine.encryptSecretStream(
            ByteArrayInputStream(plaintext),
            ctOut,
            dek,
            objectId,
            chunkSize = 1024
        )
        val validCt = ctOut.toByteArray()

        // 1. Single bit flip anywhere in ciphertext must fail authentication
        val tampered = validCt.copyOf()
        tampered[tampered.size - 10] = (tampered[tampered.size - 10].toInt() xor 0x01).toByte()
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.decryptSecretStream(
                ByteArrayInputStream(tampered),
                ByteArrayOutputStream(),
                dek,
                objectId
            )
        }

        // 2. Truncated stream (missing TAG_FINAL) must fail
        val truncated = validCt.copyOf(validCt.size - 20)
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.decryptSecretStream(
                ByteArrayInputStream(truncated),
                ByteArrayOutputStream(),
                dek,
                objectId
            )
        }

        // 3. Trailing bytes appended after TAG_FINAL must fail
        val withTrailing = validCt + byteArrayOf(0x01, 0x02, 0x03)
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.decryptSecretStream(
                ByteArrayInputStream(withTrailing),
                ByteArrayOutputStream(),
                dek,
                objectId
            )
        }

        // 4. Wrong objectId (AAD mismatch) must fail
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.decryptSecretStream(
                ByteArrayInputStream(validCt),
                ByteArrayOutputStream(),
                dek,
                "obj_different_id"
            )
        }
    }

    // --- 2. End-to-End Sealed Package, Signatures, Passcode, Expiry & Replay Tests ---

    @Test
    fun sealAndOpenPackage_multiRecipientIndependentDecryption_andWrongKeyRejected() {
        val sender = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val alice = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val bob = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val eve = CipherRelayCryptoEngine.generateIdentityKeyMaterial()

        val secretPayload = "CONFIDENTIAL_FIELD_REPORT_ALPHA_9981".toByteArray(StandardCharsets.UTF_8)
        val sealed = CipherRelayCryptoEngine.sealPackage(
            plaintext = secretPayload,
            senderId = "uid_sender",
            senderIdentity = sender,
            recipients = listOf(
                RecipientKeyInput("rec_alice", CipherRelayCryptoEngine.toB64(alice.encPublicKey)),
                RecipientKeyInput("rec_bob", CipherRelayCryptoEngine.toB64(bob.encPublicKey))
            ),
            captureType = "PHOTO",
            securityLevel = 4,
            mimeType = "image/jpeg",
            displayName = "field_photo.jpg",
            exifStripped = true,
            expiresAtMs = System.currentTimeMillis() + 3600_000L,
            singleUse = false
        )

        // Both Alice and Bob decrypt independently
        val aliceDec = CipherRelayCryptoEngine.openPackage(
            ciphertext = sealed.ciphertext,
            canonicalManifestJson = sealed.canonicalManifestJson,
            signatureB64 = sealed.signatureB64,
            envelopesJson = sealed.envelopesJson,
            recipientId = "rec_alice",
            recipientIdentity = alice,
            expectedSenderSignPubKeyB64 = CipherRelayCryptoEngine.toB64(sender.signPublicKey)
        )
        assertArrayEquals(secretPayload, aliceDec.plaintext)
        assertTrue(aliceDec.senderVerified)
        assertTrue(aliceDec.ciphertextIntegrityVerified)

        val bobDec = CipherRelayCryptoEngine.openPackage(
            ciphertext = sealed.ciphertext,
            canonicalManifestJson = sealed.canonicalManifestJson,
            signatureB64 = sealed.signatureB64,
            envelopesJson = sealed.envelopesJson,
            recipientId = "rec_bob",
            recipientIdentity = bob
        )
        assertArrayEquals(secretPayload, bobDec.plaintext)

        // Eve attempting to open Alice's envelope with Eve's private key MUST fail
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealed.ciphertext,
                canonicalManifestJson = sealed.canonicalManifestJson,
                signatureB64 = sealed.signatureB64,
                envelopesJson = sealed.envelopesJson,
                recipientId = "rec_alice",
                recipientIdentity = eve
            )
        }
    }

    @Test
    fun sealAndOpenPackage_level8DualFactorRequiresBothKeyAndPasscode_andRejectsWrongPasscode() {
        val sender = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val recipient = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val passcode = CipherRelayCryptoEngine.generateHighEntropyPasscode()
        val payload = "LEVEL_8_DUAL_FACTOR_PAYLOAD".toByteArray(StandardCharsets.UTF_8)

        val sealed = CipherRelayCryptoEngine.sealPackage(
            plaintext = payload,
            senderId = "uid_sender",
            senderIdentity = sender,
            recipients = listOf(RecipientKeyInput("rec_1", CipherRelayCryptoEngine.toB64(recipient.encPublicKey))),
            captureType = "AUDIO",
            securityLevel = 8,
            mimeType = "audio/mp4",
            displayName = "voice.m4a",
            exifStripped = true,
            expiresAtMs = System.currentTimeMillis() + 3600_000L,
            singleUse = true,
            passcode = passcode,
            argon2MemoryKiB = 8192, // fast test params
            argon2Iterations = 2
        )

        // Level 8+ must redact MIME & display name in manifest
        assertEquals("application/octet-stream", sealed.manifest.mimeType)
        assertEquals(sealed.objectId, sealed.manifest.displayName)

        // Key alone without passcode MUST fail at Level 8
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealed.ciphertext,
                canonicalManifestJson = sealed.canonicalManifestJson,
                signatureB64 = sealed.signatureB64,
                envelopesJson = sealed.envelopesJson,
                recipientId = "rec_1",
                recipientIdentity = recipient,
                passcode = null
            )
        }

        // Wrong passcode MUST fail
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealed.ciphertext,
                canonicalManifestJson = sealed.canonicalManifestJson,
                signatureB64 = sealed.signatureB64,
                envelopesJson = sealed.envelopesJson,
                recipientId = "rec_1",
                recipientIdentity = recipient,
                passcode = "WRONG-PASS-CODE"
            )
        }

        // Passcode alone without key MUST fail at Level 8
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealed.ciphertext,
                canonicalManifestJson = sealed.canonicalManifestJson,
                signatureB64 = sealed.signatureB64,
                envelopesJson = sealed.envelopesJson,
                recipientId = null,
                recipientIdentity = null,
                passcode = passcode
            )
        }

        // Both authorized key AND correct passcode MUST succeed
        val opened = CipherRelayCryptoEngine.openPackage(
            ciphertext = sealed.ciphertext,
            canonicalManifestJson = sealed.canonicalManifestJson,
            signatureB64 = sealed.signatureB64,
            envelopesJson = sealed.envelopesJson,
            recipientId = "rec_1",
            recipientIdentity = recipient,
            passcode = passcode
        )
        assertArrayEquals(payload, opened.plaintext)
    }

    @Test
    fun sealAndOpenPackage_modifiedManifestInvalidSignatureExpiredAndReplayEnvelope_areRejected() {
        val sender = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val recipient = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val now = 1_800_000_000_000L

        val sealedA = CipherRelayCryptoEngine.sealPackage(
            plaintext = "Package A".toByteArray(),
            senderId = "uid_sender",
            senderIdentity = sender,
            recipients = listOf(RecipientKeyInput("rec_1", CipherRelayCryptoEngine.toB64(recipient.encPublicKey))),
            captureType = "FILE",
            securityLevel = 4,
            mimeType = "text/plain",
            displayName = "a.txt",
            exifStripped = false,
            expiresAtMs = now + 60_000L,
            singleUse = false
        )

        val sealedB = CipherRelayCryptoEngine.sealPackage(
            plaintext = "Package B".toByteArray(),
            senderId = "uid_sender",
            senderIdentity = sender,
            recipients = listOf(RecipientKeyInput("rec_1", CipherRelayCryptoEngine.toB64(recipient.encPublicKey))),
            captureType = "FILE",
            securityLevel = 4,
            mimeType = "text/plain",
            displayName = "b.txt",
            exifStripped = false,
            expiresAtMs = now + 60_000L,
            singleUse = false
        )

        // 1. Modified manifest JSON fails Ed25519 signature check
        val tamperedManifest = sealedA.canonicalManifestJson.replace("\"securityLevel\":4", "\"securityLevel\":1")
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealedA.ciphertext,
                canonicalManifestJson = tamperedManifest,
                signatureB64 = sealedA.signatureB64,
                envelopesJson = sealedA.envelopesJson,
                recipientId = "rec_1",
                recipientIdentity = recipient,
                nowEpochMs = now
            )
        }

        // 2. Expired timestamp fails before decryption
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealedA.ciphertext,
                canonicalManifestJson = sealedA.canonicalManifestJson,
                signatureB64 = sealedA.signatureB64,
                envelopesJson = sealedA.envelopesJson,
                recipientId = "rec_1",
                recipientIdentity = recipient,
                nowEpochMs = now + 120_000L
            )
        }

        // 3. Replaying sealedB's recipient envelope against sealedA's objectId fails AAD binding
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.openPackage(
                ciphertext = sealedA.ciphertext,
                canonicalManifestJson = sealedA.canonicalManifestJson,
                signatureB64 = sealedA.signatureB64,
                envelopesJson = sealedB.envelopesJson,
                recipientId = "rec_1",
                recipientIdentity = recipient,
                nowEpochMs = now
            )
        }
    }

    @Test
    fun encryptedIdentityBackup_exportImportAndKeyRotation_preserveCryptographicIntegrity() {
        val original = CipherRelayCryptoEngine.generateIdentityKeyMaterial(keyVersion = 1)
        val recoveryKey = CipherRelayCryptoEngine.generateRecoveryKey()

        val backupJson = CipherRelayCryptoEngine.exportEncryptedIdentityBackup(
            identity = original,
            recoverySecret = recoveryKey,
            argon2MemoryKiB = 8192,
            argon2Iterations = 2
        )

        // Private key must never appear in plaintext inside backup JSON
        assertFalse(backupJson.contains(CipherRelayCryptoEngine.toB64(original.encPrivateKey)))
        assertFalse(backupJson.contains(CipherRelayCryptoEngine.toB64(original.signPrivateKey)))

        // Wrong recovery secret MUST fail
        assertThrowsIntegrity {
            CipherRelayCryptoEngine.importEncryptedIdentityBackup(backupJson, "WRONG-RECOVERY-SECRET")
        }

        // Correct recovery secret restores identical keys & fingerprint
        val restored = CipherRelayCryptoEngine.importEncryptedIdentityBackup(backupJson, recoveryKey)
        assertArrayEquals(original.encPrivateKey, restored.encPrivateKey)
        assertArrayEquals(original.encPublicKey, restored.encPublicKey)
        assertArrayEquals(original.signPrivateKey, restored.signPrivateKey)
        assertArrayEquals(original.signPublicKey, restored.signPublicKey)
        assertEquals(original.fingerprint, restored.fingerprint)

        // Rotated key produces distinct fingerprint & version
        val rotated = CipherRelayCryptoEngine.generateIdentityKeyMaterial(keyVersion = original.keyVersion + 1)
        assertNotEquals(original.fingerprint, rotated.fingerprint)
        assertEquals(2, rotated.keyVersion)
    }

    // --- 3. Security Profile Catalog & Environmental Context Policy Tests ---

    @Test
    fun securityProfileCatalog_levels1To10AreCompleteAndHonest() {
        assertEquals(10, SecurityProfileCatalog.profiles.size)
        for (level in 1..10) {
            val p = SecurityProfileCatalog.get(level)
            assertEquals(level, p.level)
            assertTrue(p.limitations.isNotBlank())
            // Honest threat modeling: summaries and guarantees must never claim "unbreakable" or "military-grade"
            assertFalse(p.summary.contains("unbreakable", ignoreCase = true))
            assertFalse(p.summary.contains("military-grade", ignoreCase = true))
            assertTrue(p.guarantees.none { it.contains("unbreakable", ignoreCase = true) })
        }
        assertFalse(SecurityProfileCatalog.get(4).requirePasscode)
        assertTrue(SecurityProfileCatalog.get(5).requirePasscode)
        assertTrue(SecurityProfileCatalog.get(6).requireBiometric)
        assertTrue(SecurityProfileCatalog.get(8).forbidInsecureFallback)
        assertTrue(SecurityProfileCatalog.get(10).requireDualFactor)
    }

    @Test
    fun contextPolicyEvaluator_enforcesTimeGeofenceRevocationAndFallbackSecret() {
        val policy = EnvironmentalPolicy(
            enabled = true,
            trustedWifiSsid = "Newsroom-5G",
            allowedRegion = "US",
            timeWindowStartHour = 8,
            timeWindowEndHour = 18,
            geofenceEnabled = true,
            geofenceLat = 37.7749,
            geofenceLng = -122.4194,
            geofenceRadiusMeters = 500
        )

        // 1. Inside all constraints -> authorized
        val pass = ContextPolicyEvaluator.evaluate(
            policy,
            EnvironmentalSnapshot(
                currentHourOfDay = 12,
                currentWifiSsid = "Newsroom-5G",
                currentRegionCode = "US",
                currentLat = 37.7750,
                currentLng = -122.4195
            )
        )
        assertTrue(pass.authorized)

        // 2. Outside geofence -> denied
        val farAway = ContextPolicyEvaluator.evaluate(
            policy,
            EnvironmentalSnapshot(
                currentHourOfDay = 12,
                currentWifiSsid = "Newsroom-5G",
                currentRegionCode = "US",
                currentLat = 34.0522,
                currentLng = -118.2437
            )
        )
        assertFalse(farAway.authorized)

        // 3. Telemetry unavailable WITH fallback secret verified -> authorized via fallback
        val fallbackPass = ContextPolicyEvaluator.evaluate(
            policy,
            EnvironmentalSnapshot(
                currentHourOfDay = 12,
                currentWifiSsid = null,
                currentRegionCode = null,
                currentLat = null,
                currentLng = null,
                fallbackSecretVerified = true
            )
        )
        assertTrue(fallbackPass.authorized)
        assertTrue(fallbackPass.usedFallback)

        // 4. Revoked device is ALWAYS denied even with fallback
        val revoked = ContextPolicyEvaluator.evaluate(
            policy,
            EnvironmentalSnapshot(
                currentHourOfDay = 12,
                currentWifiSsid = "Newsroom-5G",
                currentRegionCode = "US",
                currentLat = 37.7749,
                currentLng = -122.4194,
                deviceRevoked = true,
                fallbackSecretVerified = true
            )
        )
        assertFalse(revoked.authorized)
    }

    // --- 4. Delivery Router & Privacy Leakage Tests ---

    @Test
    fun deliveryRouter_enforcesFallbackMultiChannelHighTrustAndIdempotency() = runTest {
        val calls = mutableListOf<DeliveryChannelType>()

        class FakeAdapter(
            override val channelType: DeliveryChannelType,
            override val isHighTrustChannel: Boolean,
            private val configured: Boolean,
            private val succeed: Boolean,
            private val retryableFailure: Boolean = false
        ) : DeliveryAdapter {
            override fun isConfigured(): Boolean = configured
            override suspend fun deliver(request: DeliveryRequest): DeliveryResult {
                calls += channelType
                return if (succeed) {
                    DeliveryResult.Success(channelType, "receipt_${channelType.name}")
                } else {
                    DeliveryResult.Failure(channelType, "Simulated failure", retryableFailure)
                }
            }
        }

        val adapters = mapOf(
            DeliveryChannelType.TELEGRAM to FakeAdapter(DeliveryChannelType.TELEGRAM, true, true, succeed = false, retryableFailure = true),
            DeliveryChannelType.MATRIX to FakeAdapter(DeliveryChannelType.MATRIX, true, true, succeed = true),
            DeliveryChannelType.GMAIL to FakeAdapter(DeliveryChannelType.GMAIL, false, true, succeed = true),
            DeliveryChannelType.WHATSAPP to FakeAdapter(DeliveryChannelType.WHATSAPP, true, configured = false, succeed = false)
        )
        val router = DeliveryRouterEngine(adapters)
        val reqBuilder: (DeliveryChannelType) -> DeliveryRequest = { ch ->
            DeliveryRequest(
                objectId = "obj_test",
                idempotencyKey = "obj_test_${ch.name}",
                captureType = "PHOTO",
                securityLevel = 4,
                ciphertextHashB64 = "hash",
                ciphertextSizeBytes = 1024,
                storageUrl = null,
                expiresAtMs = 0L,
                passcodeRequired = false,
                targetAddress = "target"
            )
        }

        // 1. FALLBACK policy: Telegram fails -> falls back to Matrix and stops before Gmail
        calls.clear()
        val fallbackSummary = router.route(
            preferredChannels = listOf(DeliveryChannelType.TELEGRAM, DeliveryChannelType.MATRIX, DeliveryChannelType.GMAIL),
            alreadyDelivered = emptySet(),
            policy = RoutingPolicy.FALLBACK,
            forbidInsecureFallback = false,
            requestBuilder = reqBuilder
        )
        assertEquals(listOf(DeliveryChannelType.MATRIX), fallbackSummary.newlyDeliveredChannels)
        assertEquals(listOf(DeliveryChannelType.TELEGRAM, DeliveryChannelType.MATRIX), calls)
        assertTrue(fallbackSummary.hasRetryableFailure)

        // 2. MULTI_CHANNEL with Level 8+ forbidInsecureFallback: skips low-trust GMAIL, reports honest unconfigured WHATSAPP
        calls.clear()
        val highTrustSummary = router.route(
            preferredChannels = listOf(DeliveryChannelType.MATRIX, DeliveryChannelType.GMAIL, DeliveryChannelType.WHATSAPP),
            alreadyDelivered = emptySet(),
            policy = RoutingPolicy.MULTI_CHANNEL,
            forbidInsecureFallback = true,
            requestBuilder = reqBuilder
        )
        assertEquals(listOf(DeliveryChannelType.MATRIX), highTrustSummary.newlyDeliveredChannels)
        assertFalse(calls.contains(DeliveryChannelType.GMAIL))
        assertTrue(highTrustSummary.failures.any { it.channel == DeliveryChannelType.WHATSAPP })

        // 3. Idempotency: already-delivered Matrix channel is NOT re-sent on retry
        calls.clear()
        val retrySummary = router.route(
            preferredChannels = listOf(DeliveryChannelType.MATRIX),
            alreadyDelivered = setOf(DeliveryChannelType.MATRIX),
            policy = RoutingPolicy.PRIMARY,
            forbidInsecureFallback = false,
            requestBuilder = reqBuilder
        )
        assertTrue(retrySummary.newlyDeliveredChannels.isEmpty())
        assertTrue(calls.isEmpty())
    }

    @Test
    fun zeroKnowledgePrivacyProof_noPlaintextOrPasscodeLeaksInCiphertextManifestOrHtmlExport() {
        val sender = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val recipient = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val sensitivePlaintext = "TOP_SECRET_WITNESS_STATEMENT_774129_DO_NOT_LEAK"
        val secretPasscode = CipherRelayCryptoEngine.generateHighEntropyPasscode()

        val sealed = CipherRelayCryptoEngine.sealPackage(
            plaintext = sensitivePlaintext.toByteArray(StandardCharsets.UTF_8),
            senderId = "uid_sender",
            senderIdentity = sender,
            recipients = listOf(RecipientKeyInput("rec_1", CipherRelayCryptoEngine.toB64(recipient.encPublicKey))),
            captureType = "FILE",
            securityLevel = 8,
            mimeType = "text/plain",
            displayName = "witness_name_secret.txt",
            exifStripped = true,
            expiresAtMs = System.currentTimeMillis() + 3600_000L,
            singleUse = true,
            passcode = secretPasscode,
            argon2MemoryKiB = 8192,
            argon2Iterations = 2
        )

        val ciphertextStr = String(sealed.ciphertext, StandardCharsets.ISO_8859_1)
        assertFalse("Plaintext leaked in ciphertext", ciphertextStr.contains(sensitivePlaintext))
        assertFalse("Plaintext leaked in manifest", sealed.canonicalManifestJson.contains(sensitivePlaintext))
        assertFalse("Original filename leaked at Level 8", sealed.canonicalManifestJson.contains("witness_name_secret"))
        assertFalse("Passcode leaked in manifest", sealed.canonicalManifestJson.contains(secretPasscode))
        assertFalse("Passcode leaked in envelopes", sealed.envelopesJson.contains(secretPasscode))

        val context = ApplicationProvider.getApplicationContext<Context>()
        val htmlFile = BrowserDecryptorExporter.exportEncryptedHtmlBundle(
            context = context,
            objectId = sealed.objectId,
            ciphertext = sealed.ciphertext,
            manifestJson = sealed.canonicalManifestJson,
            signatureB64 = sealed.signatureB64,
            envelopesJson = sealed.envelopesJson
        )
        val htmlExport = htmlFile.readText(StandardCharsets.UTF_8)
        assertTrue("Strict CSP header must be present", htmlExport.contains("default-src 'none'"))
        assertFalse("Plaintext leaked in offline HTML export", htmlExport.contains(sensitivePlaintext))
        assertFalse("Passcode leaked in offline HTML export", htmlExport.contains(secretPasscode))
    }

    @Test
    fun pairingPasswordVerifier_authenticatesValidPeerAndRejectsWrongPasswordOrKeySubstitution() {
        val alice = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val eve = CipherRelayCryptoEngine.generateIdentityKeyMaterial()
        val pairingPassword = CipherRelayCryptoEngine.generatePairingPassword()
        val aliceEncB64 = CipherRelayCryptoEngine.toB64(alice.encPublicKey)
        val aliceSignB64 = CipherRelayCryptoEngine.toB64(alice.signPublicKey)
        val eveEncB64 = CipherRelayCryptoEngine.toB64(eve.encPublicKey)

        val (saltB64, verifierB64) = CipherRelayCryptoEngine.createPairingVerifier(
            pairingPassword = pairingPassword,
            publicEncKeyB64 = aliceEncB64,
            publicSignKeyB64 = aliceSignB64,
            memoryKiB = 8192,
            iterations = 2
        )

        // Plaintext password must never appear in salt or verifier
        assertFalse(saltB64.contains(pairingPassword))
        assertFalse(verifierB64.contains(pairingPassword))

        // Correct password + genuine keys -> VERIFIED
        assertTrue(
            CipherRelayCryptoEngine.verifyPairingPassword(
                candidatePassword = pairingPassword,
                saltB64 = saltB64,
                expectedVerifierB64 = verifierB64,
                publicEncKeyB64 = aliceEncB64,
                publicSignKeyB64 = aliceSignB64,
                memoryKiB = 8192,
                iterations = 2
            )
        )

        // Wrong password -> REJECTED
        assertFalse(
            CipherRelayCryptoEngine.verifyPairingPassword(
                candidatePassword = "WRONG-PASS-1234",
                saltB64 = saltB64,
                expectedVerifierB64 = verifierB64,
                publicEncKeyB64 = aliceEncB64,
                publicSignKeyB64 = aliceSignB64,
                memoryKiB = 8192,
                iterations = 2
            )
        )

        // MitM key substitution (Eve swaps X25519 key while keeping Alice's verifier) -> REJECTED
        assertFalse(
            CipherRelayCryptoEngine.verifyPairingPassword(
                candidatePassword = pairingPassword,
                saltB64 = saltB64,
                expectedVerifierB64 = verifierB64,
                publicEncKeyB64 = eveEncB64,
                publicSignKeyB64 = aliceSignB64,
                memoryKiB = 8192,
                iterations = 2
            )
        )
    }

    // --- Helpers ---

    private fun assertThrowsIntegrity(block: () -> Unit) {
        try {
            block()
            fail("Expected CryptographicIntegrityException to be thrown")
        } catch (_: CryptographicIntegrityException) {
            // Expected
        }
    }

    private fun hexToBytes(hex: String): ByteArray {
        val len = hex.length / 2
        return ByteArray(len) { i ->
            hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
