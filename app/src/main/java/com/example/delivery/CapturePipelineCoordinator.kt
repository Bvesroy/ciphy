package com.example.delivery

import android.content.Context
import android.media.MediaRecorder
import android.os.Build
import com.example.crypto.CipherRelayCryptoEngine
import com.example.crypto.ContextPolicyEvaluator
import com.example.crypto.EnvironmentalPolicy
import com.example.crypto.ExifStripper
import com.example.crypto.IdentityKeyMaterial
import com.example.crypto.RecipientKeyInput
import com.example.crypto.SecurityProfileCatalog
import com.example.data.RecipientProfileDoc
import com.example.data.SecurityConfigDoc
import com.example.data.local.OutboxDatabase
import com.example.data.local.OutboxItemEntity
import com.example.data.local.PipelineState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.util.UUID

data class CaptureEnqueueOutcome(
    val objectId: String,
    val state: PipelineState,
    val securityLevel: Int,
    val recipientSummary: String,
    val generatedPasscode: String?, // Ephemeral in-memory only; never stored in plaintext!
    val notice: String,
    val elapsedMs: Long = 0L,
    val transportLabel: String = ""
)

/**
 * Automatic zero-friction Capture -> Encrypt -> Queue -> Deliver coordinator.
 * No confirmation dialogs or manual Encrypt/Upload/Send steps are ever required.
 */
class CapturePipelineCoordinator(private val context: Context) {
    private val appContext = context.applicationContext
    private val outboxDir = File(appContext.filesDir, "encrypted_outbox").apply { mkdirs() }
    private val outboxDao = OutboxDatabase.getInstance(appContext).outboxDao()

    suspend fun processAndEnqueueCapture(
        userId: String,
        rawPlaintext: ByteArray,
        captureType: String,
        mimeType: String,
        originalFileName: String,
        senderIdentity: IdentityKeyMaterial,
        selectedRecipients: List<RecipientProfileDoc>,
        securityConfig: SecurityConfigDoc,
        enqueueCloudDelivery: Boolean = true,
        instantTransferEngine: InstantTransferEngine? = null
    ): CaptureEnqueueOutcome = withContext(Dispatchers.IO) {
        val level = securityConfig.securityLevel.toInt().coerceIn(1, 10)
        val profile = SecurityProfileCatalog.get(level)

        // 1. Metadata stripping (Level 2+ or explicit toggle)
        val (processedBytes, exifStripped) = if (securityConfig.stripExif && captureType == "PHOTO") {
            ExifStripper.stripImageMetadata(rawPlaintext, mimeType)
        } else {
            rawPlaintext to false
        }

        // 2. Enforce Level 4+ Verified Identity Policy (never silently send to unverified / revoked / key-changed recipients!)
        val validRecipients = selectedRecipients.filter { rec ->
            if (rec.trustStatus == "REVOKED") return@filter false
            if (securityConfig.requireVerifiedKeys && rec.trustStatus != "VERIFIED") return@filter false
            rec.publicEncKeyB64.isNotBlank()
        }

        val blockedByVerification = selectedRecipients.isNotEmpty() && validRecipients.isEmpty()

        // 3. Build recipient key envelopes (always include sender's own key for encrypted outbox audit/self-decrypt)
        val keyInputs = mutableListOf(
            RecipientKeyInput(
                recipientId = userId,
                encPublicKeyB64 = CipherRelayCryptoEngine.toB64(senderIdentity.encPublicKey),
                expectedFingerprint = senderIdentity.fingerprint
            )
        )
        validRecipients.forEach { rec ->
            val targetKeyId = rec.recipientUid?.takeIf { it.isNotBlank() } ?: rec.id
            keyInputs += RecipientKeyInput(
                recipientId = targetKeyId,
                encPublicKeyB64 = rec.publicEncKeyB64,
                expectedFingerprint = rec.verifiedFingerprint
            )
        }

        // 4. Automatic 140-bit CSPRNG passcode generation for Level 5+ (never stored in plaintext)
        val generatedPasscode = if (securityConfig.requirePasscode || profile.requirePasscode) {
            CipherRelayCryptoEngine.generateHighEntropyPasscode()
        } else null

        val expiresAtMs = if (securityConfig.expiryHours > 0L) {
            System.currentTimeMillis() + (securityConfig.expiryHours * 3_600_000L)
        } else 0L

        val contextSummary = ContextPolicyEvaluator.summarize(
            EnvironmentalPolicy(
                enabled = securityConfig.contextPolicyEnabled,
                trustedWifiSsid = securityConfig.trustedWifiSsid.orEmpty(),
                allowedRegion = securityConfig.allowedRegion.orEmpty(),
                timeWindowStartHour = securityConfig.timeWindowStartHour.toInt(),
                timeWindowEndHour = securityConfig.timeWindowEndHour.toInt(),
                geofenceEnabled = securityConfig.geofenceEnabled,
                geofenceLat = securityConfig.geofenceLat,
                geofenceLng = securityConfig.geofenceLng,
                geofenceRadiusMeters = securityConfig.geofenceRadiusMeters.toInt()
            )
        )

        // 5. Local XChaCha20-Poly1305 SecretStream + X25519 Envelopes + Argon2id + Ed25519 Signature
        val sealed = try {
            CipherRelayCryptoEngine.sealPackage(
                plaintext = processedBytes,
                senderId = userId,
                senderIdentity = senderIdentity,
                recipients = keyInputs,
                captureType = captureType,
                securityLevel = level,
                mimeType = mimeType,
                displayName = originalFileName,
                exifStripped = exifStripped,
                expiresAtMs = expiresAtMs,
                singleUse = securityConfig.singleUseToken,
                passcode = generatedPasscode,
                contextPolicySummary = contextSummary
            )
        } finally {
            // Best-effort memory zeroing of plaintext buffers immediately after encryption
            CipherRelayCryptoEngine.wipe(rawPlaintext)
            if (processedBytes !== rawPlaintext) {
                CipherRelayCryptoEngine.wipe(processedBytes)
            }
        }

        // 6. Persist ONLY ciphertext to local encrypted outbox directory
        val ctFile = File(outboxDir, "${sealed.objectId}.enc")
        ctFile.writeBytes(sealed.ciphertext)

        val now = System.currentTimeMillis()
        val hasDeliverableRecipient = validRecipients.isNotEmpty()
        val shouldDeliverCloud = hasDeliverableRecipient && enqueueCloudDelivery
        val initialState = if (shouldDeliverCloud) PipelineState.QUEUED else PipelineState.ENCRYPTED

        val primaryRecipient = validRecipients.firstOrNull()
        val preferredChannels = validRecipients
            .flatMap { it.preferredChannels }
            .distinct()
            .ifEmpty { listOf(DeliveryChannelType.RELAY_VAULT.name) }

        val recipientUids = validRecipients
            .mapNotNull { it.recipientUid?.takeIf { uid -> uid.isNotBlank() } }
            .distinct()

        val recipientNames = when {
            validRecipients.isNotEmpty() -> validRecipients.joinToString(", ") { it.displayName }
            blockedByVerification -> "Private Outbox (unverified recipient blocked by L$level)"
            else -> "Private Encrypted Outbox"
        }

        val lastError = when {
            blockedByVerification -> "Level $level requires verified recipient keys. Saved privately to encrypted outbox."
            !hasDeliverableRecipient -> "No recipient configured. Encrypted and retained in private outbox."
            else -> ""
        }

        val entity = OutboxItemEntity(
            objectId = sealed.objectId,
            userId = userId,
            captureType = captureType,
            state = initialState.name,
            securityLevel = level,
            ciphertextFilePath = ctFile.absolutePath,
            ciphertextHashB64 = sealed.ciphertextHashB64,
            ciphertextSizeBytes = sealed.ciphertext.size.toLong(),
            manifestJson = sealed.canonicalManifestJson,
            signatureB64 = sealed.signatureB64,
            envelopesJson = sealed.envelopesJson,
            recipientNamesCsv = recipientNames,
            recipientUidsCsv = recipientUids.joinToString(","),
            recipientIdsCsv = validRecipients.joinToString(",") { it.id },
            channelPolicy = primaryRecipient?.channelPolicy ?: RoutingPolicy.FALLBACK.name,
            preferredChannelsCsv = preferredChannels.joinToString(","),
            deliveredChannelsCsv = "",
            channelTargetsJson = primaryRecipient?.channelTargetsJson ?: "{}",
            storageMode = "LOCAL_OUTBOX",
            storageUrl = "",
            passcodeRequired = generatedPasscode != null,
            expiresAtMs = expiresAtMs,
            singleUse = securityConfig.singleUseToken,
            retryCount = 0,
            lastError = lastError,
            idempotencyKey = UUID.randomUUID().toString().replace("-", ""),
            createdAtMs = now,
            updatedAtMs = now
        )

        outboxDao.upsert(entity)

        // 7. Zero-lag direct hot-path delivery (0ms WorkManager scheduler delay!) with durable offline fallback
        var finalState = initialState
        var elapsedMs = 0L
        var transportLabel = ""
        var instantSucceeded = false

        if (shouldDeliverCloud) {
            if (instantTransferEngine != null) {
                val res = instantTransferEngine.transferImmediately(entity, sealed.ciphertext)
                elapsedMs = res.elapsedMs
                transportLabel = res.transportLabel
                instantSucceeded = res.succeeded
                finalState = if (res.succeeded) PipelineState.DELIVERED else PipelineState.QUEUED
            } else {
                EncryptedDeliveryWorker.enqueue(appContext, sealed.objectId)
            }
        }

        val notice = when {
            shouldDeliverCloud && instantSucceeded && generatedPasscode != null ->
                "Sent instantly (${elapsedMs}ms · $transportLabel) to $recipientNames. Share passcode out-of-band."
            shouldDeliverCloud && instantSucceeded ->
                "Sent instantly (${elapsedMs}ms · $transportLabel) to $recipientNames."
            shouldDeliverCloud && generatedPasscode != null ->
                "Encrypted (L$level) & queued for $recipientNames. Share passcode via a separate channel."
            shouldDeliverCloud ->
                "Encrypted (L$level) & queued for automatic delivery to $recipientNames."
            !enqueueCloudDelivery && generatedPasscode != null ->
                "Encrypted locally (L$level) in Offline Vault. Save passcode to unlock."
            !enqueueCloudDelivery ->
                "Encrypted locally (L$level) & stored in Offline Vault."
            blockedByVerification ->
                "Encrypted locally — Level $level blocked unverified recipient."
            else ->
                "Encrypted (L$level) & stored in private outbox."
        }

        CaptureEnqueueOutcome(
            objectId = sealed.objectId,
            state = finalState,
            securityLevel = level,
            recipientSummary = recipientNames,
            generatedPasscode = generatedPasscode,
            notice = notice,
            elapsedMs = elapsedMs,
            transportLabel = transportLabel
        )
    }

    suspend fun retryPendingTasks() = withContext(Dispatchers.IO) {
        val pending = outboxDao.getPendingTasks()
        for (item in pending) {
            EncryptedDeliveryWorker.enqueue(appContext, item.objectId)
        }
    }
}

/**
 * Ephemeral audio capture helper that records M4A/AAC audio to a transient cache file,
 * returns raw bytes on stop, and immediately deletes the plaintext temporary file.
 */
class EphemeralAudioRecorder(private val context: Context) {
    private var recorder: MediaRecorder? = null
    private var tempFile: File? = null

    fun startRecording(): Boolean {
        return try {
            stopAndDiscard()
            val file = File(context.cacheDir, "ephemeral_rec_${System.currentTimeMillis()}.m4a")
            tempFile = file
            val mr = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(context)
            } else {
                @Suppress("DEPRECATION")
                MediaRecorder()
            }
            mr.setAudioSource(MediaRecorder.AudioSource.MIC)
            mr.setOutputFormat(MediaRecorder.OutputFormat.MPEG_4)
            mr.setAudioEncoder(MediaRecorder.AudioEncoder.AAC)
            mr.setAudioEncodingBitRate(96_000)
            mr.setAudioSamplingRate(44_100)
            mr.setOutputFile(file.absolutePath)
            mr.prepare()
            mr.start()
            recorder = mr
            true
        } catch (_: Exception) {
            stopAndDiscard()
            false
        }
    }

    fun getMaxAmplitudeNormalized(): Float {
        return try {
            val amp = recorder?.maxAmplitude ?: 0
            (amp / 32767f).coerceIn(0f, 1f)
        } catch (_: Exception) {
            0f
        }
    }

    fun stopAndConsumeBytes(): ByteArray? {
        val file = tempFile
        return try {
            recorder?.stop()
            recorder?.release()
            recorder = null
            val bytes = file?.takeIf { it.exists() }?.readBytes()
            bytes
        } catch (_: Exception) {
            null
        } finally {
            runCatching { file?.delete() }
            tempFile = null
        }
    }

    fun stopAndDiscard() {
        runCatching { recorder?.stop() }
        runCatching { recorder?.release() }
        recorder = null
        runCatching { tempFile?.delete() }
        tempFile = null
    }
}
