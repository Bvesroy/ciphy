package com.example.delivery

import android.content.Context
import android.util.Base64
import android.util.Log
import androidx.work.BackoffPolicy
import androidx.work.Constraints
import androidx.work.CoroutineWorker
import androidx.work.ExistingWorkPolicy
import androidx.work.NetworkType
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.WorkerParameters
import androidx.work.workDataOf
import com.example.crypto.HardwareKeyVault
import com.example.crypto.SecurityProfileCatalog
import com.example.data.CipherRelayFirestoreRepository
import com.example.data.local.OutboxDatabase
import com.example.data.local.OutboxItemEntity
import com.example.data.local.PipelineState
import com.google.firebase.Firebase
import com.google.firebase.auth.auth
import kotlinx.coroutines.flow.first
import org.json.JSONObject
import java.io.File
import java.util.concurrent.TimeUnit

/**
 * Durable WorkManager worker that uploads encrypted ciphertext and routes delivery
 * across configured channels in the background, surviving app exit, offline periods,
 * and device restarts with exponential backoff and idempotent delivery tracking.
 */
class EncryptedDeliveryWorker(
    appContext: Context,
    params: WorkerParameters
) : CoroutineWorker(appContext, params) {

    override suspend fun doWork(): Result {
        val objectId = inputData.getString(KEY_OBJECT_ID) ?: return Result.failure()
        val dao = OutboxDatabase.getInstance(applicationContext).outboxDao()
        val item = dao.getById(objectId) ?: return Result.success()

        // 1. Check terminal states and expiry first
        if (item.state == PipelineState.DELIVERED.name || item.state == PipelineState.REVOKED.name) {
            return Result.success()
        }
        val now = System.currentTimeMillis()
        if (item.expiresAtMs > 0L && now > item.expiresAtMs) {
            purgeCiphertextIfPresent(item.ciphertextFilePath)
            dao.updateState(objectId, PipelineState.EXPIRED.name, "Expired prior to delivery", now)
            return Result.success()
        }

        // Verify signed-in user matches item owner
        val signedInUid = Firebase.auth.currentUser?.uid
        if (signedInUid.isNullOrBlank() || signedInUid != item.userId) {
            dao.updateState(objectId, PipelineState.RETRYING.name, "Waiting for authenticated session", now)
            return Result.retry()
        }

        val ctFile = File(item.ciphertextFilePath)
        if (!ctFile.exists()) {
            dao.updateState(objectId, PipelineState.FAILED.name, "Encrypted payload missing from local outbox", now)
            return Result.failure()
        }

        // 2. If no recipients were configured, keep safely in local encrypted outbox (never infer recipients!)
        val recipientUids = item.recipientUidsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }
        val recipientIds = item.recipientIdsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }
        if (recipientIds.isEmpty()) {
            dao.updateState(
                objectId,
                PipelineState.ENCRYPTED.name,
                "Stored privately in encrypted local outbox (no recipient configured)",
                now
            )
            return Result.success()
        }

        val firestoreRepo = CipherRelayFirestoreRepository(applicationContext)
        val keyVault = HardwareKeyVault(applicationContext)
        val ciphertextBytes = ctFile.readBytes()
        val channelConfigs = runCatching { firestoreRepo.observeChannelConfigs(item.userId).first() }
            .getOrDefault(emptyList())

        // 3. Stage: UPLOADING -> STORED
        dao.updateState(objectId, PipelineState.UPLOADING.name, "", System.currentTimeMillis())

        var storageMode = item.storageMode
        var storageUrl = item.storageUrl
        val deliveredChannels = item.deliveredChannelsCsv
            .split(",")
            .map { it.trim() }
            .filter { it.isNotBlank() }
            .toMutableSet()

        // 3a. Upload ciphertext to S3-compatible storage if configured & enabled
        val s3Config = channelConfigs.firstOrNull { it.channelType == DeliveryChannelType.S3_STORAGE.name && it.enabled }
        if (s3Config != null && storageUrl.isBlank()) {
            val s3Uploader = S3CompatibleUploader(
                endpointUrl = s3Config.endpointUrl.orEmpty(),
                bucketName = s3Config.bucketName.orEmpty(),
                region = s3Config.region.orEmpty(),
                accessKeyId = keyVault.getProviderSecret(item.userId, SECRET_S3_ACCESS_KEY),
                secretAccessKey = keyVault.getProviderSecret(item.userId, SECRET_S3_SECRET_KEY)
            )
            if (s3Uploader.isConfigured()) {
                val s3Res = s3Uploader.uploadCiphertext(item.objectId, ciphertextBytes)
                if (s3Res.isSuccess) {
                    storageUrl = s3Res.getOrThrow()
                    storageMode = "S3_COMPATIBLE"
                    deliveredChannels += DeliveryChannelType.S3_STORAGE.name
                } else {
                    Log.w(TAG, "S3 upload failed: ${s3Res.exceptionOrNull()?.message}")
                }
            }
        }

        // 3b. Upload encrypted manifest + sealed envelopes + inline or parallel-chunked ciphertext
        var inlineB64: String? = null
        var chunkCount: Int? = null
        if (storageMode != "S3_COMPATIBLE") {
            if (ciphertextBytes.size <= CipherRelayFirestoreRepository.INLINE_MAX_RAW_BYTES) {
                inlineB64 = Base64.encodeToString(ciphertextBytes, Base64.NO_WRAP)
                storageMode = "FIRESTORE_INLINE"
            } else {
                val chunkRes = firestoreRepo.uploadCiphertextChunksParallel(
                    packageId = item.objectId,
                    recipientUids = recipientUids,
                    ciphertext = ciphertextBytes
                )
                if (chunkRes.isSuccess) {
                    chunkCount = chunkRes.getOrNull()
                    storageMode = "FIRESTORE_CHUNKED"
                } else {
                    storageMode = "LOCAL_OUTBOX"
                }
            }
        }

        val vaultUploadResult = firestoreRepo.uploadEncryptedPackage(
            packageId = item.objectId,
            recipientUids = recipientUids,
            objectId = item.objectId,
            captureType = item.captureType,
            securityLevel = item.securityLevel,
            cipherSuite = "XCHACHA20_POLY1305_SECRETSTREAM",
            ciphertextHashB64 = item.ciphertextHashB64,
            ciphertextSizeBytes = item.ciphertextSizeBytes,
            storageMode = storageMode,
            storageUrl = storageUrl.takeIf { it.isNotBlank() },
            ciphertextInlineB64 = inlineB64,
            chunkCount = chunkCount,
            manifestJson = item.manifestJson,
            signatureB64 = item.signatureB64,
            envelopesJson = item.envelopesJson,
            passcodeRequired = item.passcodeRequired,
            deliveryStatus = "STORED",
            deliveredChannels = (deliveredChannels + DeliveryChannelType.RELAY_VAULT.name).toList(),
            expiresAtMs = item.expiresAtMs,
            singleUse = item.singleUse
        )

        if (vaultUploadResult.isFailure) {
            val err = vaultUploadResult.exceptionOrNull()?.message ?: "Encrypted vault upload failed"
            val nextRetry = item.retryCount + 1
            dao.upsert(
                item.copy(
                    state = if (nextRetry < MAX_RETRIES) PipelineState.RETRYING.name else PipelineState.FAILED.name,
                    retryCount = nextRetry,
                    lastError = err,
                    updatedAtMs = System.currentTimeMillis()
                )
            )
            return if (nextRetry < MAX_RETRIES) Result.retry() else Result.failure()
        }

        deliveredChannels += DeliveryChannelType.RELAY_VAULT.name
        dao.upsert(
            item.copy(
                state = PipelineState.STORED.name,
                storageMode = storageMode,
                storageUrl = storageUrl,
                deliveredChannelsCsv = deliveredChannels.joinToString(","),
                updatedAtMs = System.currentTimeMillis()
            )
        )

        // 4. Stage: DELIVERING -> Multi-channel external messaging adapters
        dao.updateState(objectId, PipelineState.DELIVERING.name, "", System.currentTimeMillis())

        val preferredExternal = item.preferredChannelsCsv
            .split(",")
            .mapNotNull { raw -> runCatching { DeliveryChannelType.valueOf(raw.trim()) }.getOrNull() }
            .filter { it != DeliveryChannelType.RELAY_VAULT && it != DeliveryChannelType.S3_STORAGE }

        val targetMap = parseTargetsJson(item.channelTargetsJson)
        val policy = runCatching { RoutingPolicy.valueOf(item.channelPolicy) }.getOrDefault(RoutingPolicy.FALLBACK)
        val securitySpec = SecurityProfileCatalog.get(item.securityLevel)

        var routingErrorNote = ""
        var retryableExternalFailure = false

        if (preferredExternal.isNotEmpty()) {
            val adapters = buildExternalAdapters(item.userId, keyVault, channelConfigs)
            val router = DeliveryRouterEngine(adapters)
            val alreadyDeliveredTypes = deliveredChannels.mapNotNull {
                runCatching { DeliveryChannelType.valueOf(it) }.getOrNull()
            }.toSet()

            val summary = router.route(
                preferredChannels = preferredExternal,
                alreadyDelivered = alreadyDeliveredTypes,
                policy = policy,
                forbidInsecureFallback = securitySpec.forbidInsecureFallback
            ) { ch ->
                DeliveryRequest(
                    objectId = item.objectId,
                    idempotencyKey = "${item.idempotencyKey}_${ch.name}",
                    captureType = item.captureType,
                    securityLevel = item.securityLevel,
                    ciphertextHashB64 = item.ciphertextHashB64,
                    ciphertextSizeBytes = item.ciphertextSizeBytes,
                    storageUrl = storageUrl.takeIf { it.isNotBlank() },
                    expiresAtMs = item.expiresAtMs,
                    passcodeRequired = item.passcodeRequired,
                    targetAddress = targetMap[ch.name].orEmpty()
                )
            }

            summary.newlyDeliveredChannels.forEach { deliveredChannels += it.name }
            retryableExternalFailure = summary.hasRetryableFailure
            if (summary.failures.isNotEmpty()) {
                routingErrorNote = summary.failures.joinToString("; ") { "${it.channel.name}: ${it.reason}" }
            }
        }

        val finalState = when {
            deliveredChannels.contains(DeliveryChannelType.RELAY_VAULT.name) && !retryableExternalFailure ->
                PipelineState.DELIVERED.name
            retryableExternalFailure && item.retryCount < MAX_RETRIES ->
                PipelineState.RETRYING.name
            deliveredChannels.isNotEmpty() ->
                PipelineState.DELIVERED.name
            else ->
                PipelineState.FAILED.name
        }

        firestoreRepo.updatePackageDeliveryState(
            packageId = item.objectId,
            deliveryStatus = if (finalState == PipelineState.DELIVERED.name) "DELIVERED" else "STORED",
            deliveredChannels = deliveredChannels.toList(),
            storageMode = storageMode,
            storageUrl = storageUrl.takeIf { it.isNotBlank() }
        )

        dao.upsert(
            item.copy(
                state = finalState,
                storageMode = storageMode,
                storageUrl = storageUrl,
                deliveredChannelsCsv = deliveredChannels.joinToString(","),
                retryCount = if (retryableExternalFailure) item.retryCount + 1 else item.retryCount,
                lastError = routingErrorNote,
                updatedAtMs = System.currentTimeMillis()
            )
        )

        // Purge any other expired local outbox items
        val expiredItems = dao.getExpiredItems(System.currentTimeMillis())
        for (exp in expiredItems) {
            purgeCiphertextIfPresent(exp.ciphertextFilePath)
            dao.updateState(exp.objectId, PipelineState.EXPIRED.name, "Auto-purged after expiry", System.currentTimeMillis())
            firestoreRepo.deleteExpiredPackage(exp.objectId)
        }

        return if (finalState == PipelineState.RETRYING.name) Result.retry() else Result.success()
    }

    private fun buildExternalAdapters(
        userId: String,
        vault: HardwareKeyVault,
        configs: List<com.example.data.ChannelConfigDoc>
    ): Map<DeliveryChannelType, DeliveryAdapter> {
        val matrixCfg = configs.firstOrNull { it.channelType == DeliveryChannelType.MATRIX.name }
        val gmailCfg = configs.firstOrNull { it.channelType == DeliveryChannelType.GMAIL.name }
        return mapOf(
            DeliveryChannelType.TELEGRAM to TelegramBotDeliveryAdapter(
                botToken = vault.getProviderSecret(userId, SECRET_TELEGRAM_BOT_TOKEN)
            ),
            DeliveryChannelType.WHATSAPP to WhatsAppCloudDeliveryAdapter(
                phoneNumberId = vault.getProviderSecret(userId, SECRET_WHATSAPP_PHONE_ID),
                accessToken = vault.getProviderSecret(userId, SECRET_WHATSAPP_TOKEN)
            ),
            DeliveryChannelType.MESSENGER to MessengerSendDeliveryAdapter(
                pageAccessToken = vault.getProviderSecret(userId, SECRET_MESSENGER_TOKEN)
            ),
            DeliveryChannelType.MATRIX to MatrixDeliveryAdapter(
                homeserverUrl = matrixCfg?.endpointUrl.orEmpty(),
                accessToken = vault.getProviderSecret(userId, SECRET_MATRIX_TOKEN)
            ),
            DeliveryChannelType.GMAIL to GmailApiDeliveryAdapter(
                oauthAccessToken = vault.getProviderSecret(userId, SECRET_GMAIL_OAUTH_TOKEN),
                senderEmail = gmailCfg?.senderAddress.orEmpty()
            )
        )
    }

    private fun parseTargetsJson(raw: String): Map<String, String> = try {
        val obj = JSONObject(raw.ifBlank { "{}" })
        buildMap {
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                put(k, obj.optString(k, ""))
            }
        }
    } catch (_: Exception) {
        emptyMap()
    }

    private fun purgeCiphertextIfPresent(path: String) {
        runCatching {
            val f = File(path)
            if (f.exists()) f.delete()
        }
    }

    companion object {
        private const val TAG = "EncryptedDeliveryWorker"
        const val KEY_OBJECT_ID = "object_id"
        private const val MAX_RETRIES = 5
        private const val MAX_INLINE_CIPHERTEXT_BYTES = 520_000

        const val SECRET_S3_ACCESS_KEY = "s3_access_key"
        const val SECRET_S3_SECRET_KEY = "s3_secret_key"
        const val SECRET_TELEGRAM_BOT_TOKEN = "telegram_bot_token"
        const val SECRET_WHATSAPP_PHONE_ID = "whatsapp_phone_id"
        const val SECRET_WHATSAPP_TOKEN = "whatsapp_access_token"
        const val SECRET_MESSENGER_TOKEN = "messenger_page_token"
        const val SECRET_MATRIX_TOKEN = "matrix_access_token"
        const val SECRET_GMAIL_OAUTH_TOKEN = "gmail_oauth_token"

        fun enqueue(context: Context, objectId: String) {
            val constraints = Constraints.Builder()
                .setRequiredNetworkType(NetworkType.CONNECTED)
                .setRequiresBatteryNotLow(false)
                .build()

            val request = OneTimeWorkRequestBuilder<EncryptedDeliveryWorker>()
                .setInputData(workDataOf(KEY_OBJECT_ID to objectId))
                .setConstraints(constraints)
                .setBackoffCriteria(BackoffPolicy.EXPONENTIAL, 15, TimeUnit.SECONDS)
                .addTag("cipherrelay_delivery")
                .build()

            WorkManager.getInstance(context.applicationContext)
                .enqueueUniqueWork(
                    "deliver_$objectId",
                    ExistingWorkPolicy.KEEP,
                    request
                )
        }
    }
}
