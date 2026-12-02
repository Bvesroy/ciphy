package com.example.delivery

import android.content.Context
import android.os.SystemClock
import android.util.Base64
import android.util.Log
import com.example.crypto.HardwareKeyVault
import com.example.crypto.ObjectManifest
import com.example.crypto.SecurityProfileCatalog
import com.example.data.ChannelConfigDoc
import com.example.data.CipherRelayFirestoreRepository
import com.example.data.local.OutboxDao
import com.example.data.local.OutboxItemEntity
import com.example.data.local.PipelineState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import org.json.JSONObject
import java.io.File

data class InstantTransferResult(
    val succeeded: Boolean,
    val transportLabel: String,
    val elapsedMs: Long,
    val deliveredChannels: List<String>,
    val errorMessage: String? = null
)

/**
 * Zero-lag in-process instant transfer engine.
 *
 * Bypasses OS WorkManager scheduling latency completely on the live hot path:
 * 1. Payloads <= 500 KiB: Single atomic HTTP/2 gRPC write (`FIRESTORE_INLINE`) pushed
 *    directly to the recipient's live `snapshots()` listener in one network round-trip.
 * 2. Payloads > 500 KiB: 4-way parallel HTTP/2 gRPC chunk streaming (`FIRESTORE_CHUNKED`)
 *    followed by an atomic manifest publish, or OkHttp HTTP/2 TLS 1.3 direct PUT when
 *    an S3-compatible bucket (R2 / MinIO / S3) is configured.
 * 3. External messaging adapters (Matrix, Telegram, WhatsApp, Messenger, Gmail) execute
 *    immediately on the same hot path using pre-warmed TLS 1.3 OkHttp connection pooling.
 * 4. If offline or a transient network error occurs, automatically hands off to Room +
 *    WorkManager (`EncryptedDeliveryWorker`) for durable background retry.
 */
class InstantTransferEngine(
    private val appContext: Context,
    private val firestoreRepo: CipherRelayFirestoreRepository,
    private val outboxDao: OutboxDao,
    private val keyVault: HardwareKeyVault
) {
    private val httpClient = SecureHttpClientFactory.createTls13Client()

    suspend fun transferImmediately(
        item: OutboxItemEntity,
        ciphertextBytes: ByteArray
    ): InstantTransferResult = withContext(Dispatchers.IO) {
        val startMs = SystemClock.elapsedRealtime()
        try {
            outboxDao.updateState(item.objectId, PipelineState.UPLOADING.name, "", System.currentTimeMillis())

            val recipientUids = item.recipientUidsCsv.split(",").map { it.trim() }.filter { it.isNotBlank() }

            val preferred = item.preferredChannelsCsv
                .split(",")
                .mapNotNull { runCatching { DeliveryChannelType.valueOf(it.trim()) }.getOrNull() }
                .filter { it != DeliveryChannelType.RELAY_VAULT && it != DeliveryChannelType.S3_STORAGE }

            // Fetch channel configs only when needed (>500 KiB S3 check or external messaging adapters)
            // so <= 500 KiB direct relay transfers execute in a single zero-overhead gRPC round-trip.
            val needsChannelConfigs = ciphertextBytes.size > CipherRelayFirestoreRepository.INLINE_MAX_RAW_BYTES || preferred.isNotEmpty()
            val channelConfigs: List<ChannelConfigDoc> = if (needsChannelConfigs) {
                withTimeoutOrNull(1500L) {
                    runCatching { firestoreRepo.observeChannelConfigs(item.userId).first() }.getOrDefault(emptyList())
                }.orEmpty()
            } else {
                emptyList()
            }

            // 1. Choose the fastest transport for the ciphertext payload
            val s3Config = channelConfigs.firstOrNull {
                it.channelType == DeliveryChannelType.S3_STORAGE.name && it.enabled
            }
            val s3Endpoint = s3Config?.endpointUrl.orEmpty()
            val s3Bucket = s3Config?.bucketName.orEmpty()
            val s3Region = s3Config?.region.orEmpty().ifBlank { "us-east-1" }
            val s3AccessKey = keyVault.getProviderSecret(item.userId, EncryptedDeliveryWorker.SECRET_S3_ACCESS_KEY)
            val s3SecretKey = keyVault.getProviderSecret(item.userId, EncryptedDeliveryWorker.SECRET_S3_SECRET_KEY)

            var storageMode: String
            var storageUrl: String? = null
            var inlineB64: String? = null
            var chunkCount: Int? = null
            val transportLabel: String

            val s3Uploader = S3CompatibleUploader(s3Endpoint, s3Bucket, s3Region, s3AccessKey, s3SecretKey, httpClient)
            if (ciphertextBytes.size > CipherRelayFirestoreRepository.INLINE_MAX_RAW_BYTES && s3Uploader.isConfigured()) {
                val putRes = s3Uploader.uploadCiphertext(item.objectId, ciphertextBytes)
                if (putRes.isSuccess) {
                    storageMode = "S3_COMPATIBLE"
                    storageUrl = putRes.getOrNull()
                    transportLabel = "HTTP/2 TLS 1.3 S3 Direct"
                } else {
                    // Fall back to parallel gRPC chunked relay immediately
                    val chunkRes = firestoreRepo.uploadCiphertextChunksParallel(item.objectId, recipientUids, ciphertextBytes)
                    if (chunkRes.isFailure) {
                        throw chunkRes.exceptionOrNull() ?: IllegalStateException("Chunked stream upload failed")
                    }
                    storageMode = "FIRESTORE_CHUNKED"
                    chunkCount = chunkRes.getOrNull()
                    transportLabel = "Parallel gRPC Stream (${chunkCount}x chunks)"
                }
            } else if (ciphertextBytes.size <= CipherRelayFirestoreRepository.INLINE_MAX_RAW_BYTES) {
                storageMode = "FIRESTORE_INLINE"
                inlineB64 = Base64.encodeToString(ciphertextBytes, Base64.NO_WRAP)
                transportLabel = "Direct gRPC Single-Frame"
            } else {
                // Parallel 4-way chunked gRPC upload BEFORE publishing parent manifest so recipient
                // immediately sees all chunks ready the millisecond the package hits their inbox!
                val chunkRes = firestoreRepo.uploadCiphertextChunksParallel(item.objectId, recipientUids, ciphertextBytes)
                if (chunkRes.isFailure) {
                    throw chunkRes.exceptionOrNull() ?: IllegalStateException("Chunked stream upload failed")
                }
                storageMode = "FIRESTORE_CHUNKED"
                chunkCount = chunkRes.getOrNull()
                transportLabel = "Parallel gRPC Stream (${chunkCount}x chunks)"
            }

            // 2. Publish zero-knowledge encrypted package atomically to recipient's real-time push stream
            val publishRes = firestoreRepo.uploadEncryptedPackage(
                packageId = item.objectId,
                recipientUids = recipientUids,
                objectId = item.objectId,
                captureType = item.captureType,
                securityLevel = item.securityLevel,
                cipherSuite = ObjectManifest.CIPHER_SUITE_NAME,
                ciphertextHashB64 = item.ciphertextHashB64,
                ciphertextSizeBytes = item.ciphertextSizeBytes,
                storageMode = storageMode,
                storageUrl = storageUrl,
                ciphertextInlineB64 = inlineB64,
                chunkCount = chunkCount,
                manifestJson = item.manifestJson,
                signatureB64 = item.signatureB64,
                envelopesJson = item.envelopesJson,
                passcodeRequired = item.passcodeRequired,
                deliveryStatus = "DELIVERED",
                deliveredChannels = listOf(DeliveryChannelType.RELAY_VAULT.name),
                expiresAtMs = item.expiresAtMs,
                singleUse = item.singleUse
            )

            if (publishRes.isFailure) {
                throw publishRes.exceptionOrNull() ?: IllegalStateException("Failed to publish encrypted package")
            }

            // 3. Deliver any configured external channels immediately on the same hot path
            val deliveredChannels = mutableSetOf(DeliveryChannelType.RELAY_VAULT.name)

            if (preferred.isNotEmpty()) {
                val targets = parseTargets(item.channelTargetsJson)
                val router = DeliveryRouterEngine(buildConfiguredAdapters(item.userId, channelConfigs))
                val policy = runCatching { RoutingPolicy.valueOf(item.channelPolicy) }.getOrDefault(RoutingPolicy.FALLBACK)
                val profile = SecurityProfileCatalog.get(item.securityLevel)

                val summary = router.route(
                    preferredChannels = preferred,
                    alreadyDelivered = emptySet(),
                    policy = policy,
                    forbidInsecureFallback = profile.forbidInsecureFallback
                ) { ch ->
                    DeliveryRequest(
                        objectId = item.objectId,
                        idempotencyKey = "${item.idempotencyKey}_${ch.name}",
                        captureType = item.captureType,
                        securityLevel = item.securityLevel,
                        ciphertextHashB64 = item.ciphertextHashB64,
                        ciphertextSizeBytes = item.ciphertextSizeBytes,
                        storageUrl = storageUrl,
                        expiresAtMs = item.expiresAtMs,
                        passcodeRequired = item.passcodeRequired,
                        targetAddress = targets[ch.name].orEmpty()
                    )
                }
                deliveredChannels.addAll(summary.newlyDeliveredChannels.map { it.name })
                if (summary.newlyDeliveredChannels.isNotEmpty()) {
                    firestoreRepo.updatePackageDeliveryState(
                        packageId = item.objectId,
                        deliveryStatus = "DELIVERED",
                        deliveredChannels = deliveredChannels.toList(),
                        storageMode = storageMode,
                        storageUrl = storageUrl
                    )
                }
            }

            val finalChannels = deliveredChannels.toList()
            val elapsedMs = (SystemClock.elapsedRealtime() - startMs).coerceAtLeast(1L)

            outboxDao.upsert(
                item.copy(
                    state = PipelineState.DELIVERED.name,
                    storageMode = storageMode,
                    storageUrl = storageUrl.orEmpty(),
                    deliveredChannelsCsv = finalChannels.joinToString(","),
                    lastError = "Instant ($transportLabel · ${elapsedMs}ms)",
                    updatedAtMs = System.currentTimeMillis()
                )
            )

            // Ephemeral local cleanup for Level 7+ once confirmed delivered
            if (SecurityProfileCatalog.get(item.securityLevel).ephemeralLocalCleanup) {
                runCatching { File(item.ciphertextFilePath).delete() }
            }

            InstantTransferResult(
                succeeded = true,
                transportLabel = transportLabel,
                elapsedMs = elapsedMs,
                deliveredChannels = finalChannels
            )
        } catch (e: Exception) {
            Log.w(TAG, "Instant transfer fell back to durable WorkManager queue: ${e.message}")
            val elapsedMs = (SystemClock.elapsedRealtime() - startMs).coerceAtLeast(1L)
            outboxDao.updateState(
                objectId = item.objectId,
                state = PipelineState.QUEUED.name,
                lastError = "Queued for retry (${e.localizedMessage ?: "offline"})",
                updatedAtMs = System.currentTimeMillis()
            )
            // Durable WorkManager catches offline / transient drop cleanly
            EncryptedDeliveryWorker.enqueue(appContext, item.objectId)
            InstantTransferResult(
                succeeded = false,
                transportLabel = "Offline Queue Fallback",
                elapsedMs = elapsedMs,
                deliveredChannels = emptyList(),
                errorMessage = e.localizedMessage ?: "Network unavailable — queued for automatic retry"
            )
        }
    }

    private fun buildConfiguredAdapters(
        userId: String,
        configs: List<ChannelConfigDoc>
    ): Map<DeliveryChannelType, DeliveryAdapter> {
        val matrixCfg = configs.firstOrNull { it.channelType == DeliveryChannelType.MATRIX.name }
        val gmailCfg = configs.firstOrNull { it.channelType == DeliveryChannelType.GMAIL.name }
        return mapOf(
            DeliveryChannelType.TELEGRAM to TelegramBotDeliveryAdapter(
                botToken = keyVault.getProviderSecret(userId, EncryptedDeliveryWorker.SECRET_TELEGRAM_BOT_TOKEN),
                client = httpClient
            ),
            DeliveryChannelType.WHATSAPP to WhatsAppCloudDeliveryAdapter(
                phoneNumberId = keyVault.getProviderSecret(userId, EncryptedDeliveryWorker.SECRET_WHATSAPP_PHONE_ID),
                accessToken = keyVault.getProviderSecret(userId, EncryptedDeliveryWorker.SECRET_WHATSAPP_TOKEN),
                client = httpClient
            ),
            DeliveryChannelType.MESSENGER to MessengerSendDeliveryAdapter(
                pageAccessToken = keyVault.getProviderSecret(userId, EncryptedDeliveryWorker.SECRET_MESSENGER_TOKEN),
                client = httpClient
            ),
            DeliveryChannelType.MATRIX to MatrixDeliveryAdapter(
                homeserverUrl = matrixCfg?.endpointUrl.orEmpty(),
                accessToken = keyVault.getProviderSecret(userId, EncryptedDeliveryWorker.SECRET_MATRIX_TOKEN),
                client = httpClient
            ),
            DeliveryChannelType.GMAIL to GmailApiDeliveryAdapter(
                oauthAccessToken = keyVault.getProviderSecret(userId, EncryptedDeliveryWorker.SECRET_GMAIL_OAUTH_TOKEN),
                senderEmail = gmailCfg?.senderAddress.orEmpty(),
                client = httpClient
            )
        )
    }

    private fun parseTargets(json: String): Map<String, String> = try {
        val obj = JSONObject(json)
        val out = mutableMapOf<String, String>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val k = keys.next()
            out[k] = obj.optString(k, "")
        }
        out
    } catch (_: Exception) {
        emptyMap()
    }

    companion object {
        private const val TAG = "InstantTransferEngine"
    }
}
