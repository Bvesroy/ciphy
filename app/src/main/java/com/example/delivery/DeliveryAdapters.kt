package com.example.delivery

import android.util.Base64
import okhttp3.ConnectionSpec
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.TlsVersion
import org.json.JSONObject
import java.net.URI
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

enum class DeliveryChannelType(val displayName: String, val supportsDirectCiphertextLink: Boolean) {
    RELAY_VAULT("CipherRelay Zero-Knowledge Vault", true),
    S3_STORAGE("S3-Compatible Object Storage", true),
    GMAIL("Gmail API (gmail.send)", true),
    TELEGRAM("Telegram Bot API", true),
    WHATSAPP("WhatsApp Business Cloud API", true),
    MESSENGER("Facebook Messenger Send API", true),
    MATRIX("Matrix Client-Server API", true),
    SMTP("SMTP Encrypted Notice", true)
}

enum class RoutingPolicy {
    PRIMARY,
    FALLBACK,
    MULTI_CHANNEL
}

data class DeliveryRequest(
    val objectId: String,
    val idempotencyKey: String,
    val captureType: String,
    val securityLevel: Int,
    val ciphertextHashB64: String,
    val ciphertextSizeBytes: Long,
    val storageUrl: String?,
    val expiresAtMs: Long,
    val passcodeRequired: Boolean,
    val targetAddress: String
)

sealed interface DeliveryResult {
    data class Success(val channel: DeliveryChannelType, val providerReceiptId: String) : DeliveryResult
    data class Failure(
        val channel: DeliveryChannelType,
        val reason: String,
        val retryable: Boolean
    ) : DeliveryResult
}

interface DeliveryAdapter {
    val channelType: DeliveryChannelType
    val isHighTrustChannel: Boolean
    fun isConfigured(): Boolean
    suspend fun deliver(request: DeliveryRequest): DeliveryResult
}

object SecureHttpClientFactory {
    fun createTls13Client(): OkHttpClient {
        val tlsSpec = ConnectionSpec.Builder(ConnectionSpec.MODERN_TLS)
            .tlsVersions(TlsVersion.TLS_1_3, TlsVersion.TLS_1_2)
            .build()
        return OkHttpClient.Builder()
            .connectionSpecs(listOf(tlsSpec))
            .connectTimeout(20, TimeUnit.SECONDS)
            .readTimeout(30, TimeUnit.SECONDS)
            .writeTimeout(60, TimeUnit.SECONDS)
            .retryOnConnectionFailure(true)
            .build()
    }
}

/**
 * Real AWS Signature Version 4 (HMAC-SHA256) uploader for S3-compatible object storage
 * (MinIO, Cloudflare R2, Amazon S3, Backblaze B2).
 * Uploads ONLY opaque ciphertext bytes (`application/octet-stream`) to `objects/<objectId>.enc`.
 */
class S3CompatibleUploader(
    private val endpointUrl: String,
    private val bucketName: String,
    private val region: String,
    private val accessKeyId: String,
    private val secretAccessKey: String,
    private val client: OkHttpClient = SecureHttpClientFactory.createTls13Client()
) {
    fun isConfigured(): Boolean =
        endpointUrl.startsWith("https://") &&
            bucketName.isNotBlank() &&
            region.isNotBlank() &&
            accessKeyId.isNotBlank() &&
            secretAccessKey.isNotBlank()

    fun uploadCiphertext(objectId: String, ciphertext: ByteArray): Result<String> {
        if (!isConfigured()) {
            return Result.failure(IllegalStateException("S3-compatible storage endpoint or credentials not configured"))
        }
        return try {
            val cleanBase = endpointUrl.trimEnd('/')
            val objectPath = "/$bucketName/objects/$objectId.enc"
            val fullUrl = "$cleanBase$objectPath"
            val uri = URI(fullUrl)
            val host = if (uri.port > 0) "${uri.host}:${uri.port}" else uri.host

            val now = Date()
            val amzDate = formatUtc(now, "yyyyMMdd'T'HHmmss'Z'")
            val dateStamp = formatUtc(now, "yyyyMMdd")
            val payloadHash = sha256Hex(ciphertext)

            val canonicalHeaders = "host:$host\nx-amz-content-sha256:$payloadHash\nx-amz-date:$amzDate\n"
            val signedHeaders = "host;x-amz-content-sha256;x-amz-date"
            val canonicalRequest = "PUT\n$objectPath\n\n$canonicalHeaders\n$signedHeaders\n$payloadHash"
            val credentialScope = "$dateStamp/$region/s3/aws4_request"
            val stringToSign = "AWS4-HMAC-SHA256\n$amzDate\n$credentialScope\n${sha256Hex(canonicalRequest.toByteArray(StandardCharsets.UTF_8))}"

            val signingKey = deriveSigV4SigningKey(secretAccessKey, dateStamp, region, "s3")
            val signature = hmacSha256Hex(signingKey, stringToSign)
            val authorization = "AWS4-HMAC-SHA256 Credential=$accessKeyId/$credentialScope, SignedHeaders=$signedHeaders, Signature=$signature"

            val req = Request.Builder()
                .url(fullUrl)
                .put(ciphertext.toRequestBody("application/octet-stream".toMediaType()))
                .header("Host", host)
                .header("x-amz-content-sha256", payloadHash)
                .header("x-amz-date", amzDate)
                .header("Authorization", authorization)
                .build()

            client.newCall(req).execute().use { resp ->
                if (resp.isSuccessful) {
                    Result.success(fullUrl)
                } else {
                    Result.failure(IllegalStateException("S3 PUT rejected with HTTP ${resp.code}"))
                }
            }
        } catch (e: Exception) {
            Result.failure(e)
        }
    }

    private fun formatUtc(date: Date, pattern: String): String {
        val sdf = SimpleDateFormat(pattern, Locale.US)
        sdf.timeZone = TimeZone.getTimeZone("UTC")
        return sdf.format(date)
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256").digest(bytes).joinToString("") { "%02x".format(it) }

    private fun hmacSha256(key: ByteArray, data: String): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        return mac.doFinal(data.toByteArray(StandardCharsets.UTF_8))
    }

    private fun hmacSha256Hex(key: ByteArray, data: String): String =
        hmacSha256(key, data).joinToString("") { "%02x".format(it) }

    private fun deriveSigV4SigningKey(secret: String, dateStamp: String, region: String, service: String): ByteArray {
        val kDate = hmacSha256("AWS4$secret".toByteArray(StandardCharsets.UTF_8), dateStamp)
        val kRegion = hmacSha256(kDate, region)
        val kService = hmacSha256(kRegion, service)
        return hmacSha256(kService, "aws4_request")
    }
}

/**
 * Formats a zero-knowledge encrypted delivery notice.
 * NEVER includes plaintext media, DEK, or unlock passcodes in the same message.
 */
internal fun formatEncryptedNoticeBody(req: DeliveryRequest): String = buildString {
    appendLine("CipherRelay Encrypted Package")
    appendLine("Object ID: ${req.objectId}")
    appendLine("Type: ${req.captureType} | Profile: Level ${req.securityLevel}")
    appendLine("Cipher: XChaCha20-Poly1305 SecretStream")
    appendLine("BLAKE2b-256: ${req.ciphertextHashB64.take(24)}...")
    if (!req.storageUrl.isNullOrBlank()) {
        appendLine("Encrypted Object URL: ${req.storageUrl}")
    } else {
        appendLine("Relay Vault: Open CipherRelay Inbox to decrypt locally.")
    }
    if (req.passcodeRequired) {
        appendLine("Unlock Notice: Independent out-of-band passcode required (never transmitted in this message).")
    }
    if (req.expiresAtMs > 0L) {
        appendLine("Expires (epoch ms): ${req.expiresAtMs}")
    }
}

/** Official Telegram Bot API adapter (`sendMessage`). */
class TelegramBotDeliveryAdapter(
    private val botToken: String,
    private val client: OkHttpClient = SecureHttpClientFactory.createTls13Client()
) : DeliveryAdapter {
    override val channelType = DeliveryChannelType.TELEGRAM
    override val isHighTrustChannel = false
    override fun isConfigured(): Boolean = botToken.isNotBlank()

    override suspend fun deliver(request: DeliveryRequest): DeliveryResult {
        if (!isConfigured()) {
            return DeliveryResult.Failure(channelType, "Telegram Bot token not configured in local keystore", false)
        }
        if (request.targetAddress.isBlank()) {
            return DeliveryResult.Failure(channelType, "Recipient Telegram chat_id missing (recipient must start bot first)", false)
        }
        return try {
            val bodyJson = JSONObject().apply {
                put("chat_id", request.targetAddress)
                put("text", formatEncryptedNoticeBody(request))
                put("disable_web_page_preview", true)
            }.toString()

            val httpReq = Request.Builder()
                .url("https://api.telegram.org/bot$botToken/sendMessage")
                .post(bodyJson.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(httpReq).execute().use { resp ->
                val respText = resp.body?.string().orEmpty()
                if (resp.isSuccessful) {
                    val msgId = runCatching {
                        JSONObject(respText).getJSONObject("result").getLong("message_id").toString()
                    }.getOrDefault(request.idempotencyKey)
                    DeliveryResult.Success(channelType, "tg:$msgId")
                } else {
                    val retryable = resp.code == 429 || resp.code >= 500
                    val detail = when (resp.code) {
                        403 -> "Telegram 403: Recipient has not started the bot or blocked it."
                        401 -> "Telegram 401: Invalid bot token."
                        else -> "Telegram HTTP ${resp.code}"
                    }
                    DeliveryResult.Failure(channelType, detail, retryable)
                }
            }
        } catch (e: Exception) {
            DeliveryResult.Failure(channelType, "Telegram network error: ${e.message}", true)
        }
    }
}

/** Official WhatsApp Business Cloud API adapter. */
class WhatsAppCloudDeliveryAdapter(
    private val phoneNumberId: String,
    private val accessToken: String,
    private val client: OkHttpClient = SecureHttpClientFactory.createTls13Client()
) : DeliveryAdapter {
    override val channelType = DeliveryChannelType.WHATSAPP
    override val isHighTrustChannel = false
    override fun isConfigured(): Boolean = phoneNumberId.isNotBlank() && accessToken.isNotBlank()

    override suspend fun deliver(request: DeliveryRequest): DeliveryResult {
        if (!isConfigured()) {
            return DeliveryResult.Failure(channelType, "WhatsApp Business Cloud API phoneNumberId/token not configured", false)
        }
        if (request.targetAddress.isBlank()) {
            return DeliveryResult.Failure(channelType, "Recipient WhatsApp E.164 phone number missing", false)
        }
        return try {
            val payload = JSONObject().apply {
                put("messaging_product", "whatsapp")
                put("to", request.targetAddress)
                put("type", "text")
                put("text", JSONObject().apply {
                    put("preview_url", false)
                    put("body", formatEncryptedNoticeBody(request))
                })
            }.toString()

            val httpReq = Request.Builder()
                .url("https://graph.facebook.com/v20.0/$phoneNumberId/messages")
                .header("Authorization", "Bearer $accessToken")
                .post(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(httpReq).execute().use { resp ->
                if (resp.isSuccessful) {
                    DeliveryResult.Success(channelType, "wa:${request.idempotencyKey}")
                } else {
                    val retryable = resp.code == 429 || resp.code >= 500
                    DeliveryResult.Failure(
                        channelType,
                        "WhatsApp Cloud API HTTP ${resp.code} (check recipient opt-in window / template policy)",
                        retryable
                    )
                }
            }
        } catch (e: Exception) {
            DeliveryResult.Failure(channelType, "WhatsApp network error: ${e.message}", true)
        }
    }
}

/** Official Facebook Messenger Platform Send API adapter. */
class MessengerSendDeliveryAdapter(
    private val pageAccessToken: String,
    private val client: OkHttpClient = SecureHttpClientFactory.createTls13Client()
) : DeliveryAdapter {
    override val channelType = DeliveryChannelType.MESSENGER
    override val isHighTrustChannel = false
    override fun isConfigured(): Boolean = pageAccessToken.isNotBlank()

    override suspend fun deliver(request: DeliveryRequest): DeliveryResult {
        if (!isConfigured()) {
            return DeliveryResult.Failure(channelType, "Messenger Page Access Token not configured", false)
        }
        if (request.targetAddress.isBlank()) {
            return DeliveryResult.Failure(channelType, "Recipient Messenger PSID missing", false)
        }
        return try {
            val payload = JSONObject().apply {
                put("recipient", JSONObject().put("id", request.targetAddress))
                put("messaging_type", "UPDATE")
                put("message", JSONObject().put("text", formatEncryptedNoticeBody(request)))
            }.toString()

            val httpReq = Request.Builder()
                .url("https://graph.facebook.com/v20.0/me/messages")
                .header("Authorization", "Bearer $pageAccessToken")
                .post(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(httpReq).execute().use { resp ->
                if (resp.isSuccessful) {
                    DeliveryResult.Success(channelType, "fb:${request.idempotencyKey}")
                } else {
                    val retryable = resp.code == 429 || resp.code >= 500
                    DeliveryResult.Failure(channelType, "Messenger Send API HTTP ${resp.code}", retryable)
                }
            }
        } catch (e: Exception) {
            DeliveryResult.Failure(channelType, "Messenger network error: ${e.message}", true)
        }
    }
}

/** Official Matrix Client-Server API adapter using native idempotent txnId PUT. */
class MatrixDeliveryAdapter(
    private val homeserverUrl: String,
    private val accessToken: String,
    private val client: OkHttpClient = SecureHttpClientFactory.createTls13Client()
) : DeliveryAdapter {
    override val channelType = DeliveryChannelType.MATRIX
    override val isHighTrustChannel = true
    override fun isConfigured(): Boolean =
        homeserverUrl.startsWith("https://") && accessToken.isNotBlank()

    override suspend fun deliver(request: DeliveryRequest): DeliveryResult {
        if (!isConfigured()) {
            return DeliveryResult.Failure(channelType, "Matrix homeserver URL or access token not configured", false)
        }
        if (request.targetAddress.isBlank()) {
            return DeliveryResult.Failure(channelType, "Recipient Matrix room ID missing", false)
        }
        return try {
            val cleanHome = homeserverUrl.trimEnd('/')
            val encodedRoom = java.net.URLEncoder.encode(request.targetAddress, "UTF-8")
            val txnId = request.idempotencyKey
            val payload = JSONObject().apply {
                put("msgtype", "m.notice")
                put("body", formatEncryptedNoticeBody(request))
            }.toString()

            val httpReq = Request.Builder()
                .url("$cleanHome/_matrix/client/v3/rooms/$encodedRoom/send/m.room.message/$txnId")
                .header("Authorization", "Bearer $accessToken")
                .put(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(httpReq).execute().use { resp ->
                val respBody = resp.body?.string().orEmpty()
                if (resp.isSuccessful) {
                    val eventId = runCatching { JSONObject(respBody).getString("event_id") }
                        .getOrDefault(txnId)
                    DeliveryResult.Success(channelType, "matrix:$eventId")
                } else {
                    val retryable = resp.code == 429 || resp.code >= 500
                    DeliveryResult.Failure(channelType, "Matrix HTTP ${resp.code}", retryable)
                }
            }
        } catch (e: Exception) {
            DeliveryResult.Failure(channelType, "Matrix network error: ${e.message}", true)
        }
    }
}

/** Official Gmail API adapter (`gmail.send` scope OAuth Bearer token). */
class GmailApiDeliveryAdapter(
    private val oauthAccessToken: String,
    private val senderEmail: String,
    private val client: OkHttpClient = SecureHttpClientFactory.createTls13Client()
) : DeliveryAdapter {
    override val channelType = DeliveryChannelType.GMAIL
    override val isHighTrustChannel = false
    override fun isConfigured(): Boolean = oauthAccessToken.isNotBlank()

    override suspend fun deliver(request: DeliveryRequest): DeliveryResult {
        if (!isConfigured()) {
            return DeliveryResult.Failure(channelType, "Gmail OAuth token (gmail.send scope) not configured", false)
        }
        if (request.targetAddress.isBlank()) {
            return DeliveryResult.Failure(channelType, "Recipient email address missing", false)
        }
        return try {
            val mime = buildString {
                if (senderEmail.isNotBlank()) appendLine("From: $senderEmail")
                appendLine("To: ${request.targetAddress}")
                appendLine("Subject: CipherRelay Encrypted Package [${request.objectId.take(12)}]")
                appendLine("Content-Type: text/plain; charset=UTF-8")
                appendLine()
                append(formatEncryptedNoticeBody(request))
            }
            val rawB64Url = Base64.encodeToString(
                mime.toByteArray(StandardCharsets.UTF_8),
                Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
            )
            val payload = JSONObject().put("raw", rawB64Url).toString()

            val httpReq = Request.Builder()
                .url("https://gmail.googleapis.com/gmail/v1/users/me/messages/send")
                .header("Authorization", "Bearer $oauthAccessToken")
                .post(payload.toRequestBody("application/json".toMediaType()))
                .build()

            client.newCall(httpReq).execute().use { resp ->
                if (resp.isSuccessful) {
                    DeliveryResult.Success(channelType, "gmail:${request.idempotencyKey}")
                } else {
                    val retryable = resp.code == 429 || resp.code >= 500
                    DeliveryResult.Failure(channelType, "Gmail API HTTP ${resp.code}", retryable)
                }
            }
        } catch (e: Exception) {
            DeliveryResult.Failure(channelType, "Gmail network error: ${e.message}", true)
        }
    }
}

/**
 * Modular Routing Engine implementing Primary, Fallback, and Multi-Channel policies,
 * idempotent duplicate-delivery prevention, and Level 8-10 insecure-fallback blocking.
 */
data class RoutingExecutionSummary(
    val newlyDeliveredChannels: List<DeliveryChannelType>,
    val failures: List<DeliveryResult.Failure>,
    val hasRetryableFailure: Boolean
)

class DeliveryRouterEngine(private val adapters: Map<DeliveryChannelType, DeliveryAdapter>) {
    suspend fun route(
        preferredChannels: List<DeliveryChannelType>,
        alreadyDelivered: Set<DeliveryChannelType>,
        policy: RoutingPolicy,
        forbidInsecureFallback: Boolean,
        requestBuilder: (DeliveryChannelType) -> DeliveryRequest
    ): RoutingExecutionSummary {
        val candidates = preferredChannels.distinct().filter { ch ->
            ch !in alreadyDelivered && (!forbidInsecureFallback || (adapters[ch]?.isHighTrustChannel != false))
        }
        val delivered = mutableListOf<DeliveryChannelType>()
        val failures = mutableListOf<DeliveryResult.Failure>()

        for ((index, channel) in candidates.withIndex()) {
            val adapter = adapters[channel]
            if (adapter == null) {
                failures += DeliveryResult.Failure(channel, "No adapter registered for ${channel.displayName}", false)
                if (policy == RoutingPolicy.PRIMARY) break
                continue
            }
            if (!adapter.isConfigured()) {
                failures += DeliveryResult.Failure(channel, "${channel.displayName} not configured", false)
                if (policy == RoutingPolicy.PRIMARY) break
                continue
            }
            when (val result = adapter.deliver(requestBuilder(channel))) {
                is DeliveryResult.Success -> {
                    delivered += channel
                    if (policy == RoutingPolicy.PRIMARY || policy == RoutingPolicy.FALLBACK) {
                        break
                    }
                }
                is DeliveryResult.Failure -> {
                    failures += result
                    if (policy == RoutingPolicy.PRIMARY && index == 0) {
                        break
                    }
                }
            }
        }

        return RoutingExecutionSummary(
            newlyDeliveredChannels = delivered,
            failures = failures,
            hasRetryableFailure = failures.any { it.retryable }
        )
    }
}
