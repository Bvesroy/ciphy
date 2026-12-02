package com.example.data

import android.content.Context
import com.example.R
import com.example.crypto.SecurityProfileCatalog
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.DocumentSnapshot
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import com.google.firebase.firestore.FirebaseFirestoreException
import com.google.firebase.firestore.snapshots
import android.util.Base64
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.emitAll
import kotlinx.coroutines.flow.flow
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.sync.Semaphore
import kotlinx.coroutines.sync.withPermit
import kotlinx.coroutines.tasks.await
import java.io.ByteArrayOutputStream
import java.util.UUID

/**
 * Zero-knowledge Firestore repository managing public identities, enrolled devices,
 * recipient profiles, non-secret channel routing configs, security profiles (1-10),
 * and encrypted relay packages.
 *
 * Always initialized with the provisioned custom database ID (R.string.firestore_database_id).
 */
class CipherRelayFirestoreRepository(
    private val db: FirebaseFirestore,
    private val auth: FirebaseAuth = Firebase.auth
) {
    constructor(context: Context) : this(
        FirebaseFirestore.getInstance(
            context.applicationContext.getString(R.string.firestore_database_id)
        )
    )

    private fun requireUserId(): String {
        return auth.currentUser?.uid?.takeIf { it.isNotBlank() }
            ?: throw IllegalStateException("User must be signed in with Google before accessing Firestore.")
    }

    // --- 1. Public Identity Directory ---

    fun observeMyIdentity(userId: String): Flow<PublicIdentityDoc?> = flow {
        val path = "identities/$userId"
        emitAll(
            db.collection("identities").document(userId)
                .snapshots()
                .map { snap ->
                    if (snap.exists()) {
                        snap.toObject(PublicIdentityDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                    } else null
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.GET, path, userId)
                    throw error
                }
        )
    }

    suspend fun lookupPublicIdentity(targetUid: String): Result<PublicIdentityDoc?> {
        val cleanUid = targetUid.trim()
        val path = "identities/$cleanUid"
        return try {
            requireUserId()
            require(cleanUid.matches(ID_REGEX)) { "Invalid peer UID format" }
            val snap = db.collection("identities").document(cleanUid).get().await()
            val doc = if (snap.exists()) {
                snap.toObject(PublicIdentityDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
            } else null
            Result.success(doc)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.GET, path)
            Result.failure(e)
        }
    }

    suspend fun publishOrUpdateIdentity(
        displayHandle: String,
        publicEncKeyB64: String,
        publicSignKeyB64: String,
        fingerprint: String,
        activeDeviceId: String,
        keyVersion: Long,
        pairingSaltB64: String? = null,
        pairingVerifierB64: String? = null
    ): Result<Unit> {
        var path = "identities"
        return try {
            val uid = requireUserId()
            path = "identities/$uid"
            val docRef = db.collection("identities").document(uid)
            val existing = docRef.get().await()
            val safeHandle = displayHandle.trim().take(64).ifBlank { "relay.${uid.take(6)}" }
                .let { if (it.length < 2) "r.$it" else it }

            if (!existing.exists()) {
                val payload = mutableMapOf<String, Any?>(
                    "userId" to uid,
                    "displayHandle" to safeHandle,
                    "publicEncKeyB64" to publicEncKeyB64,
                    "publicSignKeyB64" to publicSignKeyB64,
                    "fingerprint" to fingerprint,
                    "activeDeviceId" to activeDeviceId,
                    "keyVersion" to keyVersion.coerceAtLeast(1L),
                    "pairingSaltB64" to pairingSaltB64?.takeIf { it.isNotBlank() },
                    "pairingVerifierB64" to pairingVerifierB64?.takeIf { it.isNotBlank() },
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                @Suppress("UNCHECKED_CAST")
                docRef.set(payload.filterValues { it != null } as Map<String, Any>).await()
            } else {
                val prevVer = existing.getLong("keyVersion") ?: 1L
                val safeVer = keyVersion.coerceAtLeast(prevVer)
                val updates = mutableMapOf<String, Any?>(
                    "displayHandle" to safeHandle,
                    "publicEncKeyB64" to publicEncKeyB64,
                    "publicSignKeyB64" to publicSignKeyB64,
                    "fingerprint" to fingerprint,
                    "activeDeviceId" to activeDeviceId,
                    "keyVersion" to safeVer,
                    "pairingSaltB64" to pairingSaltB64?.takeIf { it.isNotBlank() },
                    "pairingVerifierB64" to pairingVerifierB64?.takeIf { it.isNotBlank() },
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                @Suppress("UNCHECKED_CAST")
                docRef.update(updates.filterValues { it != null } as Map<String, Any>).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    // --- 2. Enrolled Devices ---

    fun observeDevices(userId: String): Flow<List<EnrolledDeviceDoc>> = flow {
        val path = "users/$userId/devices"
        emitAll(
            db.collection("users").document(userId).collection("devices")
                .snapshots()
                .map { snap ->
                    snap.toObjects(EnrolledDeviceDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.createdAt?.seconds ?: 0L }
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.LIST, path, userId)
                    throw error
                }
        )
    }

    suspend fun enrollDevice(
        deviceId: String,
        deviceName: String,
        publicEncKeyB64: String,
        publicSignKeyB64: String,
        fingerprint: String,
        hardwareBacked: Boolean
    ): Result<Unit> {
        var path = "devices"
        return try {
            val uid = requireUserId()
            val safeDevId = sanitizeId(deviceId)
            path = "users/$uid/devices/$safeDevId"
            val docRef = db.collection("users").document(uid).collection("devices").document(safeDevId)
            val existing = docRef.get().await()
            if (!existing.exists()) {
                val payload = mapOf(
                    "userId" to uid,
                    "deviceName" to deviceName.trim().take(80).ifBlank { "Android Device" },
                    "publicEncKeyB64" to publicEncKeyB64,
                    "publicSignKeyB64" to publicSignKeyB64,
                    "fingerprint" to fingerprint,
                    "hardwareBacked" to hardwareBacked,
                    "status" to "ACTIVE",
                    "createdAt" to FieldValue.serverTimestamp(),
                    "updatedAt" to FieldValue.serverTimestamp()
                )
                docRef.set(payload).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, path)
            Result.failure(e)
        }
    }

    suspend fun revokeDevice(deviceId: String): Result<Unit> {
        var path = "devices"
        return try {
            val uid = requireUserId()
            path = "users/$uid/devices/$deviceId"
            db.collection("users").document(uid).collection("devices").document(deviceId)
                .update(
                    mapOf(
                        "status" to "REVOKED",
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    // --- 3. Recipient Profiles ---

    fun observeRecipients(userId: String): Flow<List<RecipientProfileDoc>> = flow {
        val path = "users/$userId/recipients"
        emitAll(
            db.collection("users").document(userId).collection("recipients")
                .snapshots()
                .map { snap ->
                    snap.toObjects(RecipientProfileDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedWith(
                            compareByDescending<RecipientProfileDoc> { it.defaultRecipient }
                                .thenBy { it.displayName.lowercase() }
                        )
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.LIST, path, userId)
                    throw error
                }
        )
    }

    suspend fun saveRecipient(
        existingId: String?,
        displayName: String,
        recipientUid: String?,
        publicEncKeyB64: String,
        publicSignKeyB64: String,
        verifiedFingerprint: String,
        trustStatus: String,
        preferredChannels: List<String>,
        channelPolicy: String,
        channelTargetsJson: String,
        groupName: String?,
        defaultRecipient: Boolean
    ): Result<String> {
        var path = "recipients"
        return try {
            val uid = requireUserId()
            val docId = existingId?.takeIf { it.isNotBlank() } ?: "rec_${UUID.randomUUID().toString().replace("-", "").take(12)}"
            path = "users/$uid/recipients/$docId"
            val docRef = db.collection("users").document(uid).collection("recipients").document(docId)
            val cleanChannels = preferredChannels.take(8).ifEmpty { listOf("RELAY_VAULT") }
            val safeTrust = trustStatus.takeIf { it in setOf("UNVERIFIED", "VERIFIED", "KEY_CHANGED", "REVOKED") } ?: "UNVERIFIED"
            val safePolicy = channelPolicy.takeIf { it in setOf("PRIMARY", "FALLBACK", "MULTI_CHANNEL") } ?: "FALLBACK"

            val commonFields = mutableMapOf<String, Any?>(
                "displayName" to displayName.trim().take(80).ifBlank { "Recipient" },
                "recipientUid" to recipientUid?.trim()?.takeIf { it.isNotBlank() }?.take(128),
                "publicEncKeyB64" to publicEncKeyB64.trim(),
                "publicSignKeyB64" to publicSignKeyB64.trim(),
                "verifiedFingerprint" to verifiedFingerprint.trim().take(128),
                "trustStatus" to safeTrust,
                "preferredChannels" to cleanChannels,
                "channelPolicy" to safePolicy,
                "channelTargetsJson" to channelTargetsJson.take(2048).ifBlank { "{}" },
                "groupName" to groupName?.trim()?.takeIf { it.isNotBlank() }?.take(64),
                "defaultRecipient" to defaultRecipient,
                "updatedAt" to FieldValue.serverTimestamp()
            )

            val snap = docRef.get().await()
            if (!snap.exists()) {
                commonFields["userId"] = uid
                commonFields["createdAt"] = FieldValue.serverTimestamp()
                @Suppress("UNCHECKED_CAST")
                val createPayload = commonFields.filterValues { it != null } as Map<String, Any>
                docRef.set(createPayload).await()
            } else {
                @Suppress("UNCHECKED_CAST")
                val updatePayload = commonFields.filterValues { it != null } as Map<String, Any>
                docRef.update(updatePayload).await()
            }
            Result.success(docId)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    suspend fun updateRecipientTrust(recipientId: String, trustStatus: String): Result<Unit> {
        var path = "recipients"
        return try {
            val uid = requireUserId()
            path = "users/$uid/recipients/$recipientId"
            db.collection("users").document(uid).collection("recipients").document(recipientId)
                .update(
                    mapOf(
                        "trustStatus" to trustStatus,
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun deleteRecipient(recipientId: String): Result<Unit> {
        var path = "recipients"
        return try {
            val uid = requireUserId()
            path = "users/$uid/recipients/$recipientId"
            db.collection("users").document(uid).collection("recipients").document(recipientId)
                .delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    // --- 4. Channel Configs ---

    fun observeChannelConfigs(userId: String): Flow<List<ChannelConfigDoc>> = flow {
        val path = "users/$userId/channelConfigs"
        emitAll(
            db.collection("users").document(userId).collection("channelConfigs")
                .snapshots()
                .map { snap ->
                    snap.toObjects(ChannelConfigDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedBy { it.priority }
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.LIST, path, userId)
                    throw error
                }
        )
    }

    suspend fun saveChannelConfig(
        channelType: String,
        enabled: Boolean,
        priority: Int,
        endpointUrl: String? = null,
        bucketName: String? = null,
        region: String? = null,
        senderAddress: String? = null
    ): Result<Unit> {
        var path = "channelConfigs"
        return try {
            val uid = requireUserId()
            val docId = "ch_${channelType.lowercase()}"
            path = "users/$uid/channelConfigs/$docId"
            val docRef = db.collection("users").document(uid).collection("channelConfigs").document(docId)
            val snap = docRef.get().await()
            val fields = mutableMapOf<String, Any?>(
                "enabled" to enabled,
                "priority" to priority.coerceIn(0, 100).toLong(),
                "endpointUrl" to endpointUrl?.trim()?.takeIf { it.isNotBlank() }?.take(512),
                "bucketName" to bucketName?.trim()?.takeIf { it.isNotBlank() }?.take(128),
                "region" to region?.trim()?.takeIf { it.isNotBlank() }?.take(64),
                "senderAddress" to senderAddress?.trim()?.takeIf { it.isNotBlank() }?.take(256),
                "updatedAt" to FieldValue.serverTimestamp()
            )
            if (!snap.exists()) {
                fields["userId"] = uid
                fields["channelType"] = channelType
                fields["createdAt"] = FieldValue.serverTimestamp()
                @Suppress("UNCHECKED_CAST")
                docRef.set(fields.filterValues { it != null } as Map<String, Any>).await()
            } else {
                @Suppress("UNCHECKED_CAST")
                docRef.update(fields.filterValues { it != null } as Map<String, Any>).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    // --- 5. Security Config (Profiles 1-10 + Environmental Context Policy) ---

    fun observeSecurityConfig(userId: String): Flow<SecurityConfigDoc> = flow {
        val path = "users/$userId/securityConfig/active"
        emitAll(
            db.collection("users").document(userId).collection("securityConfig").document("active")
                .snapshots()
                .map { snap ->
                    if (snap.exists()) {
                        snap.toObject(SecurityConfigDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                            ?: defaultSecurityConfig(userId)
                    } else {
                        defaultSecurityConfig(userId)
                    }
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.GET, path, userId)
                    throw error
                }
        )
    }

    suspend fun saveSecurityConfig(config: SecurityConfigDoc): Result<Unit> {
        var path = "securityConfig"
        return try {
            val uid = requireUserId()
            path = "users/$uid/securityConfig/active"
            val docRef = db.collection("users").document(uid).collection("securityConfig").document("active")
            val snap = docRef.get().await()
            val fields = mutableMapOf<String, Any?>(
                "securityLevel" to config.securityLevel.coerceIn(1L, 10L),
                "stripExif" to config.stripExif,
                "expiryHours" to config.expiryHours.coerceIn(0L, 8760L),
                "singleUseToken" to config.singleUseToken,
                "requireVerifiedKeys" to config.requireVerifiedKeys,
                "requirePasscode" to config.requirePasscode,
                "requireBiometric" to config.requireBiometric,
                "ephemeralLocalCleanup" to config.ephemeralLocalCleanup,
                "forbidInsecureFallback" to config.forbidInsecureFallback,
                "contextPolicyEnabled" to config.contextPolicyEnabled,
                "trustedWifiSsid" to config.trustedWifiSsid?.trim()?.takeIf { it.isNotBlank() }?.take(128),
                "allowedRegion" to config.allowedRegion?.trim()?.takeIf { it.isNotBlank() }?.take(64),
                "timeWindowStartHour" to config.timeWindowStartHour.coerceIn(0L, 23L),
                "timeWindowEndHour" to config.timeWindowEndHour.coerceIn(0L, 23L),
                "geofenceEnabled" to config.geofenceEnabled,
                "geofenceLat" to config.geofenceLat.coerceIn(-90.0, 90.0),
                "geofenceLng" to config.geofenceLng.coerceIn(-180.0, 180.0),
                "geofenceRadiusMeters" to config.geofenceRadiusMeters.coerceIn(0L, 500000L),
                "updatedAt" to FieldValue.serverTimestamp()
            )
            if (!snap.exists()) {
                fields["userId"] = uid
                fields["createdAt"] = FieldValue.serverTimestamp()
                @Suppress("UNCHECKED_CAST")
                docRef.set(fields.filterValues { it != null } as Map<String, Any>).await()
            } else {
                @Suppress("UNCHECKED_CAST")
                docRef.update(fields.filterValues { it != null } as Map<String, Any>).await()
            }
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.WRITE, path)
            Result.failure(e)
        }
    }

    // --- 6. Zero-Knowledge Encrypted Relay Packages ---

    fun observeSentPackages(userId: String): Flow<List<EncryptedPackageDoc>> = flow {
        val path = "packages"
        emitAll(
            db.collection("packages")
                .whereEqualTo("senderId", userId)
                .snapshots()
                .map { snap ->
                    snap.toObjects(EncryptedPackageDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.createdAt?.seconds ?: 0L }
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.LIST, path, userId)
                    throw error
                }
        )
    }

    fun observeInboxPackages(userId: String): Flow<List<EncryptedPackageDoc>> = flow {
        val path = "packages"
        emitAll(
            db.collection("packages")
                .whereArrayContains("recipientUids", userId)
                .snapshots()
                .map { snap ->
                    snap.toObjects(EncryptedPackageDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                        .sortedByDescending { it.createdAt?.seconds ?: 0L }
                }
                .catch { error ->
                    logStreamErrorIfAuthenticated(error, OperationType.LIST, path, userId)
                    throw error
                }
        )
    }

    suspend fun uploadEncryptedPackage(
        packageId: String,
        recipientUids: List<String>,
        objectId: String,
        captureType: String,
        securityLevel: Int,
        cipherSuite: String,
        ciphertextHashB64: String,
        ciphertextSizeBytes: Long,
        storageMode: String,
        storageUrl: String?,
        ciphertextInlineB64: String?,
        chunkCount: Int? = null,
        manifestJson: String,
        signatureB64: String,
        envelopesJson: String,
        passcodeRequired: Boolean,
        deliveryStatus: String,
        deliveredChannels: List<String>,
        expiresAtMs: Long,
        singleUse: Boolean
    ): Result<Unit> {
        var path = "packages/$packageId"
        return try {
            val uid = requireUserId()
            val safeId = sanitizeId(packageId)
            path = "packages/$safeId"
            val docRef = db.collection("packages").document(safeId)
            val allRecipientUids = (listOf(uid) + recipientUids).distinct().take(20)
            val payload = mutableMapOf<String, Any?>(
                "senderId" to uid,
                "recipientUids" to allRecipientUids,
                "objectId" to objectId,
                "captureType" to captureType,
                "securityLevel" to securityLevel.coerceIn(1, 10).toLong(),
                "cipherSuite" to cipherSuite,
                "ciphertextHashB64" to ciphertextHashB64,
                "ciphertextSizeBytes" to ciphertextSizeBytes.coerceAtLeast(0L),
                "storageMode" to storageMode,
                "storageUrl" to storageUrl?.takeIf { it.isNotBlank() }?.take(1024),
                "ciphertextInlineB64" to ciphertextInlineB64?.takeIf { it.length <= 740000 },
                "chunkCount" to chunkCount?.coerceIn(0, 100)?.toLong(),
                "manifestJson" to manifestJson,
                "signatureB64" to signatureB64,
                "envelopesJson" to envelopesJson,
                "passcodeRequired" to passcodeRequired,
                "deliveryStatus" to deliveryStatus,
                "deliveredChannels" to deliveredChannels.take(8),
                "expiresAtMs" to expiresAtMs.coerceAtLeast(0L),
                "singleUse" to singleUse,
                "consumedCount" to 0L,
                "createdAt" to FieldValue.serverTimestamp(),
                "updatedAt" to FieldValue.serverTimestamp()
            )
            @Suppress("UNCHECKED_CAST")
            docRef.set(payload.filterValues { it != null } as Map<String, Any>).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, path)
            Result.failure(e)
        }
    }

    /**
     * Streams large ciphertext payloads across parallel HTTP/2 gRPC writes (up to 4 concurrent
     * 450 KiB encrypted chunks) into `packages/{packageId}/chunks/c_{index}`.
     */
    suspend fun uploadCiphertextChunksParallel(
        packageId: String,
        recipientUids: List<String>,
        ciphertext: ByteArray
    ): Result<Int> {
        val safeId = sanitizeId(packageId)
        val path = "packages/$safeId/chunks"
        return try {
            val uid = requireUserId()
            val allRecipientUids = (listOf(uid) + recipientUids).distinct().take(20)
            val totalChunks = ((ciphertext.size + CHUNK_RAW_BYTES - 1) / CHUNK_RAW_BYTES).coerceAtLeast(1)
            require(totalChunks <= 100) { "Payload exceeds 45 MB chunked relay limit; configure S3-compatible storage for larger files." }

            val semaphore = Semaphore(4)
            coroutineScope {
                (0 until totalChunks).map { index ->
                    async {
                        semaphore.withPermit {
                            val start = index * CHUNK_RAW_BYTES
                            val end = minOf(start + CHUNK_RAW_BYTES, ciphertext.size)
                            val slice = ciphertext.copyOfRange(start, end)
                            val chunkDocId = "c_%03d".format(index)
                            val payload = mapOf(
                                "senderId" to uid,
                                "recipientUids" to allRecipientUids,
                                "chunkIndex" to index.toLong(),
                                "dataB64" to Base64.encodeToString(slice, Base64.NO_WRAP),
                                "createdAt" to FieldValue.serverTimestamp()
                            )
                            db.collection("packages").document(safeId)
                                .collection("chunks").document(chunkDocId)
                                .set(payload)
                                .await()
                        }
                    }
                }.awaitAll()
            }
            Result.success(totalChunks)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.CREATE, path)
            Result.failure(e)
        }
    }

    /**
     * Downloads and reassembles parallel-streamed ciphertext chunks for an authorized recipient.
     */
    suspend fun downloadCiphertextChunks(packageId: String): Result<ByteArray> {
        val safeId = sanitizeId(packageId)
        val path = "packages/$safeId/chunks"
        return try {
            val uid = requireUserId()
            val snap = db.collection("packages").document(safeId)
                .collection("chunks")
                .whereArrayContains("recipientUids", uid)
                .get()
                .await()
            val chunks = snap.toObjects(PackageChunkDoc::class.java, DocumentSnapshot.ServerTimestampBehavior.ESTIMATE)
                .sortedBy { it.chunkIndex }
            if (chunks.isEmpty()) {
                return Result.failure(IllegalStateException("No ciphertext chunks found for package $safeId"))
            }
            val out = ByteArrayOutputStream(chunks.size * CHUNK_RAW_BYTES)
            for (chunk in chunks) {
                out.write(Base64.decode(chunk.dataB64, Base64.DEFAULT))
            }
            Result.success(out.toByteArray())
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.LIST, path)
            Result.failure(e)
        }
    }

    suspend fun updatePackageDeliveryState(
        packageId: String,
        deliveryStatus: String,
        deliveredChannels: List<String>,
        storageMode: String? = null,
        storageUrl: String? = null
    ): Result<Unit> {
        val safeId = sanitizeId(packageId)
        val path = "packages/$safeId"
        return try {
            requireUserId()
            val updates = mutableMapOf<String, Any?>(
                "deliveryStatus" to deliveryStatus,
                "deliveredChannels" to deliveredChannels.take(8),
                "storageMode" to storageMode,
                "storageUrl" to storageUrl?.takeIf { it.isNotBlank() }?.take(1024),
                "updatedAt" to FieldValue.serverTimestamp()
            )
            @Suppress("UNCHECKED_CAST")
            db.collection("packages").document(safeId)
                .update(updates.filterValues { it != null } as Map<String, Any>).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun recordRecipientConsume(packageId: String, currentConsumedCount: Long): Result<Unit> {
        val safeId = sanitizeId(packageId)
        val path = "packages/$safeId"
        return try {
            requireUserId()
            db.collection("packages").document(safeId)
                .update(
                    mapOf(
                        "consumedCount" to (currentConsumedCount + 1L),
                        "updatedAt" to FieldValue.serverTimestamp()
                    )
                ).await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.UPDATE, path)
            Result.failure(e)
        }
    }

    suspend fun revokePackage(packageId: String): Result<Unit> {
        return updatePackageDeliveryState(
            packageId = packageId,
            deliveryStatus = "REVOKED",
            deliveredChannels = emptyList()
        )
    }

    suspend fun deleteExpiredPackage(packageId: String): Result<Unit> {
        val safeId = sanitizeId(packageId)
        val path = "packages/$safeId"
        return try {
            requireUserId()
            db.collection("packages").document(safeId).delete().await()
            Result.success(Unit)
        } catch (e: CancellationException) {
            throw e
        } catch (e: Exception) {
            handleFirestoreError(e, OperationType.DELETE, path)
            Result.failure(e)
        }
    }

    private fun logStreamErrorIfAuthenticated(
        error: Throwable,
        op: OperationType,
        path: String,
        expectedUid: String
    ) {
        val firestoreError = generateSequence(error) { it.cause }
            .filterIsInstance<FirebaseFirestoreException>()
            .firstOrNull()
        if (firestoreError == null && error is CancellationException) return
        val ex = firestoreError ?: (error as? Exception) ?: return
        if (auth.currentUser?.uid == expectedUid) {
            handleFirestoreError(ex, op, path)
        }
    }

    private fun sanitizeId(raw: String): String {
        val cleaned = raw.replace(Regex("[^a-zA-Z0-9_\\-]"), "_").take(128)
        return cleaned.ifBlank { "id_${UUID.randomUUID().toString().replace("-", "").take(12)}" }
    }

    companion object {
        private val ID_REGEX = Regex("^[a-zA-Z0-9_\\-]{1,128}$")
        const val INLINE_MAX_RAW_BYTES = 500 * 1024 // 500 KiB raw (~667 KiB Base64) -> 1-shot instant gRPC frame
        const val CHUNK_RAW_BYTES = 450 * 1024 // 450 KiB raw (~600 KiB Base64) -> 4-way parallel gRPC chunks

        fun defaultSecurityConfig(userId: String, level: Int = 2): SecurityConfigDoc {
            val spec = SecurityProfileCatalog.get(level)
            return SecurityConfigDoc(
                id = "active",
                userId = userId,
                securityLevel = spec.level.toLong(),
                stripExif = spec.stripExif,
                expiryHours = spec.defaultExpiryHours.toLong(),
                singleUseToken = spec.singleUseDefault,
                requireVerifiedKeys = spec.requireVerifiedKeys,
                requirePasscode = spec.requirePasscode,
                requireBiometric = spec.requireBiometric,
                ephemeralLocalCleanup = spec.ephemeralLocalCleanup,
                forbidInsecureFallback = spec.forbidInsecureFallback,
                contextPolicyEnabled = spec.requireContextPolicy,
                timeWindowStartHour = 0L,
                timeWindowEndHour = 23L,
                geofenceEnabled = false,
                geofenceLat = 0.0,
                geofenceLng = 0.0,
                geofenceRadiusMeters = 1000L
            )
        }
    }
}
