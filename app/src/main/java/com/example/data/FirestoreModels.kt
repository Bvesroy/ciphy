package com.example.data

import androidx.annotation.Keep
import com.google.firebase.Timestamp
import com.google.firebase.firestore.DocumentId
import com.google.firebase.firestore.IgnoreExtraProperties
import com.google.firebase.firestore.ServerTimestamp

@Keep
@IgnoreExtraProperties
data class PublicIdentityDoc(
    @DocumentId val id: String = "",
    val userId: String = "",
    val displayHandle: String = "",
    val publicEncKeyB64: String = "",
    val publicSignKeyB64: String = "",
    val fingerprint: String = "",
    val activeDeviceId: String = "",
    val keyVersion: Long = 1L,
    val pairingSaltB64: String? = null,
    val pairingVerifierB64: String? = null,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class EnrolledDeviceDoc(
    @DocumentId val id: String = "",
    val userId: String = "",
    val deviceName: String = "",
    val publicEncKeyB64: String = "",
    val publicSignKeyB64: String = "",
    val fingerprint: String = "",
    val hardwareBacked: Boolean = false,
    val status: String = "ACTIVE",
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class RecipientProfileDoc(
    @DocumentId val id: String = "",
    val userId: String = "",
    val displayName: String = "",
    val recipientUid: String? = null,
    val publicEncKeyB64: String = "",
    val publicSignKeyB64: String = "",
    val verifiedFingerprint: String = "",
    val trustStatus: String = "UNVERIFIED",
    val preferredChannels: List<String> = listOf("RELAY_VAULT"),
    val channelPolicy: String = "FALLBACK",
    val channelTargetsJson: String = "{}",
    val groupName: String? = null,
    val defaultRecipient: Boolean = false,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class ChannelConfigDoc(
    @DocumentId val id: String = "",
    val userId: String = "",
    val channelType: String = "RELAY_VAULT",
    val enabled: Boolean = true,
    val priority: Long = 1L,
    val endpointUrl: String? = null,
    val bucketName: String? = null,
    val region: String? = null,
    val senderAddress: String? = null,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class SecurityConfigDoc(
    @DocumentId val id: String = "",
    val userId: String = "",
    val securityLevel: Long = 2L,
    val stripExif: Boolean = true,
    val expiryHours: Long = 24L,
    val singleUseToken: Boolean = false,
    val requireVerifiedKeys: Boolean = false,
    val requirePasscode: Boolean = false,
    val requireBiometric: Boolean = false,
    val ephemeralLocalCleanup: Boolean = false,
    val forbidInsecureFallback: Boolean = false,
    val contextPolicyEnabled: Boolean = false,
    val trustedWifiSsid: String? = null,
    val allowedRegion: String? = null,
    val timeWindowStartHour: Long = 0L,
    val timeWindowEndHour: Long = 23L,
    val geofenceEnabled: Boolean = false,
    val geofenceLat: Double = 0.0,
    val geofenceLng: Double = 0.0,
    val geofenceRadiusMeters: Long = 1000L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class EncryptedPackageDoc(
    @DocumentId val id: String = "",
    val senderId: String = "",
    val recipientUids: List<String> = emptyList(),
    val objectId: String = "",
    val captureType: String = "PHOTO",
    val securityLevel: Long = 2L,
    val cipherSuite: String = "XCHACHA20_POLY1305_SECRETSTREAM",
    val ciphertextHashB64: String = "",
    val ciphertextSizeBytes: Long = 0L,
    val storageMode: String = "FIRESTORE_INLINE",
    val storageUrl: String? = null,
    val ciphertextInlineB64: String? = null,
    val chunkCount: Long? = null,
    val manifestJson: String = "",
    val signatureB64: String = "",
    val envelopesJson: String = "",
    val passcodeRequired: Boolean = false,
    val deliveryStatus: String = "STORED",
    val deliveredChannels: List<String> = emptyList(),
    val expiresAtMs: Long = 0L,
    val singleUse: Boolean = false,
    val consumedCount: Long = 0L,
    @ServerTimestamp val createdAt: Timestamp? = null,
    @ServerTimestamp val updatedAt: Timestamp? = null
)

@Keep
@IgnoreExtraProperties
data class PackageChunkDoc(
    @DocumentId val id: String = "",
    val senderId: String = "",
    val recipientUids: List<String> = emptyList(),
    val chunkIndex: Long = 0L,
    val dataB64: String = "",
    @ServerTimestamp val createdAt: Timestamp? = null
)
