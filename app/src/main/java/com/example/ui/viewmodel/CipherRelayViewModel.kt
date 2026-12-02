package com.example.ui.viewmodel

import android.content.Context
import android.graphics.Bitmap
import android.util.Base64
import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.example.audio.MultimediaEncodingEngine
import com.example.crypto.CipherRelayCryptoEngine
import com.example.crypto.ContextPolicyEvaluator
import com.example.crypto.DecryptedPackageResult
import com.example.crypto.EnvironmentalPolicy
import com.example.crypto.EnvironmentalSnapshot
import com.example.crypto.HardwareKeyVault
import com.example.crypto.LocalVaultState
import com.example.crypto.ObjectManifest
import com.example.crypto.PairingQrCodec
import com.example.crypto.PairingQrPayload
import com.example.crypto.SecurityProfileCatalog
import com.example.data.ChannelConfigDoc
import com.example.data.CipherRelayFirestoreRepository
import com.example.data.EncryptedPackageDoc
import com.example.data.EnrolledDeviceDoc
import com.example.data.IncomingExperienceSettings
import com.example.data.IncomingSettingsStore
import com.example.data.PublicIdentityDoc
import com.example.data.RecipientProfileDoc
import com.example.data.SecurityConfigDoc
import com.example.data.local.OutboxDao
import com.example.data.local.OutboxItemEntity
import com.example.data.local.PipelineState
import com.example.stego.StegoMultiPayloadBundle
import com.example.stego.StegoSecretItem
import com.example.delivery.BrowserDecryptorExporter
import com.example.delivery.CaptureEnqueueOutcome
import com.example.delivery.CapturePipelineCoordinator
import com.example.delivery.DeliveryChannelType
import com.example.delivery.EncryptedDeliveryWorker
import com.example.delivery.InstantTransferEngine
import com.example.delivery.SecureHttpClientFactory
import com.google.firebase.firestore.FirebaseFirestoreException
import okhttp3.Request
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.catch
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

sealed interface UiStreamState<out T> {
    data object Loading : UiStreamState<Nothing>
    data class Success<T>(val data: T) : UiStreamState<T>
    data class Error(val message: String) : UiStreamState<Nothing>
}

sealed interface DecryptionUiState {
    data object Idle : DecryptionUiState
    data object Unlocking : DecryptionUiState
    data class Unlocked(
        val packageId: String,
        val result: DecryptedPackageResult,
        val policyNotice: String = ""
    ) : DecryptionUiState
    data class Failed(val message: String, val failedAttempts: Int, val lockoutUntilMs: Long = 0L) : DecryptionUiState
}

data class StegoSecretViewPayload(
    val items: List<StegoSecretItem>,
    val engineInfo: String,
    val cipherName: String,
    val sha256Hex: String
)

sealed interface InstantPreviewState {
    data object Hidden : InstantPreviewState
    data class Loading(val pkg: EncryptedPackageDoc, val senderLabel: String) : InstantPreviewState
    data class NeedsPasscode(
        val pkg: EncryptedPackageDoc,
        val senderLabel: String,
        val errorMessage: String? = null
    ) : InstantPreviewState
    data class Ready(
        val pkg: EncryptedPackageDoc,
        val senderLabel: String,
        val result: DecryptedPackageResult,
        val stegoSecret: StegoSecretViewPayload? = null,
        val revertedToCoverOnly: Boolean = false,
        val concealmentNotice: String? = null
    ) : InstantPreviewState
    data class Error(
        val pkg: EncryptedPackageDoc,
        val senderLabel: String,
        val message: String
    ) : InstantPreviewState
}

/**
 * Primary MVVM ViewModel scoped to the authenticated userId (`viewModel(key = currentUserId)`).
 * Orchestrates automatic zero-button capture encryption, Room outbox queue, Firestore
 * directory/packages, security profiles 1-10, key rotation/backup, and local recipient decryption.
 */
class CipherRelayViewModel(
    private val appContext: Context,
    private val firestoreRepo: CipherRelayFirestoreRepository?,
    private val outboxDao: OutboxDao,
    private val keyVault: HardwareKeyVault,
    private val captureCoordinator: CapturePipelineCoordinator,
    val currentUserId: String,
    val userDisplayName: String,
    val isCloudAuthenticated: Boolean = true
) : ViewModel() {

    private val _vaultState = MutableStateFlow(keyVault.getOrCreateVaultState(currentUserId))
    val vaultState: StateFlow<LocalVaultState> = _vaultState.asStateFlow()

    private val _myPairingPassword = MutableStateFlow(keyVault.getOrCreatePairingPassword(currentUserId))
    val myPairingPassword: StateFlow<String> = _myPairingPassword.asStateFlow()

    private val instantTransferEngine: InstantTransferEngine? =
        if (isCloudAuthenticated && firestoreRepo != null) {
            InstantTransferEngine(appContext, firestoreRepo, outboxDao, keyVault)
        } else {
            null
        }

    private val _localRecipients = MutableStateFlow(
        listOf(buildLocalSelfRecipient(_vaultState.value, currentUserId))
    )
    private val _localDevices = MutableStateFlow(
        listOf(buildLocalDeviceDoc(_vaultState.value, currentUserId))
    )
    private val _localChannelConfigs = MutableStateFlow<List<ChannelConfigDoc>>(emptyList())
    private val _localSecurityConfig = MutableStateFlow(
        CipherRelayFirestoreRepository.defaultSecurityConfig(currentUserId)
    )

    val recipientsState: StateFlow<UiStreamState<List<RecipientProfileDoc>>> =
        if (isCloudAuthenticated && firestoreRepo != null) {
            firestoreRepo.observeRecipients(currentUserId).toUiStreamState("recipients")
        } else {
            _localRecipients.map<List<RecipientProfileDoc>, UiStreamState<List<RecipientProfileDoc>>> {
                UiStreamState.Success(it)
            }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), UiStreamState.Success(_localRecipients.value))
        }

    val devicesState: StateFlow<UiStreamState<List<EnrolledDeviceDoc>>> =
        if (isCloudAuthenticated && firestoreRepo != null) {
            firestoreRepo.observeDevices(currentUserId).toUiStreamState("devices")
        } else {
            _localDevices.map<List<EnrolledDeviceDoc>, UiStreamState<List<EnrolledDeviceDoc>>> {
                UiStreamState.Success(it)
            }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), UiStreamState.Success(_localDevices.value))
        }

    val channelConfigsState: StateFlow<UiStreamState<List<ChannelConfigDoc>>> =
        if (isCloudAuthenticated && firestoreRepo != null) {
            firestoreRepo.observeChannelConfigs(currentUserId).toUiStreamState("channelConfigs")
        } else {
            _localChannelConfigs.map<List<ChannelConfigDoc>, UiStreamState<List<ChannelConfigDoc>>> {
                UiStreamState.Success(it)
            }.stateIn(viewModelScope, SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS), UiStreamState.Success(emptyList()))
        }

    val securityConfigState: StateFlow<SecurityConfigDoc> =
        if (isCloudAuthenticated && firestoreRepo != null) {
            firestoreRepo.observeSecurityConfig(currentUserId)
                .catch { error ->
                    unwrapAndRethrowIfCancelled(error)
                    Log.w(TAG, "SecurityConfig stream fallback", error)
                    emit(CipherRelayFirestoreRepository.defaultSecurityConfig(currentUserId))
                }
                .stateIn(
                    scope = viewModelScope,
                    started = SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS),
                    initialValue = CipherRelayFirestoreRepository.defaultSecurityConfig(currentUserId)
                )
        } else {
            _localSecurityConfig.asStateFlow()
        }

    val inboxPackagesState: StateFlow<UiStreamState<List<EncryptedPackageDoc>>> =
        if (isCloudAuthenticated && firestoreRepo != null) {
            firestoreRepo.observeInboxPackages(currentUserId).toUiStreamState("inboxPackages")
        } else {
            MutableStateFlow<UiStreamState<List<EncryptedPackageDoc>>>(UiStreamState.Success(emptyList())).asStateFlow()
        }

    val outboxItems: StateFlow<List<OutboxItemEntity>> =
        outboxDao.observeAllForUser(currentUserId)
            .stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS),
                initialValue = emptyList()
            )

    private val _selectedRecipientIds = MutableStateFlow<Set<String>>(emptySet())
    val selectedRecipientIds: StateFlow<Set<String>> = _selectedRecipientIds.asStateFlow()

    private val _selectedGroupName = MutableStateFlow<String?>(null)
    val selectedGroupName: StateFlow<String?> = _selectedGroupName.asStateFlow()

    private val _lastCaptureOutcome = MutableStateFlow<CaptureEnqueueOutcome?>(null)
    val lastCaptureOutcome: StateFlow<CaptureEnqueueOutcome?> = _lastCaptureOutcome.asStateFlow()

    private val _statusBanner = MutableStateFlow<String?>(null)
    val statusBanner: StateFlow<String?> = _statusBanner.asStateFlow()

    private val _decryptionState = MutableStateFlow<DecryptionUiState>(DecryptionUiState.Idle)
    val decryptionState: StateFlow<DecryptionUiState> = _decryptionState.asStateFlow()

    private val _isEncryptingCapture = MutableStateFlow(false)
    val isEncryptingCapture: StateFlow<Boolean> = _isEncryptingCapture.asStateFlow()

    private val incomingSettingsStore = IncomingSettingsStore(appContext)
    val incomingSettings: StateFlow<IncomingExperienceSettings> = incomingSettingsStore.settings

    private val _latestIncomingPackage = MutableStateFlow<EncryptedPackageDoc?>(null)
    val latestIncomingPackage: StateFlow<EncryptedPackageDoc?> = _latestIncomingPackage.asStateFlow()

    private val _queuedIncomingPackages = MutableStateFlow<List<EncryptedPackageDoc>>(emptyList())
    val queuedIncomingPackages: StateFlow<List<EncryptedPackageDoc>> = _queuedIncomingPackages.asStateFlow()

    private val _instantPreviewState = MutableStateFlow<InstantPreviewState>(InstantPreviewState.Hidden)
    val instantPreviewState: StateFlow<InstantPreviewState> = _instantPreviewState.asStateFlow()

    private val seenInboxIds = mutableSetOf<String>()
    private val viewedOneTimeStegoIds = mutableSetOf<String>()
    private var initialInboxLoaded = false

    private val failedAttemptsByPackage = mutableMapOf<String, Int>()
    private val lockoutUntilByPackage = mutableMapOf<String, Long>()

    init {
        bootstrapIdentityAndResumeQueue()
        observeRealTimeIncomingPush()
    }

    fun updateIncomingSettings(transform: (IncomingExperienceSettings) -> IncomingExperienceSettings) {
        incomingSettingsStore.update(transform)
    }

    fun getAllLocalEncPrivateKeys(): List<ByteArray> =
        keyVault.getAllLocalIdentities(currentUserId).map { it.encPrivateKey }

    private fun shouldAutoOpenPackage(
        pkg: EncryptedPackageDoc,
        settings: IncomingExperienceSettings
    ): Boolean {
        if (!settings.autoOpenIncoming || !settings.autoOpenEncrypted) return false
        if (settings.trustedSendersOnly) {
            val recipients = (recipientsState.value as? UiStreamState.Success)?.data.orEmpty()
            val trusted = recipients.any { it.recipientUid == pkg.senderId && it.trustStatus == "VERIFIED" }
            if (!trusted) return false
        }
        val isStegoHint = pkg.manifestJson.contains("stego_carrier", ignoreCase = true)
        if (isStegoHint && !settings.autoOpenStego) return false
        return when (pkg.captureType) {
            "PHOTO" -> settings.autoOpenPhotos || (isStegoHint && settings.autoOpenStego)
            "AUDIO" -> settings.autoOpenAudio
            else -> if (pkg.manifestJson.contains("text/plain", ignoreCase = true)) {
                settings.autoOpenMessages
            } else {
                settings.autoOpenFiles
            }
        }
    }

    private fun observeRealTimeIncomingPush() {
        if (!isCloudAuthenticated) return
        viewModelScope.launch {
            inboxPackagesState.collect { state ->
                if (state is UiStreamState.Success) {
                    val items = state.data
                    if (!initialInboxLoaded) {
                        items.forEach { seenInboxIds.add(it.id.ifBlank { it.objectId }) }
                        initialInboxLoaded = true
                    } else {
                        val newlyArrived = items.filter { pkg ->
                            val key = pkg.id.ifBlank { pkg.objectId }
                            key !in seenInboxIds && pkg.senderId != currentUserId
                        }
                        items.forEach { seenInboxIds.add(it.id.ifBlank { it.objectId }) }
                        if (newlyArrived.isNotEmpty()) {
                            val settings = incomingSettings.value
                            val newest = newlyArrived.first()
                            if (shouldAutoOpenPackage(newest, settings)) {
                                if (_instantPreviewState.value is InstantPreviewState.Hidden) {
                                    openInstantPackagePreview(newest)
                                    if (settings.groupMultipleIncoming && newlyArrived.size > 1) {
                                        _queuedIncomingPackages.value =
                                            _queuedIncomingPackages.value + newlyArrived.drop(1)
                                    }
                                } else if (settings.groupMultipleIncoming) {
                                    _queuedIncomingPackages.value =
                                        _queuedIncomingPackages.value + newlyArrived
                                } else {
                                    openInstantPackagePreview(newest)
                                }
                            } else if (!settings.autoOpenIncoming) {
                                _latestIncomingPackage.value = newest
                            }
                        }
                    }
                }
            }
        }
    }

    fun openNextQueuedIncoming() {
        val currentQueue = _queuedIncomingPackages.value
        val next = currentQueue.firstOrNull() ?: return
        _queuedIncomingPackages.value = currentQueue.drop(1)
        openInstantPackagePreview(next)
    }

    fun dismissIncomingPackageBanner() {
        _latestIncomingPackage.value = null
    }

    fun resolveSenderDisplayName(senderId: String): String {
        val allRecipients = (recipientsState.value as? UiStreamState.Success)?.data.orEmpty()
        val match = allRecipients.firstOrNull { it.recipientUid == senderId }
        return match?.displayName?.takeIf { it.isNotBlank() } ?: "Peer ${senderId.take(6)}"
    }

    /**
     * Opens a live incoming package directly into the button-less instant preview overlay
     * without navigating to the Inbox screen. Decrypts ciphertext locally on Dispatchers.IO.
     */
    fun openInstantPackagePreview(pkg: EncryptedPackageDoc, passcode: String? = null) {
        _latestIncomingPackage.value = null
        val senderLabel = resolveSenderDisplayName(pkg.senderId)

        if (pkg.deliveryStatus == "REVOKED") {
            _instantPreviewState.value = InstantPreviewState.Error(pkg, senderLabel, "This item was revoked by the sender.")
            return
        }
        if (pkg.singleUse && pkg.consumedCount > 0L && pkg.senderId != currentUserId) {
            _instantPreviewState.value = InstantPreviewState.Error(pkg, senderLabel, "Single-use item already opened.")
            return
        }
        if (pkg.passcodeRequired && passcode.isNullOrBlank()) {
            _instantPreviewState.value = InstantPreviewState.NeedsPasscode(pkg, senderLabel)
            return
        }

        // Clean up any prior decrypted bytes (including stego secret buffers) before opening new preview
        val prev = _instantPreviewState.value
        if (prev is InstantPreviewState.Ready) {
            CipherRelayCryptoEngine.wipe(prev.result.plaintext)
            prev.stegoSecret?.items?.forEach { CipherRelayCryptoEngine.wipe(it.data) }
        }
        _instantPreviewState.value = InstantPreviewState.Loading(pkg, senderLabel)

        viewModelScope.launch {
            val pkgId = pkg.id.ifBlank { pkg.objectId }
            try {
                val settingsSnapshot = incomingSettings.value
                val (decrypted, stegoPayload, oneTimeAlreadyViewed) = withContext(Dispatchers.IO) {
                    val ctBytes: ByteArray = when {
                        !pkg.ciphertextInlineB64.isNullOrBlank() ->
                            Base64.decode(pkg.ciphertextInlineB64, Base64.DEFAULT)
                        pkg.storageMode == "FIRESTORE_CHUNKED" && firestoreRepo != null ->
                            firestoreRepo.downloadCiphertextChunks(pkgId).getOrThrow()
                        pkg.storageMode == "S3_COMPATIBLE" && !pkg.storageUrl.isNullOrBlank() -> {
                            val req = Request.Builder().url(pkg.storageUrl).get().build()
                            SecureHttpClientFactory.createTls13Client().newCall(req).execute().use { resp ->
                                if (!resp.isSuccessful) error("Download failed (HTTP ${resp.code})")
                                resp.body?.bytes() ?: error("Empty encrypted payload")
                            }
                        }
                        else -> {
                            val localItem = outboxDao.getById(pkg.objectId)
                            val localFile = localItem?.let { File(it.ciphertextFilePath) }
                            if (localFile != null && localFile.exists()) {
                                localFile.readBytes()
                            } else {
                                error("Encrypted payload unavailable locally.")
                            }
                        }
                    }

                    val identities = keyVault.getAllLocalIdentities(currentUserId)
                    var lastErr: Exception? = null
                    var opened: DecryptedPackageResult? = null
                    for (idKey in identities) {
                        try {
                            opened = CipherRelayCryptoEngine.openPackage(
                                ciphertext = ctBytes,
                                canonicalManifestJson = pkg.manifestJson,
                                signatureB64 = pkg.signatureB64,
                                envelopesJson = pkg.envelopesJson,
                                recipientId = currentUserId,
                                recipientIdentity = idKey,
                                passcode = passcode?.trim()?.takeIf { it.isNotEmpty() }
                            )
                            break
                        } catch (e: Exception) {
                            lastErr = e
                        }
                    }
                    val dec = opened ?: throw (lastErr ?: IllegalStateException("Decryption failed"))

                    var detectedStego: StegoSecretViewPayload? = null
                    var blockedByOneTime = false
                    val isImage = dec.manifest.mimeType.startsWith("image/", ignoreCase = true) ||
                        dec.manifest.captureType == "PHOTO"
                    if (isImage) {
                        val privKeys = identities.map { it.encPrivateKey }
                        val stegoProbe = MultimediaEncodingEngine.extractAndDecryptStegoImage(
                            carrierBytes = dec.plaintext,
                            recipientId = currentUserId,
                            recipientEncPrivKeys = privKeys,
                            passphrase = passcode?.trim()?.takeIf { it.isNotEmpty() }
                        ).getOrNull()
                        if (stegoProbe != null) {
                            if (settingsSnapshot.oneTimeStegoViewing && pkgId in viewedOneTimeStegoIds) {
                                blockedByOneTime = true
                                CipherRelayCryptoEngine.wipe(stegoProbe.first.plaintext)
                            } else {
                                val (stegoDec, engineInfo) = stegoProbe
                                val items = (if (stegoDec.isMultiBundle) {
                                    StegoMultiPayloadBundle.unpack(stegoDec.plaintext)
                                } else {
                                    null
                                }) ?: listOf(
                                    StegoSecretItem(
                                        mimeType = stegoDec.mimeType,
                                        fileName = stegoDec.fileName,
                                        data = stegoDec.plaintext
                                    )
                                )
                                detectedStego = StegoSecretViewPayload(
                                    items = items,
                                    engineInfo = engineInfo,
                                    cipherName = stegoDec.algorithm.displayName,
                                    sha256Hex = stegoDec.plaintextSha256Hex
                                )
                                if (settingsSnapshot.oneTimeStegoViewing) {
                                    viewedOneTimeStegoIds.add(pkgId)
                                }
                            }
                        }
                    }
                    Triple(dec, detectedStego, blockedByOneTime)
                }

                if (isCloudAuthenticated && pkg.id.isNotBlank()) {
                    firestoreRepo?.recordRecipientConsume(pkg.id, pkg.consumedCount)
                }
                _instantPreviewState.value = InstantPreviewState.Ready(
                    pkg = pkg,
                    senderLabel = senderLabel,
                    result = decrypted,
                    stegoSecret = stegoPayload,
                    revertedToCoverOnly = oneTimeAlreadyViewed,
                    concealmentNotice = if (oneTimeAlreadyViewed) {
                        "One-time viewing already consumed — normal cover image shown."
                    } else null
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                if (pkg.passcodeRequired) {
                    _instantPreviewState.value = InstantPreviewState.NeedsPasscode(
                        pkg = pkg,
                        senderLabel = senderLabel,
                        errorMessage = e.message ?: "Incorrect passcode"
                    )
                } else {
                    _instantPreviewState.value = InstantPreviewState.Error(
                        pkg = pkg,
                        senderLabel = senderLabel,
                        message = e.message ?: "Unable to decrypt incoming item."
                    )
                }
            }
        }
    }

    /**
     * Immediately zeroes decrypted steganographic secret bytes in RAM and switches the active
     * viewer to the harmless normal cover image only. Never destroys the sender's carrier.
     */
    fun concealActiveStegoSecret(notice: String) {
        val current = _instantPreviewState.value
        if (current is InstantPreviewState.Ready && (current.stegoSecret != null || !current.revertedToCoverOnly)) {
            current.stegoSecret?.items?.forEach { CipherRelayCryptoEngine.wipe(it.data) }
            _instantPreviewState.value = current.copy(
                stegoSecret = null,
                revertedToCoverOnly = true,
                concealmentNotice = notice
            )
        }
    }

    fun closeInstantPackagePreview() {
        val current = _instantPreviewState.value
        if (current is InstantPreviewState.Ready) {
            CipherRelayCryptoEngine.wipe(current.result.plaintext)
            current.stegoSecret?.items?.forEach { CipherRelayCryptoEngine.wipe(it.data) }
        }
        _instantPreviewState.value = InstantPreviewState.Hidden
    }

    private fun bootstrapIdentityAndResumeQueue() {
        val repo = firestoreRepo
        if (!isCloudAuthenticated || repo == null) return
        viewModelScope.launch {
            val state = _vaultState.value
            val handle = userDisplayName.trim()
                .lowercase()
                .replace(Regex("[^a-z0-9._-]"), "")
                .take(24)
                .ifBlank { "relay.${currentUserId.take(6)}" }

            val encB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.encPublicKey)
            val signB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.signPublicKey)
            val (pairingSalt, pairingVerifier) = withContext(Dispatchers.Default) {
                CipherRelayCryptoEngine.createPairingVerifier(_myPairingPassword.value, encB64, signB64)
            }

            repo.publishOrUpdateIdentity(
                displayHandle = handle,
                publicEncKeyB64 = encB64,
                publicSignKeyB64 = signB64,
                fingerprint = state.activeIdentity.fingerprint,
                activeDeviceId = state.deviceId,
                keyVersion = state.activeIdentity.keyVersion.toLong(),
                pairingSaltB64 = pairingSalt,
                pairingVerifierB64 = pairingVerifier
            )
            repo.enrollDevice(
                deviceId = state.deviceId,
                deviceName = state.deviceName,
                publicEncKeyB64 = encB64,
                publicSignKeyB64 = signB64,
                fingerprint = state.activeIdentity.fingerprint,
                hardwareBacked = state.hardwareBacked
            )
            // Resume any durable pending outbox tasks safely after restart
            captureCoordinator.retryPendingTasks()
        }
    }

    fun updateMyPairingPassword(newPassword: String) {
        val cleaned = newPassword.trim()
        if (cleaned.length < 4) {
            _statusBanner.value = "Pairing password must be at least 4 characters."
            return
        }
        viewModelScope.launch {
            val saved = withContext(Dispatchers.IO) { keyVault.setPairingPassword(currentUserId, cleaned) }
            _myPairingPassword.value = saved
            val repo = firestoreRepo
            if (isCloudAuthenticated && repo != null) {
                val state = _vaultState.value
                val encB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.encPublicKey)
                val signB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.signPublicKey)
                val (salt, verifier) = withContext(Dispatchers.Default) {
                    CipherRelayCryptoEngine.createPairingVerifier(saved, encB64, signB64)
                }
                val res = repo.publishOrUpdateIdentity(
                    displayHandle = userDisplayName.trim().lowercase().replace(Regex("[^a-z0-9._-]"), "").take(24).ifBlank { "relay.${currentUserId.take(6)}" },
                    publicEncKeyB64 = encB64,
                    publicSignKeyB64 = signB64,
                    fingerprint = state.activeIdentity.fingerprint,
                    activeDeviceId = state.deviceId,
                    keyVersion = state.activeIdentity.keyVersion.toLong(),
                    pairingSaltB64 = salt,
                    pairingVerifierB64 = verifier
                )
                _statusBanner.value = if (res.isSuccess) {
                    "Pairing password updated & zero-knowledge verifier published."
                } else {
                    res.exceptionOrNull()?.message ?: "Saved locally, failed to sync verifier."
                }
            } else {
                _statusBanner.value = "Pairing password saved locally in Android Keystore."
            }
        }
    }

    fun regenerateMyPairingPassword() {
        updateMyPairingPassword(CipherRelayCryptoEngine.generatePairingPassword())
    }

    /**
     * Verifies a peer's User ID + shared Pairing Password against their published zero-knowledge
     * Argon2id + BLAKE2b-256 verifier, adds them as a VERIFIED recipient, and selects them
     * immediately for zero-lag instant transfer.
     */
    suspend fun pairAndAddPeerByPassword(
        peerUid: String,
        pairingPassword: String,
        customNickname: String = "",
        selectImmediately: Boolean = true
    ): Result<String> {
        val cleanUid = peerUid.trim()
        val cleanPass = pairingPassword.trim()
        if (cleanUid.isBlank() || cleanPass.length < 4) {
            return Result.failure(IllegalArgumentException("Enter both the peer's User ID and Pairing Password."))
        }
        val repo = firestoreRepo
        if (!isCloudAuthenticated || repo == null) {
            return Result.failure(IllegalStateException("Sign in with Google to pair with another CipherRelay user over Cloud Relay."))
        }
        val lookup = repo.lookupPublicIdentity(cleanUid)
        val identity = lookup.getOrNull()
            ?: return Result.failure(
                lookup.exceptionOrNull()
                    ?: IllegalStateException("No CipherRelay user found for ID '$cleanUid'. Ask them to sign in once first.")
            )

        val salt = identity.pairingSaltB64
        val verifier = identity.pairingVerifierB64
        if (salt.isNullOrBlank() || verifier.isNullOrBlank()) {
            return Result.failure(IllegalStateException("That user has not published a pairing password yet."))
        }

        val matched = withContext(Dispatchers.Default) {
            CipherRelayCryptoEngine.verifyPairingPassword(
                candidatePassword = cleanPass,
                saltB64 = salt,
                expectedVerifierB64 = verifier,
                publicEncKeyB64 = identity.publicEncKeyB64,
                publicSignKeyB64 = identity.publicSignKeyB64
            )
        }
        if (!matched) {
            return Result.failure(SecurityException("Incorrect pairing password for User ID '${identity.displayHandle}'."))
        }

        val finalLabel = customNickname.trim().ifBlank { identity.displayHandle }
        val saveRes = repo.saveRecipient(
            existingId = "peer_${cleanUid.take(24)}",
            displayName = finalLabel,
            recipientUid = cleanUid,
            publicEncKeyB64 = identity.publicEncKeyB64,
            publicSignKeyB64 = identity.publicSignKeyB64,
            verifiedFingerprint = identity.fingerprint,
            trustStatus = "VERIFIED",
            preferredChannels = listOf(DeliveryChannelType.RELAY_VAULT.name),
            channelPolicy = "PRIMARY",
            channelTargetsJson = "{}",
            groupName = "Paired",
            defaultRecipient = selectImmediately
        )
        return saveRes.map { docId ->
            if (selectImmediately) {
                selectSingleRecipient(docId)
            }
            _statusBanner.value = "Paired & verified $finalLabel — captures now send instantly!"
            finalLabel
        }
    }

    /**
     * Builds the compact QR pairing URI carrying this user's ID, current Pairing Password,
     * display handle, and public X25519/Ed25519 keys for instant 1-scan peer connection.
     */
    fun buildMyPairingQrString(
        vault: LocalVaultState = _vaultState.value,
        pairingPassword: String = _myPairingPassword.value
    ): String {
        val handle = userDisplayName.trim().take(32).ifBlank { "relay.${currentUserId.take(6)}" }
        return PairingQrCodec.encode(
            PairingQrPayload(
                userId = currentUserId,
                pairingPassword = pairingPassword,
                displayHandle = handle,
                publicEncKeyB64 = CipherRelayCryptoEngine.toB64(vault.activeIdentity.encPublicKey),
                publicSignKeyB64 = CipherRelayCryptoEngine.toB64(vault.activeIdentity.signPublicKey)
            )
        )
    }

    /**
     * Connects to a peer directly from a scanned CipherRelay QR code.
     *
     * In Cloud mode: verifies the QR's User ID + Pairing Password against the peer's live
     * Firestore Argon2id + BLAKE2b verifier (preventing expired/revoked QR codes), saves them
     * as VERIFIED, and immediately selects them as the active instant transfer target.
     *
     * In Local Offline Vault mode (or if peer identity hasn't synced yet and QR embeds valid
     * 32-byte X25519 + Ed25519 keys): pins the out-of-band scanned public keys cleanly.
     */
    suspend fun pairByQrPayload(
        rawQrText: String,
        selectImmediately: Boolean = true
    ): Result<String> {
        val parsed = PairingQrCodec.decode(rawQrText)
            ?: return Result.failure(
                IllegalArgumentException("Not a valid CipherRelay Pairing QR code. Ask your peer to open Recipients → Show My QR.")
            )

        val repo = firestoreRepo
        if (isCloudAuthenticated && repo != null) {
            // 1. Primary path: live zero-knowledge Argon2id + BLAKE2b verification via Firestore
            val cloudResult = pairAndAddPeerByPassword(
                peerUid = parsed.userId,
                pairingPassword = parsed.pairingPassword,
                customNickname = parsed.displayHandle,
                selectImmediately = selectImmediately
            )
            if (cloudResult.isSuccess) {
                return cloudResult
            }
            // If the password itself was explicitly rejected, NEVER bypass the security check!
            val err = cloudResult.exceptionOrNull()
            if (err is SecurityException) {
                return Result.failure(
                    SecurityException("QR code password no longer matches ${parsed.displayHandle.ifBlank { parsed.userId }}. Ask them to show their latest QR code.")
                )
            }
            // If peer identity wasn't published yet but QR embeds valid 32-byte keys, save verified out-of-band keys
            val encB64 = parsed.publicEncKeyB64
            val signB64 = parsed.publicSignKeyB64
            if (!encB64.isNullOrBlank() && !signB64.isNullOrBlank()) {
                val encBytes = runCatching { CipherRelayCryptoEngine.fromB64(encB64) }.getOrNull()
                val signBytes = runCatching { CipherRelayCryptoEngine.fromB64(signB64) }.getOrNull()
                if (encBytes != null && encBytes.size == 32 && signBytes != null && signBytes.size == 32) {
                    val fp = CipherRelayCryptoEngine.computeKeyFingerprint(encBytes, signBytes)
                    val label = parsed.displayHandle.ifBlank { "Peer ${parsed.userId.take(8)}" }
                    val saveRes = repo.saveRecipient(
                        existingId = "peer_${parsed.userId.take(24)}",
                        displayName = label,
                        recipientUid = parsed.userId,
                        publicEncKeyB64 = encB64,
                        publicSignKeyB64 = signB64,
                        verifiedFingerprint = fp,
                        trustStatus = "VERIFIED",
                        preferredChannels = listOf(DeliveryChannelType.RELAY_VAULT.name),
                        channelPolicy = "PRIMARY",
                        channelTargetsJson = "{}",
                        groupName = "Paired",
                        defaultRecipient = selectImmediately
                    )
                    return saveRes.map { docId ->
                        if (selectImmediately) selectSingleRecipient(docId)
                        _statusBanner.value = "QR paired & verified $label — captures now send instantly!"
                        label
                    }
                }
            }
            return cloudResult
        }

        // Offline Local Vault mode: allow direct out-of-band QR key pinning when keys are embedded
        val encB64 = parsed.publicEncKeyB64
        val signB64 = parsed.publicSignKeyB64
        val encBytes = encB64?.let { runCatching { CipherRelayCryptoEngine.fromB64(it) }.getOrNull() }
        val signBytes = signB64?.let { runCatching { CipherRelayCryptoEngine.fromB64(it) }.getOrNull() }
        if (encB64 == null || signB64 == null || encBytes?.size != 32 || signBytes?.size != 32) {
            return Result.failure(
                IllegalStateException("Sign in with Google to verify this QR code via Cloud Relay.")
            )
        }
        val fp = CipherRelayCryptoEngine.computeKeyFingerprint(encBytes, signBytes)
        val label = parsed.displayHandle.ifBlank { "Peer ${parsed.userId.take(8)}" }
        val docId = "peer_${parsed.userId.take(24)}"
        val localPeer = RecipientProfileDoc(
            id = docId,
            userId = currentUserId,
            displayName = label,
            recipientUid = parsed.userId,
            publicEncKeyB64 = encB64,
            publicSignKeyB64 = signB64,
            verifiedFingerprint = fp,
            trustStatus = "VERIFIED",
            preferredChannels = listOf(DeliveryChannelType.RELAY_VAULT.name),
            channelPolicy = "PRIMARY",
            channelTargetsJson = "{}",
            groupName = "Paired",
            defaultRecipient = selectImmediately
        )
        _localRecipients.value = _localRecipients.value.filterNot { it.id == docId } + localPeer
        if (selectImmediately) selectSingleRecipient(docId)
        _statusBanner.value = "QR paired $label locally (sign in with Google for cloud instant relay)."
        return Result.success(label)
    }

    // --- Active Recipient Selection (Persistent Default / Group / Multi-Recipient) ---

    fun resolveActiveRecipients(allRecipients: List<RecipientProfileDoc>): List<RecipientProfileDoc> {
        val group = _selectedGroupName.value
        if (!group.isNullOrBlank()) {
            return allRecipients.filter { it.groupName.equals(group, ignoreCase = true) }
        }
        val explicitIds = _selectedRecipientIds.value
        if (explicitIds.isNotEmpty()) {
            return allRecipients.filter { it.id in explicitIds }
        }
        // Fall back to user-configured default recipients (never infer unknown recipients!)
        return allRecipients.filter { it.defaultRecipient }
    }

    fun selectSingleRecipient(recipientId: String) {
        _selectedGroupName.value = null
        _selectedRecipientIds.value = setOf(recipientId)
    }

    fun toggleRecipientInSelection(recipientId: String) {
        _selectedGroupName.value = null
        val cur = _selectedRecipientIds.value
        _selectedRecipientIds.value = if (recipientId in cur) cur - recipientId else cur + recipientId
    }

    fun selectRecipientGroup(groupName: String) {
        _selectedRecipientIds.value = emptySet()
        _selectedGroupName.value = groupName
    }

    fun selectPrivateOutboxOnly() {
        _selectedGroupName.value = null
        _selectedRecipientIds.value = setOf(PRIVATE_OUTBOX_SENTINEL)
    }

    // --- Automatic Zero-Button Capture Pipeline ---

    fun handleCapturedDataAutomatically(
        rawPlaintext: ByteArray,
        captureType: String,
        mimeType: String,
        originalFileName: String
    ) {
        if (rawPlaintext.isEmpty()) {
            _statusBanner.value = "Captured payload was empty."
            return
        }
        viewModelScope.launch {
            _isEncryptingCapture.value = true
            try {
                val allRecipients = (recipientsState.value as? UiStreamState.Success)?.data.orEmpty()
                val activeRecipients = if (_selectedRecipientIds.value.contains(PRIVATE_OUTBOX_SENTINEL)) {
                    emptyList()
                } else {
                    resolveActiveRecipients(allRecipients)
                }

                val outcome = captureCoordinator.processAndEnqueueCapture(
                    userId = currentUserId,
                    rawPlaintext = rawPlaintext,
                    captureType = captureType,
                    mimeType = mimeType,
                    originalFileName = originalFileName,
                    senderIdentity = _vaultState.value.activeIdentity,
                    selectedRecipients = activeRecipients,
                    securityConfig = securityConfigState.value,
                    enqueueCloudDelivery = isCloudAuthenticated,
                    instantTransferEngine = instantTransferEngine
                )
                _lastCaptureOutcome.value = outcome
                _statusBanner.value = outcome.notice
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Capture encryption pipeline failed", e)
                _statusBanner.value = "Encryption error: ${e.localizedMessage ?: "Unable to seal item"}"
            } finally {
                _isEncryptingCapture.value = false
            }
        }
    }

    /**
     * Encrypts a freshly captured camera photo, embeds it inside the user's chosen cover image
     * using ImageStegoEngine + RS-ECC + round-trip verification, and dispatches it automatically.
     */
    fun handleCapturedPhotoWithStegoCover(
        secretPhotoBytes: ByteArray,
        coverBitmap: Bitmap
    ) {
        if (secretPhotoBytes.isEmpty()) return
        viewModelScope.launch {
            _isEncryptingCapture.value = true
            try {
                val allRecipients = (recipientsState.value as? UiStreamState.Success)?.data.orEmpty()
                val activeRecipients = if (_selectedRecipientIds.value.contains(PRIVATE_OUTBOX_SENTINEL)) {
                    emptyList()
                } else {
                    resolveActiveRecipients(allRecipients)
                }
                val keys = buildList {
                    activeRecipients.forEach { rec ->
                        val uid = rec.recipientUid?.takeIf { it.isNotBlank() } ?: rec.id
                        runCatching { CipherRelayCryptoEngine.fromB64(rec.publicEncKeyB64) }.getOrNull()?.let { k ->
                            add(uid to k)
                        }
                    }
                    add(currentUserId to _vaultState.value.activeIdentity.encPublicKey)
                }.distinctBy { it.first }

                val settings = incomingSettings.value
                val (conversionOut, _) = withContext(Dispatchers.Default) {
                    MultimediaEncodingEngine.encryptAndEmbedInImage(
                        coverBitmap = coverBitmap,
                        secrets = listOf(
                            StegoSecretItem(
                                mimeType = "image/jpeg",
                                fileName = "secret_photo_${System.currentTimeMillis()}.jpg",
                                data = secretPhotoBytes
                            )
                        ),
                        recipientEncPubKeys = keys,
                        cipher = settings.defaultMediaCipher,
                        autoSelectStego = settings.autoSelectStegoEngine,
                        preferredMethod = settings.preferredImageStego,
                        enableReedSolomon = settings.enableReedSolomonEcc,
                        verifyRoundTrip = settings.verifyExtractionBeforeSend
                    ).getOrThrow()
                }

                val outcome = captureCoordinator.processAndEnqueueCapture(
                    userId = currentUserId,
                    rawPlaintext = conversionOut.outputBytes,
                    captureType = "PHOTO",
                    mimeType = "image/png",
                    originalFileName = conversionOut.outputFileName,
                    senderIdentity = _vaultState.value.activeIdentity,
                    selectedRecipients = activeRecipients,
                    securityConfig = securityConfigState.value,
                    enqueueCloudDelivery = isCloudAuthenticated,
                    instantTransferEngine = instantTransferEngine
                )
                _lastCaptureOutcome.value = outcome
                _statusBanner.value = "Stego carrier verified & sent (${conversionOut.details.substringBefore('|').trim()})"
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Stego photo capture failed", e)
                _statusBanner.value = "Stego embed error: ${e.localizedMessage ?: "Cover image capacity exceeded"}"
            } finally {
                _isEncryptingCapture.value = false
            }
        }
    }

    fun dismissEphemeralPasscode() {
        _lastCaptureOutcome.value = _lastCaptureOutcome.value?.copy(generatedPasscode = null)
    }

    fun dismissBanner() {
        _statusBanner.value = null
    }

    fun retryOutboxItem(objectId: String) {
        if (!isCloudAuthenticated) {
            _statusBanner.value = "Sign in with Google in Security to sync encrypted outbox items to Cloud Relay."
            return
        }
        viewModelScope.launch {
            outboxDao.updateState(objectId, PipelineState.QUEUED.name, "", System.currentTimeMillis())
            EncryptedDeliveryWorker.enqueue(appContext, objectId)
            _statusBanner.value = "Re-queued $objectId for background delivery."
        }
    }

    fun revokeOutboxItem(objectId: String) {
        viewModelScope.launch {
            val item = outboxDao.getById(objectId)
            if (item != null) {
                runCatching { File(item.ciphertextFilePath).delete() }
            }
            outboxDao.updateState(objectId, PipelineState.REVOKED.name, "Revoked by sender", System.currentTimeMillis())
            if (isCloudAuthenticated) {
                firestoreRepo?.revokePackage(objectId)
            }
            _statusBanner.value = "Package $objectId revoked and local ciphertext purged."
        }
    }

    suspend fun exportOfflineHtmlBundle(item: OutboxItemEntity): File? = withContext(Dispatchers.IO) {
        val ctFile = File(item.ciphertextFilePath)
        if (!ctFile.exists()) return@withContext null
        BrowserDecryptorExporter.exportEncryptedHtmlBundle(
            context = appContext,
            objectId = item.objectId,
            ciphertext = ctFile.readBytes(),
            manifestJson = item.manifestJson,
            signatureB64 = item.signatureB64,
            envelopesJson = item.envelopesJson
        )
    }

    // --- Recipient Management ---

    fun enrollSelfRelayRecipient() {
        viewModelScope.launch {
            val state = _vaultState.value
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                val selfRec = buildLocalSelfRecipient(state, currentUserId)
                _localRecipients.value = listOf(selfRec) + _localRecipients.value.filterNot { it.id == selfRec.id }
                _statusBanner.value = "Self Vault enrolled locally (${state.activeIdentity.fingerprint.take(14)}…)."
                return@launch
            }
            val result = repo.saveRecipient(
                existingId = null,
                displayName = "Self Vault (${state.deviceName})",
                recipientUid = currentUserId,
                publicEncKeyB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.encPublicKey),
                publicSignKeyB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.signPublicKey),
                verifiedFingerprint = state.activeIdentity.fingerprint,
                trustStatus = "VERIFIED",
                preferredChannels = listOf(DeliveryChannelType.RELAY_VAULT.name),
                channelPolicy = "FALLBACK",
                channelTargetsJson = "{}",
                groupName = "Self",
                defaultRecipient = true
            )
            _statusBanner.value = if (result.isSuccess) {
                "Enrolled your verified device as default Self-Relay recipient."
            } else {
                result.exceptionOrNull()?.message ?: "Failed to enroll Self-Relay"
            }
        }
    }

    suspend fun lookupPeerByUid(peerUid: String): Result<PublicIdentityDoc?> {
        val repo = firestoreRepo
        if (!isCloudAuthenticated || repo == null) {
            return Result.failure(IllegalStateException("Sign in with Google to query the Cloud Public Key Directory."))
        }
        return repo.lookupPublicIdentity(peerUid)
    }

    fun saveRecipientProfile(
        existingId: String?,
        displayName: String,
        recipientUid: String?,
        publicEncKeyB64: String,
        publicSignKeyB64: String,
        trustStatus: String,
        preferredChannels: List<String>,
        channelPolicy: String,
        channelTargetsJson: String,
        groupName: String?,
        defaultRecipient: Boolean
    ) {
        viewModelScope.launch {
            val encBytes = runCatching { CipherRelayCryptoEngine.fromB64(publicEncKeyB64.trim()) }.getOrNull()
            val signBytes = runCatching { CipherRelayCryptoEngine.fromB64(publicSignKeyB64.trim()) }.getOrNull()
            if (encBytes == null || encBytes.size != 32 || signBytes == null || signBytes.size != 32) {
                _statusBanner.value = "Invalid key format: X25519 and Ed25519 public keys must each be 32 bytes (Base64)."
                return@launch
            }
            val fp = CipherRelayCryptoEngine.computeKeyFingerprint(encBytes, signBytes)
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                val docId = existingId?.takeIf { it.isNotBlank() } ?: "local_rec_${System.currentTimeMillis()}"
                val rec = RecipientProfileDoc(
                    id = docId,
                    userId = currentUserId,
                    displayName = displayName.trim().ifBlank { "Recipient" },
                    recipientUid = recipientUid?.trim()?.takeIf { it.isNotBlank() },
                    publicEncKeyB64 = publicEncKeyB64.trim(),
                    publicSignKeyB64 = publicSignKeyB64.trim(),
                    verifiedFingerprint = fp,
                    trustStatus = trustStatus,
                    preferredChannels = preferredChannels.ifEmpty { listOf("RELAY_VAULT") },
                    channelPolicy = channelPolicy,
                    channelTargetsJson = channelTargetsJson,
                    groupName = groupName?.trim()?.takeIf { it.isNotBlank() },
                    defaultRecipient = defaultRecipient
                )
                _localRecipients.value = _localRecipients.value.filterNot { it.id == docId } + rec
                _statusBanner.value = "Saved local recipient $displayName (${fp.take(14)}…)."
                return@launch
            }
            val result = repo.saveRecipient(
                existingId = existingId,
                displayName = displayName,
                recipientUid = recipientUid,
                publicEncKeyB64 = publicEncKeyB64.trim(),
                publicSignKeyB64 = publicSignKeyB64.trim(),
                verifiedFingerprint = fp,
                trustStatus = trustStatus,
                preferredChannels = preferredChannels,
                channelPolicy = channelPolicy,
                channelTargetsJson = channelTargetsJson,
                groupName = groupName,
                defaultRecipient = defaultRecipient
            )
            _statusBanner.value = if (result.isSuccess) {
                "Saved recipient $displayName (${fp.take(14)}…)."
            } else {
                result.exceptionOrNull()?.message ?: "Failed to save recipient"
            }
        }
    }

    fun setRecipientTrustStatus(recipientId: String, trustStatus: String) {
        viewModelScope.launch {
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                _localRecipients.value = _localRecipients.value.map {
                    if (it.id == recipientId) it.copy(trustStatus = trustStatus) else it
                }
                _statusBanner.value = "Recipient trust status updated to $trustStatus."
                return@launch
            }
            val res = repo.updateRecipientTrust(recipientId, trustStatus)
            if (res.isSuccess) {
                _statusBanner.value = "Recipient trust status updated to $trustStatus."
            }
        }
    }

    fun deleteRecipient(recipientId: String) {
        viewModelScope.launch {
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                _localRecipients.value = _localRecipients.value.filterNot { it.id == recipientId }
            } else {
                repo.deleteRecipient(recipientId)
            }
            _selectedRecipientIds.value = _selectedRecipientIds.value - recipientId
        }
    }

    // --- Security Profile (1-10), Context Policy, Keys, Devices & Channels ---

    fun selectSecurityProfileLevel(level: Int) {
        viewModelScope.launch {
            val spec = SecurityProfileCatalog.get(level)
            val cur = securityConfigState.value
            val updated = cur.copy(
                userId = currentUserId,
                securityLevel = spec.level.toLong(),
                stripExif = spec.stripExif,
                expiryHours = spec.defaultExpiryHours.toLong(),
                singleUseToken = spec.singleUseDefault,
                requireVerifiedKeys = spec.requireVerifiedKeys,
                requirePasscode = spec.requirePasscode,
                requireBiometric = spec.requireBiometric,
                ephemeralLocalCleanup = spec.ephemeralLocalCleanup,
                forbidInsecureFallback = spec.forbidInsecureFallback,
                contextPolicyEnabled = if (spec.requireContextPolicy) true else cur.contextPolicyEnabled
            )
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                _localSecurityConfig.value = updated
                _statusBanner.value = "Security profile set to Level ${spec.level} (${spec.title})."
                return@launch
            }
            val res = repo.saveSecurityConfig(updated)
            _statusBanner.value = if (res.isSuccess) {
                "Security profile set to Level ${spec.level} (${spec.title})."
            } else {
                res.exceptionOrNull()?.message ?: "Failed to save security profile"
            }
        }
    }

    fun updateSecurityConfig(updated: SecurityConfigDoc) {
        viewModelScope.launch {
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                _localSecurityConfig.value = updated.copy(userId = currentUserId)
                return@launch
            }
            val res = repo.saveSecurityConfig(updated.copy(userId = currentUserId))
            if (res.isFailure) {
                _statusBanner.value = res.exceptionOrNull()?.message ?: "Failed to save security config"
            }
        }
    }

    fun rotateIdentityKeys() {
        viewModelScope.launch {
            val rotated = withContext(Dispatchers.IO) { keyVault.rotateIdentityKeys(currentUserId) }
            _vaultState.value = rotated
            if (!isCloudAuthenticated || firestoreRepo == null) {
                _localDevices.value = listOf(buildLocalDeviceDoc(rotated, currentUserId))
                val selfRec = buildLocalSelfRecipient(rotated, currentUserId)
                _localRecipients.value = listOf(selfRec) + _localRecipients.value.filterNot { it.id == selfRec.id }
            } else {
                val encB64 = CipherRelayCryptoEngine.toB64(rotated.activeIdentity.encPublicKey)
                val signB64 = CipherRelayCryptoEngine.toB64(rotated.activeIdentity.signPublicKey)
                val (salt, verifier) = withContext(Dispatchers.Default) {
                    CipherRelayCryptoEngine.createPairingVerifier(_myPairingPassword.value, encB64, signB64)
                }
                firestoreRepo.publishOrUpdateIdentity(
                    displayHandle = userDisplayName.take(24).ifBlank { "relay.${currentUserId.take(6)}" },
                    publicEncKeyB64 = encB64,
                    publicSignKeyB64 = signB64,
                    fingerprint = rotated.activeIdentity.fingerprint,
                    activeDeviceId = rotated.deviceId,
                    keyVersion = rotated.activeIdentity.keyVersion.toLong(),
                    pairingSaltB64 = salt,
                    pairingVerifierB64 = verifier
                )
            }
            _statusBanner.value = "Keys rotated to v${rotated.activeIdentity.keyVersion}. Previous private keys retained locally for existing packages."
        }
    }

    fun revokeDevice(deviceId: String) {
        viewModelScope.launch {
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                _localDevices.value = _localDevices.value.map {
                    if (it.id == deviceId) it.copy(status = "REVOKED") else it
                }
                _statusBanner.value = "Device $deviceId revoked locally."
                return@launch
            }
            val res = repo.revokeDevice(deviceId)
            _statusBanner.value = if (res.isSuccess) {
                "Device $deviceId permanently revoked."
            } else {
                res.exceptionOrNull()?.message ?: "Device revocation failed"
            }
        }
    }

    suspend fun exportEncryptedIdentityBackup(recoverySecret: String): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            CipherRelayCryptoEngine.exportEncryptedIdentityBackup(
                identity = _vaultState.value.activeIdentity,
                recoverySecret = recoverySecret
            )
        }
    }

    suspend fun restoreEncryptedIdentityBackup(backupJson: String, recoverySecret: String): Result<Unit> =
        withContext(Dispatchers.IO) {
            runCatching {
                val restored = CipherRelayCryptoEngine.importEncryptedIdentityBackup(backupJson, recoverySecret)
                val updated = keyVault.restoreIdentity(currentUserId, restored)
                _vaultState.value = updated
                if (isCloudAuthenticated) {
                    firestoreRepo?.publishOrUpdateIdentity(
                        displayHandle = userDisplayName.take(24).ifBlank { "relay.${currentUserId.take(6)}" },
                        publicEncKeyB64 = CipherRelayCryptoEngine.toB64(updated.activeIdentity.encPublicKey),
                        publicSignKeyB64 = CipherRelayCryptoEngine.toB64(updated.activeIdentity.signPublicKey),
                        fingerprint = updated.activeIdentity.fingerprint,
                        activeDeviceId = updated.deviceId,
                        keyVersion = updated.activeIdentity.keyVersion.toLong()
                    )
                }
                Unit
            }
        }

    fun saveChannelAdapterConfig(
        channelType: DeliveryChannelType,
        enabled: Boolean,
        priority: Int,
        endpointUrl: String?,
        bucketName: String?,
        region: String?,
        senderAddress: String?,
        secretsToStore: Map<String, String>
    ) {
        viewModelScope.launch {
            withContext(Dispatchers.IO) {
                secretsToStore.forEach { (k, v) ->
                    if (v.isNotBlank()) {
                        keyVault.saveProviderSecret(currentUserId, k, v)
                    }
                }
            }
            val repo = firestoreRepo
            if (!isCloudAuthenticated || repo == null) {
                val docId = "ch_${channelType.name.lowercase()}"
                val cfg = ChannelConfigDoc(
                    id = docId,
                    userId = currentUserId,
                    channelType = channelType.name,
                    enabled = enabled,
                    priority = priority.toLong(),
                    endpointUrl = endpointUrl,
                    bucketName = bucketName,
                    region = region,
                    senderAddress = senderAddress
                )
                _localChannelConfigs.value = _localChannelConfigs.value.filterNot { it.id == docId } + cfg
                _statusBanner.value = "Saved ${channelType.displayName} secrets in Android Keystore locally."
                return@launch
            }
            val res = repo.saveChannelConfig(
                channelType = channelType.name,
                enabled = enabled,
                priority = priority,
                endpointUrl = endpointUrl,
                bucketName = bucketName,
                region = region,
                senderAddress = senderAddress
            )
            _statusBanner.value = if (res.isSuccess) {
                "Saved ${channelType.displayName} routing config (secrets wrapped in Android Keystore)."
            } else {
                res.exceptionOrNull()?.message ?: "Failed to save channel config"
            }
        }
    }

    fun hasStoredSecret(secretKey: String): Boolean =
        keyVault.hasProviderSecret(currentUserId, secretKey)

    // --- Local Recipient Decryption (Inbox Package or Local Outbox Inspection) ---

    fun resetDecryptionState() {
        val current = _decryptionState.value
        if (current is DecryptionUiState.Unlocked) {
            CipherRelayCryptoEngine.wipe(current.result.plaintext)
        }
        _decryptionState.value = DecryptionUiState.Idle
    }

    fun decryptRemotePackage(
        pkg: EncryptedPackageDoc,
        passcode: String?,
        envSnapshot: EnvironmentalSnapshot
    ) {
        viewModelScope.launch {
            val pkgId = pkg.id.ifBlank { pkg.objectId }
            val now = System.currentTimeMillis()
            val lockedUntil = lockoutUntilByPackage[pkgId] ?: 0L
            if (now < lockedUntil) {
                val secs = ((lockedUntil - now) / 1000L).coerceAtLeast(1L)
                _decryptionState.value = DecryptionUiState.Failed(
                    message = "Rate-limited after repeated unlock failures. Wait ${secs}s.",
                    failedAttempts = failedAttemptsByPackage[pkgId] ?: 0,
                    lockoutUntilMs = lockedUntil
                )
                return@launch
            }

            if (pkg.deliveryStatus == "REVOKED") {
                _decryptionState.value = DecryptionUiState.Failed("This package was revoked by the sender.", 0)
                return@launch
            }
            if (pkg.singleUse && pkg.consumedCount > 0L && pkg.senderId != currentUserId) {
                _decryptionState.value = DecryptionUiState.Failed("Single-use access token already consumed.", 0)
                return@launch
            }

            // Evaluate optional environmental access policy
            val secCfg = securityConfigState.value
            val policyEval = ContextPolicyEvaluator.evaluate(
                policy = EnvironmentalPolicy(
                    enabled = secCfg.contextPolicyEnabled,
                    trustedWifiSsid = secCfg.trustedWifiSsid.orEmpty(),
                    allowedRegion = secCfg.allowedRegion.orEmpty(),
                    timeWindowStartHour = secCfg.timeWindowStartHour.toInt(),
                    timeWindowEndHour = secCfg.timeWindowEndHour.toInt(),
                    geofenceEnabled = secCfg.geofenceEnabled,
                    geofenceLat = secCfg.geofenceLat,
                    geofenceLng = secCfg.geofenceLng,
                    geofenceRadiusMeters = secCfg.geofenceRadiusMeters.toInt()
                ),
                snapshot = envSnapshot.copy(fallbackSecretVerified = !passcode.isNullOrBlank())
            )
            if (!policyEval.authorized) {
                _decryptionState.value = DecryptionUiState.Failed(
                    message = "Context policy denied unlock: ${policyEval.reasons.joinToString(" ")}",
                    failedAttempts = failedAttemptsByPackage[pkgId] ?: 0
                )
                return@launch
            }

            _decryptionState.value = DecryptionUiState.Unlocking
            try {
                val decrypted = withContext(Dispatchers.IO) {
                    val ctBytes: ByteArray = when {
                        !pkg.ciphertextInlineB64.isNullOrBlank() ->
                            Base64.decode(pkg.ciphertextInlineB64, Base64.DEFAULT)
                        pkg.storageMode == "FIRESTORE_CHUNKED" && firestoreRepo != null ->
                            firestoreRepo.downloadCiphertextChunks(pkgId).getOrThrow()
                        pkg.storageMode == "S3_COMPATIBLE" && !pkg.storageUrl.isNullOrBlank() -> {
                            val req = Request.Builder().url(pkg.storageUrl).get().build()
                            SecureHttpClientFactory.createTls13Client().newCall(req).execute().use { resp ->
                                if (!resp.isSuccessful) error("S3 ciphertext download failed (HTTP ${resp.code})")
                                resp.body?.bytes() ?: error("Empty S3 response body")
                            }
                        }
                        else -> {
                            val localItem = outboxDao.getById(pkg.objectId)
                            val localFile = localItem?.let { File(it.ciphertextFilePath) }
                            if (localFile != null && localFile.exists()) {
                                localFile.readBytes()
                            } else {
                                error("Ciphertext payload is stored externally (${pkg.storageMode}) and not cached inline.")
                            }
                        }
                    }

                    // Try active identity first, then archived rotated private keys
                    val identities = keyVault.getAllLocalIdentities(currentUserId)
                    var lastErr: Exception? = null
                    var opened: DecryptedPackageResult? = null
                    for (idKey in identities) {
                        try {
                            opened = CipherRelayCryptoEngine.openPackage(
                                ciphertext = ctBytes,
                                canonicalManifestJson = pkg.manifestJson,
                                signatureB64 = pkg.signatureB64,
                                envelopesJson = pkg.envelopesJson,
                                recipientId = currentUserId,
                                recipientIdentity = idKey,
                                passcode = passcode?.trim()?.takeIf { it.isNotEmpty() }
                            )
                            break
                        } catch (e: Exception) {
                            lastErr = e
                        }
                    }
                    opened ?: throw (lastErr ?: IllegalStateException("Decryption failed"))
                }

                failedAttemptsByPackage.remove(pkgId)
                lockoutUntilByPackage.remove(pkgId)
                if (isCloudAuthenticated && pkg.id.isNotBlank()) {
                    firestoreRepo?.recordRecipientConsume(pkg.id, pkg.consumedCount)
                }
                _decryptionState.value = DecryptionUiState.Unlocked(
                    packageId = pkgId,
                    result = decrypted,
                    policyNotice = if (policyEval.usedFallback) policyEval.reasons.firstOrNull().orEmpty() else ""
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                val fails = (failedAttemptsByPackage[pkgId] ?: 0) + 1
                failedAttemptsByPackage[pkgId] = fails
                val lockUntil = if (fails >= 5) System.currentTimeMillis() + 30_000L else 0L
                if (lockUntil > 0L) lockoutUntilByPackage[pkgId] = lockUntil
                _decryptionState.value = DecryptionUiState.Failed(
                    message = e.message ?: "Decryption or signature verification failed.",
                    failedAttempts = fails,
                    lockoutUntilMs = lockUntil
                )
            }
        }
    }

    fun decryptLocalOutboxItem(item: OutboxItemEntity, passcode: String?) {
        viewModelScope.launch {
            _decryptionState.value = DecryptionUiState.Unlocking
            try {
                val decrypted = withContext(Dispatchers.IO) {
                    val ctFile = File(item.ciphertextFilePath)
                    if (!ctFile.exists()) error("Local ciphertext file no longer exists on device.")
                    val ctBytes = ctFile.readBytes()
                    val identities = keyVault.getAllLocalIdentities(currentUserId)
                    var lastErr: Exception? = null
                    var opened: DecryptedPackageResult? = null
                    for (idKey in identities) {
                        try {
                            opened = CipherRelayCryptoEngine.openPackage(
                                ciphertext = ctBytes,
                                canonicalManifestJson = item.manifestJson,
                                signatureB64 = item.signatureB64,
                                envelopesJson = item.envelopesJson,
                                recipientId = currentUserId,
                                recipientIdentity = idKey,
                                passcode = passcode?.trim()?.takeIf { it.isNotEmpty() }
                            )
                            break
                        } catch (e: Exception) {
                            lastErr = e
                        }
                    }
                    opened ?: throw (lastErr ?: IllegalStateException("Local decryption failed"))
                }
                _decryptionState.value = DecryptionUiState.Unlocked(
                    packageId = item.objectId,
                    result = decrypted
                )
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _decryptionState.value = DecryptionUiState.Failed(
                    message = e.message ?: "Unable to decrypt local outbox item",
                    failedAttempts = 1
                )
            }
        }
    }

    fun parseManifestSafe(manifestJson: String): ObjectManifest? =
        runCatching { ObjectManifest.fromJson(manifestJson) }.getOrNull()

    private fun <T> Flow<T>.toUiStreamState(label: String): StateFlow<UiStreamState<T>> =
        this.map<T, UiStreamState<T>> { UiStreamState.Success(it) }
            .catch { error ->
                val firestoreError = generateSequence(error) { it.cause }
                    .filterIsInstance<FirebaseFirestoreException>()
                    .firstOrNull()
                if (firestoreError == null && error is CancellationException) throw error
                val root = firestoreError ?: error
                Log.w(TAG, "Stream error on $label", root)
                emit(UiStreamState.Error(root.message ?: "Failed to load $label"))
            }
            .stateIn(
                scope = viewModelScope,
                started = SharingStarted.WhileSubscribed(STOP_TIMEOUT_MS),
                initialValue = UiStreamState.Loading
            )

    private fun unwrapAndRethrowIfCancelled(error: Throwable) {
        val firestoreError = generateSequence(error) { it.cause }
            .filterIsInstance<FirebaseFirestoreException>()
            .firstOrNull()
        if (firestoreError == null && error is CancellationException) throw error
    }

    override fun onCleared() {
        super.onCleared()
        resetDecryptionState()
    }

    companion object {
        private const val TAG = "CipherRelayVM"
        private const val STOP_TIMEOUT_MS = 5000L
        const val PRIVATE_OUTBOX_SENTINEL = "__PRIVATE_OUTBOX_ONLY__"

        private fun buildLocalSelfRecipient(state: LocalVaultState, uid: String): RecipientProfileDoc =
            RecipientProfileDoc(
                id = "self_local_vault",
                userId = uid,
                displayName = "Self Vault (${state.deviceName})",
                recipientUid = uid,
                publicEncKeyB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.encPublicKey),
                publicSignKeyB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.signPublicKey),
                verifiedFingerprint = state.activeIdentity.fingerprint,
                trustStatus = "VERIFIED",
                preferredChannels = listOf(DeliveryChannelType.RELAY_VAULT.name),
                channelPolicy = "FALLBACK",
                channelTargetsJson = "{}",
                groupName = "Self",
                defaultRecipient = true
            )

        private fun buildLocalDeviceDoc(state: LocalVaultState, uid: String): EnrolledDeviceDoc =
            EnrolledDeviceDoc(
                id = state.deviceId,
                userId = uid,
                deviceName = state.deviceName,
                publicEncKeyB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.encPublicKey),
                publicSignKeyB64 = CipherRelayCryptoEngine.toB64(state.activeIdentity.signPublicKey),
                fingerprint = state.activeIdentity.fingerprint,
                hardwareBacked = state.hardwareBacked,
                status = "ACTIVE"
            )
    }
}
