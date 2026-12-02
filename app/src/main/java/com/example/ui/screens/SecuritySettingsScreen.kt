package com.example.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.Logout
import androidx.compose.material.icons.filled.Autorenew
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.CloudQueue
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.HideImage
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material.icons.filled.OpenInNew
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Terminal
import androidx.compose.material.icons.filled.VpnKey
import androidx.compose.material3.Button
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.crypto.CipherRelayCryptoEngine
import com.example.crypto.SecurityProfileCatalog
import com.example.data.AudioEncodingFormat
import com.example.data.ImageStegoMethod
import com.example.data.IncomingAnimationStyle
import com.example.data.IncomingWindowSize
import com.example.data.IncomingWindowStyle
import com.example.data.MediaCipherAlgorithm
import com.example.delivery.DeliveryChannelType
import com.example.delivery.EncryptedDeliveryWorker
import com.example.ui.viewmodel.CipherRelayViewModel
import com.example.ui.viewmodel.UiStreamState
import kotlinx.coroutines.launch

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun SecuritySettingsScreen(
    viewModel: CipherRelayViewModel,
    onSignOut: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val vaultState by viewModel.vaultState.collectAsStateWithLifecycle()
    val securityConfig by viewModel.securityConfigState.collectAsStateWithLifecycle()
    val incomingSettings by viewModel.incomingSettings.collectAsStateWithLifecycle()
    val devicesState by viewModel.devicesState.collectAsStateWithLifecycle()
    val channelsState by viewModel.channelConfigsState.collectAsStateWithLifecycle()

    val activeProfile = remember(securityConfig.securityLevel) {
        SecurityProfileCatalog.get(securityConfig.securityLevel.toInt())
    }

    // Recovery & backup transient states
    var generatedRecoveryKey by remember { mutableStateOf("") }
    var exportedBackupBlob by remember { mutableStateOf("") }
    var restoreBackupInput by remember { mutableStateOf("") }
    var restoreSecretInput by remember { mutableStateOf("") }
    var backupFeedback by remember { mutableStateOf<String?>(null) }

    // Delivery adapter config states (secrets stored in Android Keystore, never Firestore!)
    var s3Endpoint by remember { mutableStateOf("") }
    var s3Bucket by remember { mutableStateOf("") }
    var s3Region by remember { mutableStateOf("us-east-1") }
    var s3AccessKey by remember { mutableStateOf("") }
    var s3SecretKey by remember { mutableStateOf("") }
    var telegramToken by remember { mutableStateOf("") }
    var matrixHomeUrl by remember { mutableStateOf("https://matrix.org") }
    var matrixToken by remember { mutableStateOf("") }
    var gmailToken by remember { mutableStateOf("") }

    // Environmental access policy inputs
    var wifiSsid by remember(securityConfig.trustedWifiSsid) { mutableStateOf(securityConfig.trustedWifiSsid.orEmpty()) }
    var allowedRegion by remember(securityConfig.allowedRegion) { mutableStateOf(securityConfig.allowedRegion.orEmpty()) }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        contentPadding = PaddingValues(top = 10.dp, bottom = 36.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Column(
                modifier = Modifier.fillMaxWidth().widthIn(max = 680.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Security & Channels",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                if (!viewModel.isCloudAuthenticated) {
                    Surface(
                        shape = MaterialTheme.shapes.medium,
                        color = MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.55f),
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f), MaterialTheme.shapes.medium)
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = "Offline Local Vault Mode",
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = "All encryption & decryption run on-device. Sign in with Google to enable Cloud Relay & peer directory.",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            Spacer(modifier = Modifier.size(8.dp))
                            Button(onClick = onSignOut) {
                                Text("Sign In")
                            }
                        }
                    }
                }
                Text(
                    text = "Security Profiles 1–10, hardware-backed keys, recovery, environmental policies, and official delivery adapters.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // --- 0. Incoming Experience (Automatic Opened Foreground Windows) ---
        item {
            SectionCard(
                title = "Incoming Experience",
                icon = Icons.Filled.OpenInNew
            ) {
                Text(
                    text = "Replaces top-of-screen notification dropdowns with an automatically opened foreground viewer. Dismiss anytime by sliding left.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                ToggleRow(
                    label = "Automatically open incoming content window",
                    checked = incomingSettings.autoOpenIncoming,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(autoOpenIncoming = enabled) }
                    }
                )
                ToggleRow(
                    label = "Only automatically open trusted/verified contacts",
                    checked = incomingSettings.trustedSendersOnly,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(trustedSendersOnly = enabled) }
                    }
                )
                ToggleRow(
                    label = "Automatically open encrypted payloads",
                    checked = incomingSettings.autoOpenEncrypted,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(autoOpenEncrypted = enabled) }
                    }
                )
                ToggleRow(
                    label = "Automatically open steganographic media",
                    checked = incomingSettings.autoOpenStego,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(autoOpenStego = enabled) }
                    }
                )
                ToggleRow(
                    label = "Group multiple incoming items in queue",
                    checked = incomingSettings.groupMultipleIncoming,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(groupMultipleIncoming = enabled) }
                    }
                )

                Text("AUTO-OPEN CONTENT TYPES", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    FilterChip(
                        selected = incomingSettings.autoOpenPhotos,
                        onClick = { viewModel.updateIncomingSettings { it.copy(autoOpenPhotos = !it.autoOpenPhotos) } },
                        label = { Text("Photos") }
                    )
                    FilterChip(
                        selected = incomingSettings.autoOpenAudio,
                        onClick = { viewModel.updateIncomingSettings { it.copy(autoOpenAudio = !it.autoOpenAudio) } },
                        label = { Text("Audio") }
                    )
                    FilterChip(
                        selected = incomingSettings.autoOpenMessages,
                        onClick = { viewModel.updateIncomingSettings { it.copy(autoOpenMessages = !it.autoOpenMessages) } },
                        label = { Text("Messages") }
                    )
                    FilterChip(
                        selected = incomingSettings.autoOpenFiles,
                        onClick = { viewModel.updateIncomingSettings { it.copy(autoOpenFiles = !it.autoOpenFiles) } },
                        label = { Text("Files") }
                    )
                }

                Text("WINDOW LAYOUT STYLE", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    IncomingWindowStyle.entries.forEach { style ->
                        FilterChip(
                            selected = incomingSettings.windowStyle == style,
                            onClick = { viewModel.updateIncomingSettings { it.copy(windowStyle = style) } },
                            label = { Text(style.label) },
                            modifier = Modifier.testTag("window_style_${style.name.lowercase()}")
                        )
                    }
                }

                Text("WINDOW SIZE & ANIMATION", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    IncomingWindowSize.entries.forEach { sz ->
                        FilterChip(
                            selected = incomingSettings.windowSize == sz,
                            onClick = { viewModel.updateIncomingSettings { it.copy(windowSize = sz) } },
                            label = { Text(sz.label) }
                        )
                    }
                    IncomingAnimationStyle.entries.forEach { anim ->
                        FilterChip(
                            selected = incomingSettings.animationStyle == anim,
                            onClick = { viewModel.updateIncomingSettings { it.copy(animationStyle = anim) } },
                            label = { Text(anim.label) }
                        )
                    }
                }

                Text("AUTO-CLOSE TIMER", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Manual", 10 to "10s", 30 to "30s", 60 to "60s").forEach { (secs, label) ->
                        FilterChip(
                            selected = incomingSettings.autoCloseAfterSeconds == secs,
                            onClick = { viewModel.updateIncomingSettings { it.copy(autoCloseAfterSeconds = secs) } },
                            label = { Text(label) }
                        )
                    }
                }
            }
        }

        // --- 0B. Steganography, Media Encryption & Capture Protection ---
        item {
            SectionCard(
                title = "Steganography & Capture Protection",
                icon = Icons.Filled.HideImage
            ) {
                Text("DEFAULT MEDIA CIPHER (INDEPENDENT OF STEGO)", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    MediaCipherAlgorithm.entries.forEach { alg ->
                        FilterChip(
                            selected = incomingSettings.defaultMediaCipher == alg,
                            onClick = { viewModel.updateIncomingSettings { it.copy(defaultMediaCipher = alg) } },
                            label = { Text(alg.displayName) }
                        )
                    }
                }

                ToggleRow(
                    label = "Auto-select optimal image stego engine",
                    checked = incomingSettings.autoSelectStegoEngine,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(autoSelectStegoEngine = enabled) }
                    }
                )
                if (!incomingSettings.autoSelectStegoEngine) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        ImageStegoMethod.entries.forEach { method ->
                            FilterChip(
                                selected = incomingSettings.preferredImageStego == method,
                                onClick = { viewModel.updateIncomingSettings { it.copy(preferredImageStego = method) } },
                                label = { Text(method.displayName) }
                            )
                        }
                    }
                }

                Text("DEFAULT AUDIO ENCODING FORMAT", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(
                        AudioEncodingFormat.WAV_LSB,
                        AudioEncodingFormat.IMAGE_MATRIX,
                        AudioEncodingFormat.DTMF_WAV,
                        AudioEncodingFormat.BFSK_WAV,
                        AudioEncodingFormat.BPSK_WAV,
                        AudioEncodingFormat.QAM4_WAV,
                        AudioEncodingFormat.HEX_TEXT,
                        AudioEncodingFormat.MORSE_TEXT
                    ).forEach { fmt ->
                        FilterChip(
                            selected = incomingSettings.preferredAudioFormat == fmt,
                            onClick = { viewModel.updateIncomingSettings { it.copy(preferredAudioFormat = fmt) } },
                            label = { Text(fmt.displayName) }
                        )
                    }
                }

                ToggleRow(
                    label = "Reed-Solomon GF(256) Error Correction",
                    checked = incomingSettings.enableReedSolomonEcc,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(enableReedSolomonEcc = enabled) }
                    }
                )
                ToggleRow(
                    label = "Verify stego extraction before sending",
                    checked = incomingSettings.verifyExtractionBeforeSend,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(verifyExtractionBeforeSend = enabled) }
                    }
                )
                ToggleRow(
                    label = "Block OS screenshots on stego secrets (FLAG_SECURE)",
                    checked = incomingSettings.flagSecureOnStego,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(flagSecureOnStego = enabled) }
                    }
                )
                ToggleRow(
                    label = "Revert to normal cover on capture / pause / save",
                    checked = incomingSettings.revertToCoverOnCaptureAttempt,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(revertToCoverOnCaptureAttempt = enabled) }
                    }
                )
                ToggleRow(
                    label = "One-time viewing for steganographic secrets",
                    checked = incomingSettings.oneTimeStegoViewing,
                    onCheckedChange = { enabled ->
                        viewModel.updateIncomingSettings { it.copy(oneTimeStegoViewing = enabled) }
                    }
                )

                Text("STEGO SECRET VIEWING EXPIRY", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    listOf(0 to "Until closed", 15 to "15s", 30 to "30s", 60 to "60s").forEach { (secs, label) ->
                        FilterChip(
                            selected = incomingSettings.stegoViewExpirySeconds == secs,
                            onClick = { viewModel.updateIncomingSettings { it.copy(stegoViewExpirySeconds = secs) } },
                            label = { Text(label) }
                        )
                    }
                }

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.tertiaryContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Platform honesty: FLAG_SECURE & Android 14+ ScreenCaptureCallback prevent OS screenshots, hide app-switcher previews, and revert to the sanitized normal cover on save/capture. No software can stop an external physical camera or a compromised/rooted OS.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.padding(10.dp)
                    )
                }
            }
        }

        // --- 1. Security Profiles 1-10 ---
        item {
            SectionCard(
                title = "Security Profile (Level ${activeProfile.level} — ${activeProfile.title})",
                icon = Icons.Filled.Shield
            ) {
                FlowRow(
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    SecurityProfileCatalog.profiles.forEach { profile ->
                        FilterChip(
                            selected = profile.level == activeProfile.level,
                            onClick = { viewModel.selectSecurityProfileLevel(profile.level) },
                            label = { Text("L${profile.level}") },
                            modifier = Modifier.testTag("profile_level_${profile.level}")
                        )
                    }
                }

                Text(
                    text = activeProfile.summary,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurface
                )

                activeProfile.guarantees.forEach { g ->
                    Text(
                        text = "• $g",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                }

                Surface(
                    shape = RoundedCornerShape(10.dp),
                    color = MaterialTheme.colorScheme.tertiaryContainer,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text(
                        text = "Limitations: ${activeProfile.limitations}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onTertiaryContainer,
                        modifier = Modifier.padding(10.dp)
                    )
                }

                // Granular Policy Toggles (configured once, enforced automatically)
                ToggleRow(
                    label = "Strip EXIF GPS & Camera Metadata",
                    checked = securityConfig.stripExif,
                    onCheckedChange = { viewModel.updateSecurityConfig(securityConfig.copy(stripExif = it)) }
                )
                ToggleRow(
                    label = "Require Verified Recipient Key Fingerprints",
                    checked = securityConfig.requireVerifiedKeys,
                    onCheckedChange = { viewModel.updateSecurityConfig(securityConfig.copy(requireVerifiedKeys = it)) }
                )
                ToggleRow(
                    label = "Auto-Generate 140-Bit Argon2id Passcode",
                    checked = securityConfig.requirePasscode,
                    onCheckedChange = { viewModel.updateSecurityConfig(securityConfig.copy(requirePasscode = it)) }
                )
                ToggleRow(
                    label = "Biometric / Device Credential Unlock Gate",
                    checked = securityConfig.requireBiometric,
                    onCheckedChange = { viewModel.updateSecurityConfig(securityConfig.copy(requireBiometric = it)) }
                )
                ToggleRow(
                    label = "Single-Use Access Token",
                    checked = securityConfig.singleUseToken,
                    onCheckedChange = { viewModel.updateSecurityConfig(securityConfig.copy(singleUseToken = it)) }
                )
            }
        }

        // --- 2. Identity Keys, Rotation & Enrolled Devices ---
        item {
            SectionCard(
                title = "Cryptographic Identity & Devices",
                icon = Icons.Filled.Key
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("USER DIRECTORY UID", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            IconButton(
                                onClick = { copyToClipboard(context, "CipherRelay UID", viewModel.currentUserId) },
                                modifier = Modifier.size(32.dp)
                            ) {
                                Icon(Icons.Filled.ContentCopy, contentDescription = "Copy UID", modifier = Modifier.size(16.dp))
                            }
                        }
                        Text(viewModel.currentUserId, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurface)

                        Spacer(modifier = Modifier.height(4.dp))
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text("BLAKE2B-256 KEY FINGERPRINT (v${vaultState.activeIdentity.keyVersion})", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            IconButton(
                                onClick = { copyToClipboard(context, "Key Fingerprint", vaultState.activeIdentity.fingerprint) },
                                modifier = Modifier.size(32.dp)
                            ) {
                                Icon(Icons.Filled.ContentCopy, contentDescription = "Copy fingerprint", modifier = Modifier.size(16.dp))
                            }
                        }
                        Text(vaultState.activeIdentity.fingerprint, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.primary)
                        Text(
                            text = if (vaultState.hardwareBacked) "Android Keystore Hardware-Wrapped AES-256-GCM" else "Software Keystore Wrapping",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.secondary
                        )
                    }
                }

                OutlinedButton(
                    onClick = { viewModel.rotateIdentityKeys() },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("rotate_keys_button")
                ) {
                    Icon(Icons.Filled.Autorenew, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.size(8.dp))
                    Text("Rotate X25519 + Ed25519 Key Pairs")
                }

                val devices = (devicesState as? UiStreamState.Success)?.data.orEmpty()
                if (devices.isNotEmpty()) {
                    Text("ENROLLED DEVICES", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    devices.forEach { dev ->
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(dev.deviceName, style = MaterialTheme.typography.bodyMedium)
                                Text(
                                    text = "${dev.status} · ${dev.fingerprint.take(14)}…",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = if (dev.status == "REVOKED") MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.secondary
                                )
                            }
                            if (dev.status != "REVOKED") {
                                OutlinedButton(onClick = { viewModel.revokeDevice(dev.id) }) {
                                    Icon(Icons.Filled.Block, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(14.dp))
                                    Spacer(modifier = Modifier.size(4.dp))
                                    Text("Revoke", color = MaterialTheme.colorScheme.error)
                                }
                            }
                        }
                    }
                }
            }
        }

        // --- 3. Encrypted Identity Backup & Key Recovery ---
        item {
            SectionCard(
                title = "Key Backup & Recovery (Zero Master Key)",
                icon = Icons.Filled.VpnKey
            ) {
                Text(
                    text = "CipherRelay has no server master key. Losing all authorized devices and recovery secrets permanently renders encrypted data unrecoverable.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                Button(
                    onClick = {
                        scope.launch {
                            val recoveryKey = CipherRelayCryptoEngine.generateRecoveryKey()
                            val res = viewModel.exportEncryptedIdentityBackup(recoveryKey)
                            if (res.isSuccess) {
                                generatedRecoveryKey = recoveryKey
                                exportedBackupBlob = res.getOrThrow()
                                backupFeedback = "Encrypted identity backup created. Store recovery key and backup blob separately offline."
                            } else {
                                backupFeedback = res.exceptionOrNull()?.message
                            }
                        }
                    },
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("export_recovery_backup_button")
                ) {
                    Text("Generate 256-Bit Recovery Key & Encrypted Backup")
                }

                if (generatedRecoveryKey.isNotBlank()) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text("RECOVERY KEY (STORE OFFLINE):", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
                            Text(generatedRecoveryKey, style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurface)
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                OutlinedButton(onClick = { copyToClipboard(context, "Recovery Key", generatedRecoveryKey) }) {
                                    Text("Copy Key")
                                }
                                OutlinedButton(onClick = { copyToClipboard(context, "Encrypted Backup JSON", exportedBackupBlob) }) {
                                    Text("Copy Backup")
                                }
                            }
                        }
                    }
                }

                OutlinedTextField(
                    value = restoreBackupInput,
                    onValueChange = { restoreBackupInput = it },
                    label = { Text("Paste Encrypted Identity Backup JSON") },
                    maxLines = 3,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedTextField(
                    value = restoreSecretInput,
                    onValueChange = { restoreSecretInput = it },
                    label = { Text("Recovery Key") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
                OutlinedButton(
                    onClick = {
                        scope.launch {
                            val res = viewModel.restoreEncryptedIdentityBackup(restoreBackupInput.trim(), restoreSecretInput.trim())
                            backupFeedback = if (res.isSuccess) {
                                "Identity restored and re-enrolled on this device."
                            } else {
                                "Restore failed: ${res.exceptionOrNull()?.message}"
                            }
                        }
                    },
                    enabled = restoreBackupInput.isNotBlank() && restoreSecretInput.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Restore Identity from Encrypted Backup")
                }

                if (backupFeedback != null) {
                    Text(backupFeedback ?: "", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                }
            }
        }

        // --- 4. Opt-In Environmental Access Policies ---
        item {
            SectionCard(
                title = "Environmental Access Policies (Opt-In)",
                icon = Icons.Filled.LocationOn
            ) {
                Text(
                    text = "Environmental conditions act solely as optional authorization policies—never as cryptographic entropy. Legitimate users retain an independent secret fallback if GPS or network info is unavailable.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                ToggleRow(
                    label = "Enable Environmental Context Gate",
                    checked = securityConfig.contextPolicyEnabled,
                    onCheckedChange = {
                        viewModel.updateSecurityConfig(securityConfig.copy(contextPolicyEnabled = it))
                    }
                )
                if (securityConfig.contextPolicyEnabled) {
                    OutlinedTextField(
                        value = wifiSsid,
                        onValueChange = { wifiSsid = it },
                        label = { Text("Trusted Wi-Fi SSID (optional)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    OutlinedTextField(
                        value = allowedRegion,
                        onValueChange = { allowedRegion = it },
                        label = { Text("Allowed ISO Region Code (e.g. US, DE)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )
                    Button(
                        onClick = {
                            viewModel.updateSecurityConfig(
                                securityConfig.copy(
                                    trustedWifiSsid = wifiSsid.trim().takeIf { it.isNotBlank() },
                                    allowedRegion = allowedRegion.trim().takeIf { it.isNotBlank() }
                                )
                            )
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Save Context Policy")
                    }
                }
            }
        }

        // --- 5. Multi-Channel Delivery & S3 Storage Adapters ---
        item {
            val savedConfigs = (channelsState as? UiStreamState.Success)?.data.orEmpty()
            SectionCard(
                title = "Encrypted Storage & Delivery Adapters",
                icon = Icons.Filled.CloudQueue
            ) {
                Text(
                    text = "Adapters use official TLS 1.3 APIs and never transmit plaintext media or unlock passcodes. Provider tokens are wrapped locally in Android Keystore.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                // Status summary chips
                FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    listOf(
                        "Relay Vault" to true,
                        "S3 Storage" to viewModel.hasStoredSecret(EncryptedDeliveryWorker.SECRET_S3_ACCESS_KEY),
                        "Telegram" to viewModel.hasStoredSecret(EncryptedDeliveryWorker.SECRET_TELEGRAM_BOT_TOKEN),
                        "Matrix" to viewModel.hasStoredSecret(EncryptedDeliveryWorker.SECRET_MATRIX_TOKEN),
                        "Gmail" to viewModel.hasStoredSecret(EncryptedDeliveryWorker.SECRET_GMAIL_OAUTH_TOKEN),
                        "WhatsApp" to viewModel.hasStoredSecret(EncryptedDeliveryWorker.SECRET_WHATSAPP_TOKEN),
                        "Messenger" to viewModel.hasStoredSecret(EncryptedDeliveryWorker.SECRET_MESSENGER_TOKEN)
                    ).forEach { (label, configured) ->
                        Surface(
                            shape = RoundedCornerShape(8.dp),
                            color = if (configured) MaterialTheme.colorScheme.secondaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh
                        ) {
                            Text(
                                text = if (configured) "$label · Ready" else "$label · Unconfigured",
                                style = MaterialTheme.typography.labelSmall,
                                color = if (configured) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.onSurfaceVariant,
                                modifier = Modifier.padding(horizontal = 8.dp, vertical = 4.dp)
                            )
                        }
                    }
                }

                // S3-Compatible Object Storage (MinIO / R2 / S3 / B2)
                Text("S3-COMPATIBLE OBJECT STORAGE (SIGV4)", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                OutlinedTextField(value = s3Endpoint, onValueChange = { s3Endpoint = it }, label = { Text("HTTPS Endpoint (e.g. https://s3.amazonaws.com)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(value = s3Bucket, onValueChange = { s3Bucket = it }, label = { Text("Bucket") }, singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(value = s3Region, onValueChange = { s3Region = it }, label = { Text("Region") }, singleLine = true, modifier = Modifier.weight(1f))
                }
                OutlinedTextField(value = s3AccessKey, onValueChange = { s3AccessKey = it }, label = { Text("Access Key ID (Keystore)") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = s3SecretKey, onValueChange = { s3SecretKey = it }, label = { Text("Secret Access Key (Keystore)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedButton(
                    onClick = {
                        viewModel.saveChannelAdapterConfig(
                            channelType = DeliveryChannelType.S3_STORAGE,
                            enabled = true,
                            priority = 1,
                            endpointUrl = s3Endpoint,
                            bucketName = s3Bucket,
                            region = s3Region,
                            senderAddress = null,
                            secretsToStore = mapOf(
                                EncryptedDeliveryWorker.SECRET_S3_ACCESS_KEY to s3AccessKey,
                                EncryptedDeliveryWorker.SECRET_S3_SECRET_KEY to s3SecretKey
                            )
                        )
                        s3AccessKey = ""; s3SecretKey = ""
                    },
                    enabled = s3Endpoint.startsWith("https://") && s3Bucket.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Save S3 Storage Adapter")
                }

                // Matrix + Telegram + Gmail quick credentials
                Text("OFFICIAL MESSAGING ADAPTERS", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                OutlinedTextField(value = matrixHomeUrl, onValueChange = { matrixHomeUrl = it }, label = { Text("Matrix Homeserver URL") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = matrixToken, onValueChange = { matrixToken = it }, label = { Text("Matrix Access Token (Keystore)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = telegramToken, onValueChange = { telegramToken = it }, label = { Text("Telegram Bot Token (Keystore)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedTextField(value = gmailToken, onValueChange = { gmailToken = it }, label = { Text("Gmail OAuth Token (gmail.send scope)") }, visualTransformation = PasswordVisualTransformation(), singleLine = true, modifier = Modifier.fillMaxWidth())
                OutlinedButton(
                    onClick = {
                        if (matrixToken.isNotBlank()) {
                            viewModel.saveChannelAdapterConfig(
                                channelType = DeliveryChannelType.MATRIX,
                                enabled = true,
                                priority = 2,
                                endpointUrl = matrixHomeUrl,
                                bucketName = null,
                                region = null,
                                senderAddress = null,
                                secretsToStore = mapOf(EncryptedDeliveryWorker.SECRET_MATRIX_TOKEN to matrixToken)
                            )
                            matrixToken = ""
                        }
                        if (telegramToken.isNotBlank()) {
                            viewModel.saveChannelAdapterConfig(
                                channelType = DeliveryChannelType.TELEGRAM,
                                enabled = true,
                                priority = 3,
                                endpointUrl = null,
                                bucketName = null,
                                region = null,
                                senderAddress = null,
                                secretsToStore = mapOf(EncryptedDeliveryWorker.SECRET_TELEGRAM_BOT_TOKEN to telegramToken)
                            )
                            telegramToken = ""
                        }
                        if (gmailToken.isNotBlank()) {
                            viewModel.saveChannelAdapterConfig(
                                channelType = DeliveryChannelType.GMAIL,
                                enabled = true,
                                priority = 4,
                                endpointUrl = null,
                                bucketName = null,
                                region = null,
                                senderAddress = null,
                                secretsToStore = mapOf(EncryptedDeliveryWorker.SECRET_GMAIL_OAUTH_TOKEN to gmailToken)
                            )
                            gmailToken = ""
                        }
                    },
                    enabled = matrixToken.isNotBlank() || telegramToken.isNotBlank() || gmailToken.isNotBlank(),
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Text("Save Messaging Credentials (${savedConfigs.size} active)")
                }
            }
        }

        // --- 6. Open-Source Engines, Diagnostics & Security Boundaries ---
        item {
            SectionCard(
                title = "Open-Source Engines & Diagnostics",
                icon = Icons.Filled.Terminal
            ) {
                Text(
                    text = "• BouncyCastle bcprov-jdk18on (MIT): XChaCha20-Poly1305, X25519, Ed25519, Argon2id, HKDF-SHA256, BLAKE2b\n• Android JCA: AES-256-GCM & Android Keystore hardware key wrapping\n• ZXing Core 3.5.3 (Apache 2.0): QR Pairing Codec & Reed-Solomon GF(256) ECC\n• Modular Image Stego Adapters: Adaptive Edge LSB, High-Capacity LSB, 8x8 DCT Mid-Freq, 2D Haar DWT Wavelet\n• 12 Audio & Numeric Encodings: WAV LSB, Audio→PNG Matrix, Spectrogram PNG, DTMF, BFSK, BPSK, 4-QAM, Morse, Hex, Binary, Base64, Echo Hiding\n• Cloud Backup Hardening: Keystore vault, Room DB, outbox & preferences excluded in backup_rules.xml & data_extraction_rules.xml",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        // --- 7. Threat Model & Honest Cryptographic Limitations ---
        item {
            SectionCard(
                title = "Threat Model & Security Boundaries",
                icon = Icons.Filled.Security
            ) {
                Text(
                    text = "Protected: Compromised cloud storage, tampered ciphertext, modified manifests, spoofed senders, unauthorized recipients, and weak-passphrase brute force (Argon2id).",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.secondary
                )
                Text(
                    text = "Not solved by app-layer encryption: Compromised/rooted sender or recipient devices, screen recording or photographing decrypted content, messaging provider transport metadata, or non-erasable copies already decrypted by a recipient. Offline file sealing does not provide interactive Double Ratchet forward secrecy.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                OutlinedButton(
                    onClick = onSignOut,
                    modifier = Modifier
                        .fillMaxWidth()
                        .testTag("sign_out_button")
                ) {
                    Icon(Icons.AutoMirrored.Filled.Logout, contentDescription = null, modifier = Modifier.size(18.dp))
                    Spacer(modifier = Modifier.size(8.dp))
                    Text(if (viewModel.isCloudAuthenticated) "Sign Out" else "Switch to Google Sign-In")
                }
            }
        }
    }
}

@Composable
private fun SectionCard(
    title: String,
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    content: @Composable () -> Unit
) {
    Surface(
        shape = MaterialTheme.shapes.large,
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier
            .fillMaxWidth()
            .widthIn(max = 680.dp)
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.large)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(20.dp))
                Text(text = title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
            }
            content()
        }
    }
}

@Composable
private fun ToggleRow(
    label: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(text = label, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = onCheckedChange)
    }
}

private fun copyToClipboard(context: Context, label: String, text: String) {
    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
    cb.setPrimaryClip(ClipData.newPlainText(label, text))
}
