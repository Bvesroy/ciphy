package com.example.ui.screens

import android.content.Intent
import android.graphics.BitmapFactory
import android.media.MediaPlayer
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Download
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Html
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.Verified
import androidx.compose.material.icons.outlined.AudioFile
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.Inbox
import androidx.compose.material.icons.outlined.Outbox
import androidx.compose.material.icons.outlined.PhotoCamera
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.core.content.FileProvider
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.crypto.EnvironmentalSnapshot
import com.example.data.EncryptedPackageDoc
import com.example.data.local.OutboxItemEntity
import com.example.ui.viewmodel.CipherRelayViewModel
import com.example.ui.viewmodel.DecryptionUiState
import com.example.ui.viewmodel.UiStreamState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ActivityAndDecryptScreen(
    viewModel: CipherRelayViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    val outboxItems by viewModel.outboxItems.collectAsStateWithLifecycle()
    val inboxState by viewModel.inboxPackagesState.collectAsStateWithLifecycle()
    val decryptionState by viewModel.decryptionState.collectAsStateWithLifecycle()
    val securityConfig by viewModel.securityConfigState.collectAsStateWithLifecycle()

    var selectedTab by remember { mutableIntStateOf(0) } // 0 = Outbox Activity, 1 = Recipient Inbox
    var inspectingOutbox by remember { mutableStateOf<OutboxItemEntity?>(null) }
    var inspectingInbox by remember { mutableStateOf<EncryptedPackageDoc?>(null) }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 680.dp)
        ) {
            Text(
                text = "Activity & Decrypt",
                style = MaterialTheme.typography.headlineMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
            Spacer(modifier = Modifier.height(10.dp))

            SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                SegmentedButton(
                    selected = selectedTab == 0,
                    onClick = { selectedTab = 0 },
                    shape = SegmentedButtonDefaults.itemShape(0, 2),
                    modifier = Modifier.testTag("tab_outbox_activity")
                ) {
                    Text("Outbox (${outboxItems.size})")
                }
                val inboxCount = (inboxState as? UiStreamState.Success)?.data?.size ?: 0
                SegmentedButton(
                    selected = selectedTab == 1,
                    onClick = { selectedTab = 1 },
                    shape = SegmentedButtonDefaults.itemShape(1, 2),
                    modifier = Modifier.testTag("tab_recipient_inbox")
                ) {
                    Text("Inbox ($inboxCount)")
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            if (selectedTab == 0) {
                if (outboxItems.isEmpty()) {
                    EmptyVaultState(
                        icon = Icons.Outlined.Outbox,
                        title = "Encrypted Outbox Empty",
                        subtitle = "Captured photos, audio, and files appear here with live encryption, storage, and multi-channel delivery telemetry."
                    )
                } else {
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        contentPadding = PaddingValues(bottom = 24.dp)
                    ) {
                        items(outboxItems, key = { it.objectId }) { item ->
                            OutboxActivityCard(
                                item = item,
                                onClick = {
                                    viewModel.resetDecryptionState()
                                    inspectingOutbox = item
                                }
                            )
                        }
                    }
                }
            } else {
                when (val state = inboxState) {
                    is UiStreamState.Loading -> {
                        Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                            CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                        }
                    }
                    is UiStreamState.Error -> {
                        Surface(
                            shape = MaterialTheme.shapes.medium,
                            color = MaterialTheme.colorScheme.errorContainer,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = state.message,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onErrorContainer,
                                modifier = Modifier.padding(14.dp)
                            )
                        }
                    }
                    is UiStreamState.Success -> {
                        if (state.data.isEmpty()) {
                            EmptyVaultState(
                                icon = Icons.Outlined.Inbox,
                                title = "No Incoming Encrypted Packages",
                                subtitle = "Packages addressed to your verified public key (including Self-Relay captures) appear here for local decryption."
                            )
                        } else {
                            LazyColumn(
                                verticalArrangement = Arrangement.spacedBy(10.dp),
                                contentPadding = PaddingValues(bottom = 24.dp)
                            ) {
                                items(state.data, key = { it.id.ifBlank { it.objectId } }) { pkg ->
                                    InboxPackageCard(
                                        pkg = pkg,
                                        onClick = {
                                            viewModel.resetDecryptionState()
                                            inspectingInbox = pkg
                                        }
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // --- Outbox Inspector Sheet (Non-Interrupting) ---
    val activeOutbox = inspectingOutbox
    if (activeOutbox != null) {
        ModalBottomSheet(
            onDismissRequest = {
                viewModel.resetDecryptionState()
                inspectingOutbox = null
            },
            containerColor = MaterialTheme.colorScheme.surfaceContainer
        ) {
            OutboxInspectorContent(
                item = activeOutbox,
                decryptionState = decryptionState,
                onDecryptLocal = { passcode ->
                    viewModel.decryptLocalOutboxItem(activeOutbox, passcode)
                },
                onRetry = { viewModel.retryOutboxItem(activeOutbox.objectId) },
                onRevoke = {
                    viewModel.revokeOutboxItem(activeOutbox.objectId)
                    inspectingOutbox = null
                },
                onExportHtml = {
                    scope.launch {
                        val exported = viewModel.exportOfflineHtmlBundle(activeOutbox)
                        if (exported != null) {
                            val uri = FileProvider.getUriForFile(
                                context,
                                "${context.packageName}.fileprovider",
                                exported
                            )
                            val shareIntent = Intent(Intent.ACTION_SEND).apply {
                                type = "text/html"
                                putExtra(Intent.EXTRA_STREAM, uri)
                                addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                            }
                            context.startActivity(Intent.createChooser(shareIntent, "Export Encrypted HTML Package"))
                        }
                    }
                }
            )
        }
    }

    // --- Recipient Local Decryption Sheet ---
    val activeInbox = inspectingInbox
    if (activeInbox != null) {
        ModalBottomSheet(
            onDismissRequest = {
                viewModel.resetDecryptionState()
                inspectingInbox = null
            },
            containerColor = MaterialTheme.colorScheme.surfaceContainer
        ) {
            RecipientDecryptSheetContent(
                pkg = activeInbox,
                decryptionState = decryptionState,
                requireBiometric = securityConfig.requireBiometric || activeInbox.securityLevel >= 6L,
                onUnlock = { passcode ->
                    val runDecrypt = {
                        viewModel.decryptRemotePackage(
                            pkg = activeInbox,
                            passcode = passcode,
                            envSnapshot = EnvironmentalSnapshot(
                                currentRegionCode = Locale.getDefault().country
                            )
                        )
                    }
                    if (securityConfig.requireBiometric || activeInbox.securityLevel >= 6L) {
                        authenticateWithBiometricsIfAvailable(
                            activity = context as? FragmentActivity,
                            onSuccess = runDecrypt,
                            onFallback = runDecrypt
                        )
                    } else {
                        runDecrypt()
                    }
                }
            )
        }
    }
}

@Composable
private fun OutboxActivityCard(
    item: OutboxItemEntity,
    onClick: () -> Unit
) {
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.medium)
            .clip(MaterialTheme.shapes.medium)
            .clickable(onClick = onClick)
            .testTag("outbox_item_${item.objectId}")
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = captureIconFor(item.captureType),
                        contentDescription = item.captureType,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(20.dp)
                    )
                    Column {
                        Text(
                            text = "${item.captureType} · Level ${item.securityLevel}",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = formatTimestamp(item.createdAtMs),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                PipelineStateBadge(state = item.state)
            }

            Text(
                text = "Recipients: ${item.recipientNamesCsv.ifBlank { "Private Outbox" }}",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = "Storage: ${item.storageMode} (${formatBytes(item.ciphertextSizeBytes)})",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                if (item.expiresAtMs > 0L) {
                    Text(
                        text = formatExpiryLabel(item.expiresAtMs),
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.tertiary
                    )
                }
            }

            if (item.deliveredChannelsCsv.isNotBlank()) {
                Text(
                    text = "Channels: ${item.deliveredChannelsCsv}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.secondary
                )
            }
            if (item.lastError.isNotBlank()) {
                Text(
                    text = item.lastError,
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.error,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis
                )
            }
        }
    }
}

@Composable
private fun InboxPackageCard(
    pkg: EncryptedPackageDoc,
    onClick: () -> Unit
) {
    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.medium)
            .clip(MaterialTheme.shapes.medium)
            .clickable(onClick = onClick)
            .testTag("inbox_package_${pkg.objectId}")
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = captureIconFor(pkg.captureType),
                        contentDescription = pkg.captureType,
                        tint = MaterialTheme.colorScheme.secondary,
                        modifier = Modifier.size(20.dp)
                    )
                    Column {
                        Text(
                            text = "${pkg.captureType} · L${pkg.securityLevel} Encrypted",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = pkg.objectId,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
                PipelineStateBadge(state = pkg.deliveryStatus)
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Text(
                    text = if (pkg.passcodeRequired) "Key + Passcode Required" else "Recipient Key Envelope",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (pkg.passcodeRequired) MaterialTheme.colorScheme.tertiary else MaterialTheme.colorScheme.primary
                )
                Text(
                    text = formatBytes(pkg.ciphertextSizeBytes),
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }
    }
}

@Composable
private fun OutboxInspectorContent(
    item: OutboxItemEntity,
    decryptionState: DecryptionUiState,
    onDecryptLocal: (String?) -> Unit,
    onRetry: () -> Unit,
    onRevoke: () -> Unit,
    onExportHtml: () -> Unit
) {
    var passcodeInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Encrypted Package Inspector",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            PipelineStateBadge(state = item.state)
        }

        Surface(
            shape = MaterialTheme.shapes.small,
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("OBJECT ID: ${item.objectId}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                Text("BLAKE2B-256: ${item.ciphertextHashB64.take(36)}…", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                Text("ED25519 SIG: ${item.signatureB64.take(36)}…", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.secondary)
                Text("PROFILE: Level ${item.securityLevel} · ${item.storageMode}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurface)
                if (item.storageUrl.isNotBlank()) {
                    Text("STORAGE URL: ${item.storageUrl}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
        }

        // Local decrypt preview
        if (decryptionState is DecryptionUiState.Unlocked) {
            DecryptedContentViewer(state = decryptionState)
        } else {
            if (item.passcodeRequired) {
                OutlinedTextField(
                    value = passcodeInput,
                    onValueChange = { passcodeInput = it },
                    label = { Text("Out-of-Band Passcode") },
                    visualTransformation = PasswordVisualTransformation(),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )
            }
            if (decryptionState is DecryptionUiState.Failed) {
                Text(
                    text = decryptionState.message,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.error
                )
            }
            Button(
                onClick = { onDecryptLocal(passcodeInput.takeIf { it.isNotBlank() }) },
                modifier = Modifier
                    .fillMaxWidth()
                    .testTag("local_decrypt_button")
            ) {
                Icon(Icons.Filled.LockOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                Spacer(modifier = Modifier.size(8.dp))
                Text("Decrypt Locally & Verify Signature")
            }
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            OutlinedButton(
                onClick = onExportHtml,
                modifier = Modifier
                    .weight(1f)
                    .testTag("export_html_bundle_button")
            ) {
                Icon(Icons.Filled.Html, contentDescription = null, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.size(4.dp))
                Text("HTML Bundle", maxLines = 1)
            }
            if (item.state == "FAILED" || item.state == "RETRYING" || item.state == "ENCRYPTED") {
                OutlinedButton(
                    onClick = onRetry,
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                    Spacer(modifier = Modifier.size(4.dp))
                    Text("Retry", maxLines = 1)
                }
            }
            OutlinedButton(
                onClick = onRevoke,
                modifier = Modifier.weight(1f)
            ) {
                Icon(Icons.Filled.Block, contentDescription = null, tint = MaterialTheme.colorScheme.error, modifier = Modifier.size(16.dp))
                Spacer(modifier = Modifier.size(4.dp))
                Text("Revoke", color = MaterialTheme.colorScheme.error, maxLines = 1)
            }
        }
        Spacer(modifier = Modifier.height(20.dp))
    }
}

@Composable
private fun RecipientDecryptSheetContent(
    pkg: EncryptedPackageDoc,
    decryptionState: DecryptionUiState,
    requireBiometric: Boolean,
    onUnlock: (String?) -> Unit
) {
    var passcodeInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        Text(
            text = "Recipient Local Decryption",
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onSurface
        )

        Surface(
            shape = MaterialTheme.shapes.small,
            color = MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier.fillMaxWidth()
        ) {
            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("PACKAGE: ${pkg.objectId}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                Text("CIPHER: ${pkg.cipherSuite} (Level ${pkg.securityLevel})", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurface)
                Text("BLAKE2B-256: ${pkg.ciphertextHashB64.take(36)}…", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                if (pkg.expiresAtMs > 0L) {
                    Text("EXPIRY: ${formatExpiryLabel(pkg.expiresAtMs)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.tertiary)
                }
            }
        }

        when (decryptionState) {
            is DecryptionUiState.Unlocking -> {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(16.dp),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    CircularProgressIndicator(modifier = Modifier.size(22.dp), strokeWidth = 2.dp)
                    Spacer(modifier = Modifier.size(12.dp))
                    Text("Verifying Ed25519 signature & decrypting locally…", style = MaterialTheme.typography.bodySmall)
                }
            }
            is DecryptionUiState.Unlocked -> {
                DecryptedContentViewer(state = decryptionState)
            }
            else -> {
                if (pkg.passcodeRequired) {
                    OutlinedTextField(
                        value = passcodeInput,
                        onValueChange = { passcodeInput = it },
                        label = { Text("Enter Out-of-Band Unlock Passcode") },
                        visualTransformation = PasswordVisualTransformation(),
                        singleLine = true,
                        modifier = Modifier
                            .fillMaxWidth()
                            .testTag("decrypt_passcode_input")
                    )
                }
                if (decryptionState is DecryptionUiState.Failed) {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = MaterialTheme.shapes.small,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = decryptionState.message,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            modifier = Modifier.padding(10.dp)
                        )
                    }
                }
                Button(
                    onClick = { onUnlock(passcodeInput.takeIf { it.isNotBlank() }) },
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                        .testTag("unlock_recipient_package_button")
                ) {
                    Icon(
                        imageVector = if (requireBiometric) Icons.Filled.Fingerprint else Icons.Filled.LockOpen,
                        contentDescription = null,
                        modifier = Modifier.size(18.dp)
                    )
                    Spacer(modifier = Modifier.size(8.dp))
                    Text(if (requireBiometric) "Authenticate & Decrypt Locally" else "Decrypt Locally")
                }
            }
        }
        Spacer(modifier = Modifier.height(22.dp))
    }
}

@Composable
private fun DecryptedContentViewer(state: DecryptionUiState.Unlocked) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val manifest = state.result.manifest
    val plaintext = state.result.plaintext

    var isPlayingAudio by remember { mutableStateOf(false) }
    var mediaPlayer by remember { mutableStateOf<MediaPlayer?>(null) }
    var tempAudioFile by remember { mutableStateOf<File?>(null) }
    var savedNotice by remember { mutableStateOf<String?>(null) }

    val saveDocumentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument(manifest.mimeType.ifBlank { "application/octet-stream" })
    ) { uri ->
        if (uri != null) {
            scope.launch(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openOutputStream(uri)?.use { it.write(plaintext) }
                }.onSuccess {
                    withContext(Dispatchers.Main) { savedNotice = "Decrypted file exported safely." }
                }
            }
        }
    }

    DisposableEffect(state.packageId) {
        onDispose {
            runCatching { mediaPlayer?.stop() }
            runCatching { mediaPlayer?.release() }
            runCatching { tempAudioFile?.delete() }
        }
    }

    Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
        // Authenticity & Integrity Verification Banner
        Surface(
            shape = MaterialTheme.shapes.small,
            color = MaterialTheme.colorScheme.secondaryContainer,
            modifier = Modifier.fillMaxWidth()
        ) {
            Row(
                modifier = Modifier.padding(12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Icon(
                    imageVector = Icons.Filled.Verified,
                    contentDescription = "Verified authenticity",
                    tint = MaterialTheme.colorScheme.secondary,
                    modifier = Modifier.size(20.dp)
                )
                Column {
                    Text(
                        text = "Ed25519 Signature & BLAKE2b Integrity Verified",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                    Text(
                        text = "Sender FP: ${manifest.senderFingerprint}",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer
                    )
                    if (state.policyNotice.isNotBlank()) {
                        Text(
                            text = state.policyNotice,
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                    }
                }
            }
        }

        when (manifest.captureType) {
            "PHOTO" -> {
                val bitmap = remember(plaintext) {
                    BitmapFactory.decodeByteArray(plaintext, 0, plaintext.size)
                }
                if (bitmap != null) {
                    Image(
                        bitmap = bitmap.asImageBitmap(),
                        contentDescription = "Decrypted photograph",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(260.dp)
                            .clip(MaterialTheme.shapes.medium)
                            .background(MaterialTheme.colorScheme.background)
                    )
                } else {
                    Text("Decrypted ${formatBytes(plaintext.size.toLong())} image payload.", style = MaterialTheme.typography.bodySmall)
                }
            }
            "AUDIO" -> {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Row(
                        modifier = Modifier.padding(14.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween
                    ) {
                        Column {
                            Text("Decrypted Audio Recording", style = MaterialTheme.typography.titleSmall)
                            Text(
                                "${formatBytes(plaintext.size.toLong())} · Ephemeral playback buffer",
                                style = MaterialTheme.typography.labelSmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant
                            )
                        }
                        Button(
                            onClick = {
                                if (isPlayingAudio) {
                                    runCatching { mediaPlayer?.stop() }
                                    runCatching { mediaPlayer?.release() }
                                    runCatching { tempAudioFile?.delete() }
                                    mediaPlayer = null
                                    tempAudioFile = null
                                    isPlayingAudio = false
                                } else {
                                    runCatching {
                                        val tmp = File(context.cacheDir, "ephemeral_play_${System.currentTimeMillis()}.m4a")
                                        tmp.writeBytes(plaintext)
                                        tempAudioFile = tmp
                                        val mp = MediaPlayer().apply {
                                            setDataSource(tmp.absolutePath)
                                            prepare()
                                            setOnCompletionListener {
                                                isPlayingAudio = false
                                                runCatching { tmp.delete() }
                                            }
                                            start()
                                        }
                                        mediaPlayer = mp
                                        isPlayingAudio = true
                                    }
                                }
                            }
                        ) {
                            Icon(if (isPlayingAudio) Icons.Filled.Stop else Icons.Filled.PlayArrow, contentDescription = null)
                            Spacer(modifier = Modifier.size(6.dp))
                            Text(if (isPlayingAudio) "Stop" else "Play")
                        }
                    }
                }
            }
            else -> {
                Surface(
                    shape = MaterialTheme.shapes.medium,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Text("Decrypted File Payload", style = MaterialTheme.typography.titleSmall)
                        Text(
                            text = "Name: ${manifest.displayName} · Size: ${formatBytes(plaintext.size.toLong())}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        if (manifest.mimeType.startsWith("text/")) {
                            Text(
                                text = String(plaintext).take(600),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurface
                            )
                        }
                    }
                }
            }
        }

        OutlinedButton(
            onClick = {
                val suggested = manifest.displayName.ifBlank { "${manifest.objectId}.bin" }
                saveDocumentLauncher.launch(suggested)
            },
            modifier = Modifier.fillMaxWidth()
        ) {
            Icon(Icons.Filled.Download, contentDescription = null, modifier = Modifier.size(18.dp))
            Spacer(modifier = Modifier.size(8.dp))
            Text("Save Decrypted Copy")
        }

        if (savedNotice != null) {
            Text(
                text = savedNotice ?: "",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.secondary
            )
        }
    }
}

@Composable
private fun EmptyVaultState(
    icon: androidx.compose.ui.graphics.vector.ImageVector,
    title: String,
    subtitle: String
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 48.dp, horizontal = 24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Icon(
            imageVector = icon,
            contentDescription = null,
            tint = MaterialTheme.colorScheme.primary.copy(alpha = 0.7f),
            modifier = Modifier.size(44.dp)
        )
        Text(text = title, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
        Text(
            text = subtitle,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

private fun authenticateWithBiometricsIfAvailable(
    activity: FragmentActivity?,
    onSuccess: () -> Unit,
    onFallback: () -> Unit
) {
    if (activity == null) {
        onFallback()
        return
    }
    val bm = BiometricManager.from(activity)
    val allowed = BiometricManager.Authenticators.BIOMETRIC_STRONG or
        BiometricManager.Authenticators.DEVICE_CREDENTIAL
    if (bm.canAuthenticate(allowed) != BiometricManager.BIOMETRIC_SUCCESS) {
        onFallback()
        return
    }
    val executor = ContextCompat.getMainExecutor(activity)
    val prompt = BiometricPrompt(
        activity,
        executor,
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                onSuccess()
            }
        }
    )
    val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle("Unlock Protected Key")
        .setSubtitle("Authenticate to unlock hardware-backed decryption key")
        .setAllowedAuthenticators(allowed)
        .build()
    prompt.authenticate(info)
}

private fun captureIconFor(type: String) = when (type) {
    "PHOTO" -> Icons.Outlined.PhotoCamera
    "AUDIO" -> Icons.Outlined.AudioFile
    else -> Icons.Outlined.Description
}

private fun formatTimestamp(ms: Long): String =
    SimpleDateFormat("MMM d, HH:mm:ss", Locale.getDefault()).format(Date(ms))

private fun formatBytes(bytes: Long): String = when {
    bytes >= 1_048_576L -> String.format(Locale.US, "%.2f MB", bytes / 1_048_576.0)
    bytes >= 1024L -> String.format(Locale.US, "%.1f KB", bytes / 1024.0)
    else -> "$bytes B"
}

private fun formatExpiryLabel(expiresAtMs: Long): String {
    val diff = expiresAtMs - System.currentTimeMillis()
    if (diff <= 0L) return "EXPIRED"
    val mins = diff / 60_000L
    return if (mins >= 60L) "Expires in ${mins / 60L}h ${mins % 60L}m" else "Expires in ${mins}m"
}
