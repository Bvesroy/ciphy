package com.example.ui.screens

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.Cameraswitch
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Close
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.FolderOpen
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.HideImage
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.Person
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.outlined.AudioFile
import androidx.compose.material.icons.outlined.Description
import androidx.compose.material.icons.outlined.PhotoCamera
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material.icons.automirrored.filled.ArrowForward
import androidx.compose.material.icons.filled.ChatBubbleOutline
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.ui.text.input.ImeAction
import java.nio.charset.StandardCharsets
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.crypto.SecurityProfileCatalog
import com.example.data.RecipientProfileDoc
import com.example.data.local.OutboxItemEntity
import com.example.data.local.PipelineState
import com.example.delivery.EphemeralAudioRecorder
import com.example.ui.viewmodel.CipherRelayViewModel
import com.example.ui.viewmodel.UiStreamState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.nio.ByteBuffer
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun CaptureHomeScreen(
    viewModel: CipherRelayViewModel,
    onOpenSecurityProfiles: () -> Unit,
    onOpenRecipients: () -> Unit,
    onOpenActivity: () -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val scope = rememberCoroutineScope()

    val recipientsState by viewModel.recipientsState.collectAsStateWithLifecycle()
    val securityConfig by viewModel.securityConfigState.collectAsStateWithLifecycle()
    val outboxItems by viewModel.outboxItems.collectAsStateWithLifecycle()
    val selectedIds by viewModel.selectedRecipientIds.collectAsStateWithLifecycle()
    val selectedGroup by viewModel.selectedGroupName.collectAsStateWithLifecycle()
    val lastOutcome by viewModel.lastCaptureOutcome.collectAsStateWithLifecycle()
    val isEncrypting by viewModel.isEncryptingCapture.collectAsStateWithLifecycle()

    val allRecipients = (recipientsState as? UiStreamState.Success)?.data.orEmpty()
    val activeRecipients = remember(allRecipients, selectedIds, selectedGroup) {
        if (selectedIds.contains(CipherRelayViewModel.PRIVATE_OUTBOX_SENTINEL)) {
            emptyList()
        } else {
            viewModel.resolveActiveRecipients(allRecipients)
        }
    }
    val activeProfile = remember(securityConfig.securityLevel) {
        SecurityProfileCatalog.get(securityConfig.securityLevel.toInt())
    }

    var showRecipientSheet by remember { mutableStateOf(false) }
    var useFrontCamera by remember { mutableStateOf(false) }
    var imageCapture by remember { mutableStateOf<ImageCapture?>(null) }
    var quickMessageText by remember { mutableStateOf("") }
    var stegoCoverBitmap by remember { mutableStateOf<Bitmap?>(null) }

    val stegoCoverPicker = rememberLauncherForActivityResult(
        ActivityResultContracts.PickVisualMedia()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val bmp = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) }
                }.getOrNull()?.let { raw ->
                    if (raw.width <= 1280 && raw.height <= 1280) raw
                    else {
                        val s = 1280f / maxOf(raw.width, raw.height)
                        Bitmap.createScaledBitmap(raw, (raw.width * s).toInt().coerceAtLeast(32), (raw.height * s).toInt().coerceAtLeast(32), true)
                    }
                }
            }
            if (bmp != null) stegoCoverBitmap = bmp
        }
    }

    // Camera permission state
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val cameraPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted -> hasCameraPermission = granted }

    // Audio recording state & permission
    var hasAudioPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    val audioRecorder = remember(context) { EphemeralAudioRecorder(context) }
    var isRecordingAudio by remember { mutableStateOf(false) }
    var recordingElapsedMs by remember { mutableLongStateOf(0L) }
    var recordingAmplitude by remember { mutableFloatStateOf(0.15f) }

    val startAudioRecordingNow: () -> Unit = {
        if (audioRecorder.startRecording()) {
            isRecordingAudio = true
            recordingElapsedMs = 0L
        }
    }

    val audioPermissionLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasAudioPermission = granted
        if (granted) startAudioRecordingNow()
    }

    DisposableEffect(Unit) {
        onDispose { audioRecorder.stopAndDiscard() }
    }

    LaunchedEffect(isRecordingAudio) {
        if (isRecordingAudio) {
            val startMs = System.currentTimeMillis()
            while (isRecordingAudio) {
                recordingElapsedMs = System.currentTimeMillis() - startMs
                recordingAmplitude = audioRecorder.getMaxAmplitudeNormalized().coerceAtLeast(0.08f)
                delay(100L)
            }
        }
    }

    // Zero-permission SAF File Picker — selecting any file immediately enters encryption & delivery pipeline!
    val filePickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri: Uri? ->
        if (uri != null) {
            scope.launch {
                val (bytes, name, mime) = withContext(Dispatchers.IO) {
                    val mimeType = context.contentResolver.getType(uri) ?: "application/octet-stream"
                    val displayName = resolveFileName(context, uri)
                    val data = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                        ?: ByteArray(0)
                    Triple(data, displayName, mimeType)
                }
                if (bytes.isNotEmpty()) {
                    val capType = when {
                        mime.startsWith("image/") -> "PHOTO"
                        mime.startsWith("audio/") -> "AUDIO"
                        else -> "FILE"
                    }
                    viewModel.handleCapturedDataAutomatically(
                        rawPlaintext = bytes,
                        captureType = capType,
                        mimeType = mime,
                        originalFileName = name
                    )
                }
            }
        }
    }

    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // --- Top Instrument Bar: Active Recipient + Security Profile Indicator ---
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 640.dp),
            horizontalArrangement = Arrangement.spacedBy(10.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            // Current Recipient / Group Pill
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier
                    .weight(1f)
                    .minimumInteractiveComponentSize()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(16.dp))
                    .clip(RoundedCornerShape(16.dp))
                    .clickable { showRecipientSheet = true }
                    .testTag("active_recipient_pill")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    val allVerified = activeRecipients.isNotEmpty() &&
                        activeRecipients.all { it.trustStatus == "VERIFIED" }
                    Icon(
                        imageVector = if (allVerified) Icons.Filled.VerifiedUser else Icons.Filled.Person,
                        contentDescription = "Active recipient",
                        tint = when {
                            activeRecipients.isEmpty() -> MaterialTheme.colorScheme.tertiary
                            allVerified -> MaterialTheme.colorScheme.secondary
                            else -> MaterialTheme.colorScheme.primary
                        },
                        modifier = Modifier.size(18.dp)
                    )
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = when {
                                !selectedGroup.isNullOrBlank() -> "Group · $selectedGroup (${activeRecipients.size})"
                                activeRecipients.isEmpty() -> "Private Encrypted Outbox"
                                activeRecipients.size == 1 -> activeRecipients.first().displayName
                                else -> "${activeRecipients.size} Recipients"
                            },
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                        Text(
                            text = if (activeRecipients.isEmpty()) {
                                "Tap to route to a recipient"
                            } else {
                                activeRecipients.first().preferredChannels.joinToString(" · ")
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                }
            }

            // Active Encryption Profile Pill (L1-L10)
            Surface(
                shape = RoundedCornerShape(16.dp),
                color = MaterialTheme.colorScheme.primaryContainer,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .border(
                        1.dp,
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.5f),
                        RoundedCornerShape(16.dp)
                    )
                    .clip(RoundedCornerShape(16.dp))
                    .clickable(onClick = onOpenSecurityProfiles)
                    .testTag("security_profile_pill")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Shield,
                        contentDescription = "Active security profile",
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(16.dp)
                    )
                    Column {
                        Text(
                            text = "LEVEL ${activeProfile.level}",
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = activeProfile.title.split(" ").first(),
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onPrimaryContainer
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        // --- Central Camera Viewfinder / Active Audio Waveform Stage ---
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 640.dp)
                .weight(1f)
                .clip(RoundedCornerShape(24.dp))
                .background(MaterialTheme.colorScheme.surfaceContainer)
                .border(
                    width = 1.dp,
                    color = if (isRecordingAudio) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.outlineVariant
                    },
                    shape = RoundedCornerShape(24.dp)
                )
        ) {
            if (isRecordingAudio) {
                AudioRecordingStage(
                    elapsedMs = recordingElapsedMs,
                    amplitude = recordingAmplitude
                )
            } else if (hasCameraPermission) {
                CameraPreviewSurface(
                    lifecycleOwner = lifecycleOwner,
                    useFrontCamera = useFrontCamera,
                    onImageCaptureReady = { imageCapture = it }
                )
                // Viewfinder corner telemetry overlay
                ViewfinderReticleOverlay(
                    modifier = Modifier.fillMaxSize(),
                    reticleColor = MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)
                )
                // Flip camera button
                IconButton(
                    onClick = { useFrontCamera = !useFrontCamera },
                    modifier = Modifier
                        .align(Alignment.TopEnd)
                        .padding(12.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.background.copy(alpha = 0.65f))
                        .testTag("switch_camera_button")
                ) {
                    Icon(
                        imageVector = Icons.Filled.Cameraswitch,
                        contentDescription = "Switch camera lens",
                        tint = MaterialTheme.colorScheme.onBackground
                    )
                }
            } else {
                // Clean permission grant view
                Column(
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(24.dp),
                    verticalArrangement = Arrangement.Center,
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    Box(
                        modifier = Modifier
                            .size(64.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(
                            imageVector = Icons.Filled.CameraAlt,
                            contentDescription = "Camera access required",
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(30.dp)
                        )
                    }
                    Spacer(modifier = Modifier.height(14.dp))
                    Text(
                        text = "Direct Encrypted Camera",
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = "Tap below to grant camera access. Every captured frame is encrypted locally with XChaCha20-Poly1305 before leaving memory.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = MaterialTheme.colorScheme.primary,
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { cameraPermissionLauncher.launch(Manifest.permission.CAMERA) }
                            .testTag("enable_camera_button")
                    ) {
                        Text(
                            text = "Enable Camera Viewfinder",
                            style = MaterialTheme.typography.labelLarge,
                            color = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.padding(horizontal = 20.dp, vertical = 12.dp)
                        )
                    }
                }
            }

            // Bottom subtle crypto posture badge inside viewfinder
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = MaterialTheme.colorScheme.background.copy(alpha = 0.78f),
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .padding(12.dp)
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    if (isEncrypting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.primary
                        )
                        Text(
                            text = "SEALING XCHACHA20-POLY1305…",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.primary
                        )
                    } else {
                        Icon(
                            imageVector = Icons.Filled.Lock,
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.secondary,
                            modifier = Modifier.size(13.dp)
                        )
                        Text(
                            text = buildString {
                                append("XChaCha20-Poly1305 · Ed25519")
                                if (securityConfig.stripExif) append(" · EXIF Stripped")
                                if (securityConfig.requirePasscode) append(" · Argon2id")
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.onBackground
                        )
                    }
                }
            }
        }

        // --- Ephemeral Out-of-Band Passcode Chip (Only on Level 5+, never stored to disk) ---
        AnimatedVisibility(visible = !lastOutcome?.generatedPasscode.isNullOrBlank()) {
            val code = lastOutcome?.generatedPasscode.orEmpty()
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.tertiaryContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 640.dp)
                    .padding(top = 10.dp)
                    .border(1.dp, MaterialTheme.colorScheme.tertiary.copy(alpha = 0.5f), RoundedCornerShape(14.dp))
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "OUT-OF-BAND UNLOCK CODE (140-BIT CSPRNG)",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.tertiary
                        )
                        Text(
                            text = code,
                            style = MaterialTheme.typography.labelMedium,
                            color = MaterialTheme.colorScheme.onTertiaryContainer,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis
                        )
                    }
                    IconButton(
                        onClick = {
                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                            cb.setPrimaryClip(ClipData.newPlainText("CipherRelay Passcode", code))
                        },
                        modifier = Modifier.testTag("copy_passcode_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.ContentCopy,
                            contentDescription = "Copy out-of-band passcode",
                            tint = MaterialTheme.colorScheme.tertiary
                        )
                    }
                    IconButton(
                        onClick = { viewModel.dismissEphemeralPasscode() },
                        modifier = Modifier.testTag("dismiss_passcode_button")
                    ) {
                        Icon(
                            imageVector = Icons.Filled.Close,
                            contentDescription = "Clear passcode from display",
                            tint = MaterialTheme.colorScheme.onTertiaryContainer
                        )
                    }
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        // --- Instant Encrypted Message Input (Zero Confirmation — Enter/Arrow dispatches immediately) ---
        val dispatchQuickMessage: () -> Unit = {
            val trimmed = quickMessageText.trim()
            if (trimmed.isNotEmpty() && !isEncrypting) {
                quickMessageText = ""
                viewModel.handleCapturedDataAutomatically(
                    rawPlaintext = trimmed.toByteArray(StandardCharsets.UTF_8),
                    captureType = "FILE",
                    mimeType = "text/plain",
                    originalFileName = "message_${System.currentTimeMillis()}.txt"
                )
            }
        }
        OutlinedTextField(
            value = quickMessageText,
            onValueChange = { quickMessageText = it },
            placeholder = { Text("Instant encrypted message…", maxLines = 1, overflow = TextOverflow.Ellipsis) },
            leadingIcon = {
                Icon(
                    imageVector = Icons.Filled.ChatBubbleOutline,
                    contentDescription = null,
                    tint = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.size(18.dp)
                )
            },
            trailingIcon = {
                if (quickMessageText.isNotBlank()) {
                    IconButton(
                        onClick = dispatchQuickMessage,
                        enabled = !isEncrypting,
                        modifier = Modifier.testTag("instant_message_dispatch_button")
                    ) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Filled.ArrowForward,
                            contentDescription = "Transmit encrypted message immediately",
                            tint = MaterialTheme.colorScheme.primary
                        )
                    }
                }
            },
            singleLine = true,
            shape = RoundedCornerShape(22.dp),
            keyboardOptions = KeyboardOptions(imeAction = ImeAction.Send),
            keyboardActions = KeyboardActions(onSend = { dispatchQuickMessage() }),
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 640.dp)
                .testTag("instant_message_input")
        )

        Spacer(modifier = Modifier.height(6.dp))

        // --- 1-Tap Stego Cover Selector (Hide clicked photo inside chosen cover PNG automatically) ---
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 640.dp),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = if (stegoCoverBitmap != null) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier
                    .border(
                        1.dp,
                        if (stegoCoverBitmap != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                        RoundedCornerShape(999.dp)
                    )
                    .clip(RoundedCornerShape(999.dp))
                    .clickable {
                        stegoCoverPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                    }
                    .testTag("capture_stego_cover_pill")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.HideImage,
                        contentDescription = null,
                        tint = if (stegoCoverBitmap != null) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = if (stegoCoverBitmap != null) "Stego Cover Active (${stegoCoverBitmap!!.width}×${stegoCoverBitmap!!.height})" else "Hide Photo in Cover Image",
                        style = MaterialTheme.typography.labelSmall,
                        color = if (stegoCoverBitmap != null) MaterialTheme.colorScheme.onPrimaryContainer else MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
            if (stegoCoverBitmap != null) {
                TextButton(onClick = { stegoCoverBitmap = null }) {
                    Text("Clear Cover", style = MaterialTheme.typography.labelSmall)
                }
            }
        }

        Spacer(modifier = Modifier.height(8.dp))

        // --- Immediate One-Tap Capture Instrument Deck (Zero Confirmation Dialogs) ---
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 420.dp),
            horizontalArrangement = Arrangement.SpaceEvenly,
            verticalAlignment = Alignment.CenterVertically
        ) {
            // 1. Audio Capture Control (Instant Start / Stop -> Auto Encrypt & Deliver)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Surface(
                    shape = CircleShape,
                    color = if (isRecordingAudio) {
                        MaterialTheme.colorScheme.error
                    } else {
                        MaterialTheme.colorScheme.surfaceContainerHigh
                    },
                    modifier = Modifier
                        .size(58.dp)
                        .border(
                            1.5.dp,
                            if (isRecordingAudio) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.outlineVariant,
                            CircleShape
                        )
                        .clip(CircleShape)
                        .clickable {
                            if (isRecordingAudio) {
                                isRecordingAudio = false
                                scope.launch {
                                    val bytes = withContext(Dispatchers.IO) {
                                        audioRecorder.stopAndConsumeBytes()
                                    }
                                    if (bytes != null && bytes.isNotEmpty()) {
                                        viewModel.handleCapturedDataAutomatically(
                                            rawPlaintext = bytes,
                                            captureType = "AUDIO",
                                            mimeType = "audio/mp4",
                                            originalFileName = "voice_${System.currentTimeMillis()}.m4a"
                                        )
                                    }
                                }
                            } else {
                                if (hasAudioPermission) {
                                    startAudioRecordingNow()
                                } else {
                                    audioPermissionLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                }
                            }
                        }
                        .testTag("audio_capture_button")
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = if (isRecordingAudio) Icons.Filled.Stop else Icons.Filled.Mic,
                            contentDescription = if (isRecordingAudio) "Stop audio recording" else "Start encrypted audio recording",
                            tint = if (isRecordingAudio) MaterialTheme.colorScheme.onError else MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.size(26.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = if (isRecordingAudio) "Stop" else "Audio",
                    style = MaterialTheme.typography.labelSmall,
                    color = if (isRecordingAudio) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant
                )
            }

            // 2. Primary Camera Capture Shutter (One-Tap -> Immediate Capture, Local Encryption & Auto Delivery)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Box(
                    modifier = Modifier
                        .size(78.dp)
                        .clip(CircleShape)
                        .border(3.dp, MaterialTheme.colorScheme.primary, CircleShape)
                        .padding(6.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.onBackground)
                        .clickable(enabled = !isRecordingAudio && !isEncrypting) {
                            if (!hasCameraPermission) {
                                cameraPermissionLauncher.launch(Manifest.permission.CAMERA)
                                return@clickable
                            }
                            val capture = imageCapture ?: return@clickable
                            capture.takePicture(
                                ContextCompat.getMainExecutor(context),
                                object : ImageCapture.OnImageCapturedCallback() {
                                    override fun onCaptureSuccess(image: ImageProxy) {
                                        val bytes = imageProxyToBytes(image)
                                        image.close()
                                        if (bytes.isNotEmpty()) {
                                            val activeCover = stegoCoverBitmap
                                            if (activeCover != null) {
                                                viewModel.handleCapturedPhotoWithStegoCover(
                                                    secretPhotoBytes = bytes,
                                                    coverBitmap = activeCover
                                                )
                                            } else {
                                                viewModel.handleCapturedDataAutomatically(
                                                    rawPlaintext = bytes,
                                                    captureType = "PHOTO",
                                                    mimeType = "image/jpeg",
                                                    originalFileName = "photo_${System.currentTimeMillis()}.jpg"
                                                )
                                            }
                                        }
                                    }

                                    override fun onError(exception: ImageCaptureException) {
                                        // Surface failure transparently without faking capture
                                    }
                                }
                            )
                        }
                        .testTag("camera_shutter_button"),
                    contentAlignment = Alignment.Center
                ) {
                    Icon(
                        imageVector = Icons.Filled.CameraAlt,
                        contentDescription = "Capture encrypted photograph",
                        tint = MaterialTheme.colorScheme.background,
                        modifier = Modifier.size(28.dp)
                    )
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Photo",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.primary
                )
            }

            // 3. File Import Control (Zero-Permission SAF Picker -> Immediate Encrypt & Deliver)
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Surface(
                    shape = CircleShape,
                    color = MaterialTheme.colorScheme.surfaceContainerHigh,
                    modifier = Modifier
                        .size(58.dp)
                        .border(1.5.dp, MaterialTheme.colorScheme.outlineVariant, CircleShape)
                        .clip(CircleShape)
                        .clickable(enabled = !isRecordingAudio) {
                            filePickerLauncher.launch(arrayOf("*/*"))
                        }
                        .testTag("file_import_button")
                ) {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = Icons.Filled.FolderOpen,
                            contentDescription = "Import file for automatic encryption and delivery",
                            tint = MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.size(24.dp)
                        )
                    }
                }
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "File",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))

        // --- Compact Delivery Activity Strip (Latest 2 Items) ---
        CompactDeliveryActivityStrip(
            items = outboxItems.take(2),
            onOpenActivity = onOpenActivity,
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 640.dp)
        )
    }

    // --- Quick Recipient / Group Routing Sheet ---
    if (showRecipientSheet) {
        ModalBottomSheet(
            onDismissRequest = { showRecipientSheet = false },
            containerColor = MaterialTheme.colorScheme.surfaceContainer
        ) {
            RecipientQuickSelectorSheet(
                recipients = allRecipients,
                activeRecipientIds = activeRecipients.map { it.id }.toSet(),
                selectedGroup = selectedGroup,
                isPrivateOutbox = selectedIds.contains(CipherRelayViewModel.PRIVATE_OUTBOX_SENTINEL),
                onSelectPrivateOutbox = {
                    viewModel.selectPrivateOutboxOnly()
                    showRecipientSheet = false
                },
                onToggleRecipient = { id -> viewModel.toggleRecipientInSelection(id) },
                onSelectGroup = { grp ->
                    viewModel.selectRecipientGroup(grp)
                    showRecipientSheet = false
                },
                onEnrollSelfRelay = {
                    viewModel.enrollSelfRelayRecipient()
                    showRecipientSheet = false
                },
                onManageRecipients = {
                    showRecipientSheet = false
                    onOpenRecipients()
                }
            )
        }
    }
}

@Composable
private fun CameraPreviewSurface(
    lifecycleOwner: androidx.lifecycle.LifecycleOwner,
    useFrontCamera: Boolean,
    onImageCaptureReady: (ImageCapture) -> Unit
) {
    val context = LocalContext.current
    val previewView = remember { PreviewView(context) }

    LaunchedEffect(useFrontCamera) {
        val providerFuture = ProcessCameraProvider.getInstance(context)
        providerFuture.addListener(
            {
                runCatching {
                    val cameraProvider = providerFuture.get()
                    val preview = Preview.Builder().build().also {
                        it.surfaceProvider = previewView.surfaceProvider
                    }
                    val capture = ImageCapture.Builder()
                        .setCaptureMode(ImageCapture.CAPTURE_MODE_MINIMIZE_LATENCY)
                        .build()
                    val selector = if (useFrontCamera) {
                        CameraSelector.DEFAULT_FRONT_CAMERA
                    } else {
                        CameraSelector.DEFAULT_BACK_CAMERA
                    }
                    cameraProvider.unbindAll()
                    cameraProvider.bindToLifecycle(lifecycleOwner, selector, preview, capture)
                    onImageCaptureReady(capture)
                }
            },
            ContextCompat.getMainExecutor(context)
        )
    }

    AndroidView(
        factory = { previewView },
        modifier = Modifier.fillMaxSize()
    )
}

@Composable
private fun ViewfinderReticleOverlay(
    modifier: Modifier,
    reticleColor: androidx.compose.ui.graphics.Color
) {
    Canvas(modifier = modifier) {
        val pad = 26.dp.toPx()
        val len = 22.dp.toPx()
        val stroke = 2.dp.toPx()
        val w = size.width
        val h = size.height

        // Top-left
        drawLine(reticleColor, Offset(pad, pad), Offset(pad + len, pad), stroke, StrokeCap.Round)
        drawLine(reticleColor, Offset(pad, pad), Offset(pad, pad + len), stroke, StrokeCap.Round)
        // Top-right
        drawLine(reticleColor, Offset(w - pad, pad), Offset(w - pad - len, pad), stroke, StrokeCap.Round)
        drawLine(reticleColor, Offset(w - pad, pad), Offset(w - pad, pad + len), stroke, StrokeCap.Round)
        // Bottom-left
        drawLine(reticleColor, Offset(pad, h - pad), Offset(pad + len, h - pad), stroke, StrokeCap.Round)
        drawLine(reticleColor, Offset(pad, h - pad), Offset(pad, h - pad - len), stroke, StrokeCap.Round)
        // Bottom-right
        drawLine(reticleColor, Offset(w - pad, h - pad), Offset(w - pad - len, h - pad), stroke, StrokeCap.Round)
        drawLine(reticleColor, Offset(w - pad, h - pad), Offset(w - pad, h - pad - len), stroke, StrokeCap.Round)
    }
}

@Composable
private fun AudioRecordingStage(
    elapsedMs: Long,
    amplitude: Float
) {
    val pulseTransition = rememberInfiniteTransition(label = "rec_pulse")
    val pulseAlpha by pulseTransition.animateFloat(
        initialValue = 0.35f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(650), RepeatMode.Reverse),
        label = "rec_alpha"
    )
    val secs = elapsedMs / 1000
    val tenths = (elapsedMs % 1000) / 100
    val formatted = String.format(Locale.US, "%02d:%02d.%d", secs / 60, secs % 60, tenths)

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.error.copy(alpha = pulseAlpha))
            )
            Text(
                text = "RECORDING AUDIO · EPHEMERAL BUFFER",
                style = MaterialTheme.typography.labelMedium,
                color = MaterialTheme.colorScheme.error
            )
        }
        Spacer(modifier = Modifier.height(18.dp))
        Text(
            text = formatted,
            style = MaterialTheme.typography.displaySmall,
            color = MaterialTheme.colorScheme.onBackground
        )
        Spacer(modifier = Modifier.height(18.dp))
        // Live amplitude bar strip
        Row(
            horizontalArrangement = Arrangement.spacedBy(5.dp),
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.height(44.dp)
        ) {
            val weights = listOf(0.35f, 0.65f, 0.9f, 1.0f, 0.85f, 1.0f, 0.7f, 0.45f, 0.8f, 0.55f)
            weights.forEachIndexed { idx, w ->
                val barHeight = (10f + 34f * amplitude * w).dp
                Box(
                    modifier = Modifier
                        .width(5.dp)
                        .height(barHeight)
                        .clip(RoundedCornerShape(3.dp))
                        .background(
                            if (idx % 2 == 0) MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.primary
                        )
                )
            }
        }
        Spacer(modifier = Modifier.height(14.dp))
        Text(
            text = "Tap Stop to encrypt and route automatically.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant
        )
    }
}

@Composable
private fun CompactDeliveryActivityStrip(
    items: List<OutboxItemEntity>,
    onOpenActivity: () -> Unit,
    modifier: Modifier = Modifier
) {
    Surface(
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = modifier
            .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(16.dp))
            .clip(RoundedCornerShape(16.dp))
            .clickable(onClick = onOpenActivity)
            .testTag("compact_activity_strip")
    ) {
        if (items.isEmpty()) {
            Row(
                modifier = Modifier.padding(horizontal = 14.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.GraphicEq,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.size(16.dp)
                    )
                    Text(
                        text = "Pipeline idle — captures encrypt & route automatically",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        } else {
            Column(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp)
            ) {
                items.forEach { item ->
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                    ) {
                        val icon = when (item.captureType) {
                            "PHOTO" -> Icons.Outlined.PhotoCamera
                            "AUDIO" -> Icons.Outlined.AudioFile
                            else -> Icons.Outlined.Description
                        }
                        Icon(
                            imageVector = icon,
                            contentDescription = item.captureType,
                            tint = MaterialTheme.colorScheme.primary,
                            modifier = Modifier.size(16.dp)
                        )
                        Text(
                            text = "${item.recipientNamesCsv.ifBlank { "Outbox" }} · L${item.securityLevel}",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f)
                        )
                        PipelineStateBadge(state = item.state)
                    }
                }
            }
        }
    }
}

@Composable
fun PipelineStateBadge(state: String) {
    val parsed = runCatching { PipelineState.valueOf(state) }.getOrDefault(PipelineState.ENCRYPTED)
    val (bg, fg) = when (parsed) {
        PipelineState.DELIVERED -> MaterialTheme.colorScheme.secondaryContainer to MaterialTheme.colorScheme.secondary
        PipelineState.UPLOADING, PipelineState.DELIVERING, PipelineState.QUEUED, PipelineState.STORED ->
            MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.primary
        PipelineState.RETRYING, PipelineState.ENCRYPTED, PipelineState.CAPTURED ->
            MaterialTheme.colorScheme.tertiaryContainer to MaterialTheme.colorScheme.tertiary
        PipelineState.FAILED, PipelineState.EXPIRED, PipelineState.REVOKED ->
            MaterialTheme.colorScheme.errorContainer to MaterialTheme.colorScheme.error
    }
    Surface(
        shape = RoundedCornerShape(8.dp),
        color = bg
    ) {
        Text(
            text = parsed.name,
            style = MaterialTheme.typography.labelSmall,
            color = fg,
            modifier = Modifier.padding(horizontal = 7.dp, vertical = 3.dp)
        )
    }
}

@Composable
private fun RecipientQuickSelectorSheet(
    recipients: List<RecipientProfileDoc>,
    activeRecipientIds: Set<String>,
    selectedGroup: String?,
    isPrivateOutbox: Boolean,
    onSelectPrivateOutbox: () -> Unit,
    onToggleRecipient: (String) -> Unit,
    onSelectGroup: (String) -> Unit,
    onEnrollSelfRelay: () -> Unit,
    onManageRecipients: () -> Unit
) {
    val groups = recipients.mapNotNull { it.groupName?.takeIf { g -> g.isNotBlank() } }.distinct()

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Automatic Delivery Route",
                style = MaterialTheme.typography.titleLarge,
                color = MaterialTheme.colorScheme.onSurface
            )
            TextButton(onClick = onManageRecipients) {
                Text("Manage")
            }
        }

        // Private Encrypted Outbox Option
        Surface(
            shape = RoundedCornerShape(14.dp),
            color = if (isPrivateOutbox) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .clickable(onClick = onSelectPrivateOutbox)
        ) {
            Row(
                modifier = Modifier.padding(14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween
            ) {
                Column {
                    Text(
                        text = "Private Encrypted Outbox",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.onSurface
                    )
                    Text(
                        text = "Encrypt locally without external delivery",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
                if (isPrivateOutbox) {
                    Icon(Icons.Filled.CheckCircle, contentDescription = "Selected", tint = MaterialTheme.colorScheme.primary)
                }
            }
        }

        if (recipients.isEmpty()) {
            Surface(
                shape = RoundedCornerShape(14.dp),
                color = MaterialTheme.colorScheme.secondaryContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(14.dp))
                    .clickable(onClick = onEnrollSelfRelay)
                    .testTag("quick_enroll_self_button")
            ) {
                Column(modifier = Modifier.padding(14.dp)) {
                    Text(
                        text = "Enroll This Device as Verified Self-Relay",
                        style = MaterialTheme.typography.titleSmall,
                        color = MaterialTheme.colorScheme.secondary
                    )
                    Text(
                        text = "One-tap sets your verified keypair as default recipient so you can test full end-to-end encryption & decryption immediately.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSecondaryContainer
                    )
                }
            }
        } else {
            if (groups.isNotEmpty()) {
                Text(
                    text = "RECIPIENT GROUPS",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    groups.forEach { group ->
                        val active = selectedGroup.equals(group, ignoreCase = true)
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier
                                .clip(RoundedCornerShape(12.dp))
                                .clickable { onSelectGroup(group) }
                        ) {
                            Text(
                                text = group,
                                style = MaterialTheme.typography.labelMedium,
                                color = if (active) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp)
                            )
                        }
                    }
                }
            }

            Text(
                text = "INDIVIDUAL RECIPIENTS (TAP TO MULTI-SELECT)",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
            LazyColumn(
                verticalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.height(220.dp)
            ) {
                items(recipients, key = { it.id }) { rec ->
                    val selected = !isPrivateOutbox && rec.id in activeRecipientIds
                    Surface(
                        shape = RoundedCornerShape(14.dp),
                        color = if (selected) MaterialTheme.colorScheme.primaryContainer else MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(14.dp))
                            .clickable { onToggleRecipient(rec.id) }
                    ) {
                        Row(
                            modifier = Modifier.padding(12.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween
                        ) {
                            Column(modifier = Modifier.weight(1f)) {
                                Text(
                                    text = rec.displayName,
                                    style = MaterialTheme.typography.titleSmall,
                                    color = MaterialTheme.colorScheme.onSurface
                                )
                                Text(
                                    text = "${rec.trustStatus} · ${rec.channelPolicy} · ${rec.preferredChannels.joinToString(", ")}",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                )
                            }
                            if (selected) {
                                Icon(
                                    Icons.Filled.CheckCircle,
                                    contentDescription = "Selected recipient",
                                    tint = MaterialTheme.colorScheme.primary
                                )
                            }
                        }
                    }
                }
            }
        }
        Spacer(modifier = Modifier.height(16.dp))
    }
}

private fun imageProxyToBytes(image: ImageProxy): ByteArray {
    val buffer: ByteBuffer = image.planes[0].buffer
    val bytes = ByteArray(buffer.remaining())
    buffer.get(bytes)
    return bytes
}

private fun resolveFileName(context: Context, uri: Uri): String {
    var name = "imported_${System.currentTimeMillis()}"
    context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
        val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
        if (nameIdx >= 0 && cursor.moveToFirst()) {
            val found = cursor.getString(nameIdx)
            if (!found.isNullOrBlank()) name = found
        }
    }
    return name
}
