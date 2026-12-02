package com.example.ui.screens

import android.Manifest
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.Canvas as AndroidCanvas
import android.graphics.Color as AndroidColor
import android.graphics.LinearGradient
import android.graphics.Paint
import android.graphics.Shader
import android.media.MediaPlayer
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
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
import androidx.compose.material.icons.filled.AudioFile
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.HideImage
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.LockOpen
import androidx.compose.material.icons.filled.Mic
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Stop
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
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
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.example.audio.AudioEncodingEngine
import com.example.audio.ConversionFidelity
import com.example.audio.MultimediaConversionOutput
import com.example.audio.MultimediaEncodingEngine
import com.example.crypto.CipherRelayCryptoEngine
import com.example.data.AudioEncodingFormat
import com.example.data.ImageStegoMethod
import com.example.data.MediaCipherAlgorithm
import com.example.delivery.EphemeralAudioRecorder
import com.example.stego.ImageStegoEngine
import com.example.stego.StegoSecretItem
import com.example.ui.viewmodel.CipherRelayViewModel
import com.example.ui.viewmodel.UiStreamState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.ByteArrayOutputStream
import java.io.File
import java.nio.charset.StandardCharsets

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun MediaStudioScreen(
    viewModel: CipherRelayViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val settings by viewModel.incomingSettings.collectAsStateWithLifecycle()
    val recipientsState by viewModel.recipientsState.collectAsStateWithLifecycle()
    val vaultState by viewModel.vaultState.collectAsStateWithLifecycle()
    val selectedIds by viewModel.selectedRecipientIds.collectAsStateWithLifecycle()
    val selectedGroup by viewModel.selectedGroupName.collectAsStateWithLifecycle()

    val allRecipients = (recipientsState as? UiStreamState.Success)?.data.orEmpty()
    val activeRecipients = remember(allRecipients, selectedIds, selectedGroup) {
        viewModel.resolveActiveRecipients(allRecipients)
    }

    var studioTab by remember { mutableIntStateOf(0) } // 0 = Image Stego Studio, 1 = Audio & Encoding Studio

    // --- Image Steganography Studio State ---
    var coverBitmap by remember { mutableStateOf<Bitmap?>(null) }
    var coverLabel by remember { mutableStateOf("No cover photo selected") }
    var secretItems by remember { mutableStateOf<List<StegoSecretItem>>(emptyList()) }
    var secretTextInput by remember { mutableStateOf("") }
    var autoSelectEngine by remember(settings.autoSelectStegoEngine) { mutableStateOf(settings.autoSelectStegoEngine) }
    var chosenImageMethod by remember(settings.preferredImageStego) { mutableStateOf(settings.preferredImageStego) }
    var chosenCipher by remember(settings.defaultMediaCipher) { mutableStateOf(settings.defaultMediaCipher) }
    var useReedSolomon by remember(settings.enableReedSolomonEcc) { mutableStateOf(settings.enableReedSolomonEcc) }
    var stegoPassphrase by remember { mutableStateOf("") }
    var isProcessingStego by remember { mutableStateOf(false) }
    var stegoStatus by remember { mutableStateOf<String?>(null) }
    var stegoError by remember { mutableStateOf<String?>(null) }
    var lastCarrierPng by remember { mutableStateOf<ByteArray?>(null) }
    var extractedPreviewText by remember { mutableStateOf<String?>(null) }

    // --- Audio & Multi-Format Encoding Studio State ---
    val audioRecorder = remember(context) { EphemeralAudioRecorder(context) }
    var hasAudioPerm by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.RECORD_AUDIO) == PackageManager.PERMISSION_GRANTED
        )
    }
    var isRecording by remember { mutableStateOf(false) }
    var audioInputBytes by remember { mutableStateOf<ByteArray?>(null) }
    var audioInputName by remember { mutableStateOf("No audio / binary input selected") }
    var audioInputMime by remember { mutableStateOf("audio/mp4") }
    var audioTextSeed by remember { mutableStateOf("") }
    var coverWavBytes by remember { mutableStateOf<ByteArray?>(null) }
    var coverWavName by remember { mutableStateOf("Auto ambient lossless WAV cover") }
    var selectedAudioFormat by remember(settings.preferredAudioFormat) { mutableStateOf(settings.preferredAudioFormat) }
    var isEncodingAudio by remember { mutableStateOf(false) }
    var lastAudioOutput by remember { mutableStateOf<MultimediaConversionOutput?>(null) }
    var audioStatus by remember { mutableStateOf<String?>(null) }
    var audioError by remember { mutableStateOf<String?>(null) }
    var playingPreview by remember { mutableStateOf(false) }
    var previewPlayer by remember { mutableStateOf<MediaPlayer?>(null) }

    DisposableEffect(Unit) {
        onDispose {
            audioRecorder.stopAndDiscard()
            runCatching { previewPlayer?.stop(); previewPlayer?.release() }
        }
    }

    val audioPermLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        hasAudioPerm = granted
        if (granted && audioRecorder.startRecording()) isRecording = true
    }

    // Zero-permission Photo Picker for Cover Image
    val coverPhotoPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val bmp = withContext(Dispatchers.IO) { loadScaledBitmap(context, uri, maxDim = 1280) }
            if (bmp != null) {
                coverBitmap = bmp
                coverLabel = "Cover PNG ready (${bmp.width}×${bmp.height})"
                stegoError = null
            } else {
                stegoError = "Unable to decode selected cover image."
            }
        }
    }

    // Zero-permission Photo Picker for Secret Image to conceal inside Cover
    val secretPhotoPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val item = withContext(Dispatchers.IO) {
                val bmp = loadScaledBitmap(context, uri, maxDim = 640) ?: return@withContext null
                val out = ByteArrayOutputStream()
                bmp.compress(Bitmap.CompressFormat.JPEG, 82, out)
                StegoSecretItem(
                    mimeType = "image/jpeg",
                    fileName = "secret_photo_${System.currentTimeMillis()}.jpg",
                    data = out.toByteArray()
                )
            }
            if (item != null) {
                secretItems = secretItems + item
                stegoError = null
            }
        }
    }

    // Zero-permission SAF Document Picker for Secret Audio/File
    val secretFilePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val item = withContext(Dispatchers.IO) {
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return@withContext null
                val mime = context.contentResolver.getType(uri) ?: "application/octet-stream"
                val name = resolveStudioFileName(context, uri)
                StegoSecretItem(mime, name, bytes)
            }
            if (item != null) {
                secretItems = secretItems + item
                stegoError = null
            }
        }
    }

    // Zero-permission Photo Picker for Inspecting / Extracting a received Stego PNG
    val inspectStegoPicker = rememberLauncherForActivityResult(ActivityResultContracts.PickVisualMedia()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        isProcessingStego = true
        stegoError = null
        stegoStatus = null
        scope.launch {
            val result = withContext(Dispatchers.IO) {
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() }
                    ?: return@withContext Result.failure<Pair<com.example.crypto.MediaDecryptedPayload, String>>(IllegalStateException("Could not read image"))
                val privKeys = viewModel.getAllLocalEncPrivateKeys()
                MultimediaEncodingEngine.extractAndDecryptStegoImage(
                    carrierBytes = bytes,
                    recipientId = viewModel.currentUserId,
                    recipientEncPrivKeys = privKeys,
                    passphrase = stegoPassphrase.takeIf { it.isNotBlank() }
                )
            }
            isProcessingStego = false
            result.onSuccess { (decrypted, engineInfo) ->
                stegoStatus = "Extracted via $engineInfo · ${decrypted.algorithm.displayName} · SHA-256 ${decrypted.plaintextSha256Hex.take(16)}…"
                extractedPreviewText = if (decrypted.mimeType.startsWith("text/")) {
                    String(decrypted.plaintext, StandardCharsets.UTF_8)
                } else {
                    "Recovered ${decrypted.fileName} (${decrypted.mimeType}, ${decrypted.plaintext.size} bytes)"
                }
            }.onFailure { err ->
                stegoError = err.message ?: "No hidden CipherRelay payload found or unauthorized key."
            }
        }
    }

    // Audio / Media Input Picker for Audio Encoding Studio
    val audioSourcePicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return@withContext null
                val mime = context.contentResolver.getType(uri) ?: "application/octet-stream"
                val name = resolveStudioFileName(context, uri)
                Triple(bytes, mime, name)
            }
            if (loaded != null) {
                audioInputBytes = loaded.first
                audioInputMime = loaded.second
                audioInputName = "${loaded.third} (${loaded.first.size / 1024} KB)"
                audioError = null
            }
        }
    }

    // Cover WAV Picker for Audio-in-Audio Stego
    val coverWavPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        scope.launch {
            val loaded = withContext(Dispatchers.IO) {
                val bytes = context.contentResolver.openInputStream(uri)?.use { it.readBytes() } ?: return@withContext null
                val name = resolveStudioFileName(context, uri)
                bytes to name
            }
            if (loaded != null) {
                coverWavBytes = loaded.first
                coverWavName = "${loaded.second} (${loaded.first.size / 1024} KB)"
            }
        }
    }

    LazyColumn(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        contentPadding = PaddingValues(top = 10.dp, bottom = 36.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp)
    ) {
        item {
            Column(
                modifier = Modifier.fillMaxWidth().widthIn(max = 680.dp),
                verticalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                Text(
                    text = "Stego & Audio Studio",
                    style = MaterialTheme.typography.headlineMedium,
                    color = MaterialTheme.colorScheme.onBackground
                )
                Text(
                    text = "Encrypt & hide secrets inside lossless PNG cover photos or encode encrypted audio across 12 numeric, acoustic, and image formats.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )

                SingleChoiceSegmentedButtonRow(modifier = Modifier.fillMaxWidth()) {
                    SegmentedButton(
                        selected = studioTab == 0,
                        onClick = { studioTab = 0 },
                        shape = SegmentedButtonDefaults.itemShape(0, 2),
                        icon = { Icon(Icons.Filled.HideImage, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        modifier = Modifier.testTag("studio_tab_image_stego")
                    ) {
                        Text("Image Stego", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                    SegmentedButton(
                        selected = studioTab == 1,
                        onClick = { studioTab = 1 },
                        shape = SegmentedButtonDefaults.itemShape(1, 2),
                        icon = { Icon(Icons.Filled.GraphicEq, contentDescription = null, modifier = Modifier.size(16.dp)) },
                        modifier = Modifier.testTag("studio_tab_audio_encode")
                    ) {
                        Text("Audio & Formats", maxLines = 1, overflow = TextOverflow.Ellipsis)
                    }
                }
            }
        }

        if (studioTab == 0) {
            // ================= IMAGE STEGANOGRAPHY STUDIO =================
            item {
                StudioCard(title = "1. Cover Photograph (Lossless PNG Carrier)", icon = Icons.Filled.Image) {
                    val bmp = coverBitmap
                    if (bmp != null) {
                        Image(
                            bitmap = bmp.asImageBitmap(),
                            contentDescription = "Selected cover photograph",
                            contentScale = ContentScale.Crop,
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(140.dp)
                                .clip(RoundedCornerShape(12.dp))
                        )
                        val caps = remember(bmp) { ImageStegoEngine.estimateAllCapacities(bmp.width, bmp.height) }
                        Text(
                            text = "Capacities: Adaptive LSB ${(caps[ImageStegoMethod.ADAPTIVE_LSB] ?: 0) / 1024} KB · High-Cap LSB ${(caps[ImageStegoMethod.STANDARD_LSB] ?: 0) / 1024} KB · Haar DWT ${(caps[ImageStegoMethod.HAAR_DWT] ?: 0) / 1024} KB · DCT ${(caps[ImageStegoMethod.DCT_MIDFREQ] ?: 0)} B",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.secondary
                        )
                    } else {
                        Text(coverLabel, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    }
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Button(
                            onClick = {
                                coverPhotoPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                            },
                            modifier = Modifier.testTag("studio_pick_cover_button")
                        ) {
                            Text("Choose Cover Photo")
                        }
                        OutlinedButton(
                            onClick = {
                                val synthetic = generateCleanScenicCover(960, 720)
                                coverBitmap = synthetic
                                coverLabel = "Generated scenic cover (960×720)"
                                stegoError = null
                            },
                            modifier = Modifier.testTag("studio_generate_cover_button")
                        ) {
                            Text("Use Clean Scenic Cover")
                        }
                    }
                }
            }

            item {
                StudioCard(title = "2. Secret Payload(s) to Encrypt & Hide", icon = Icons.Filled.AutoFixHigh) {
                    OutlinedTextField(
                        value = secretTextInput,
                        onValueChange = { secretTextInput = it },
                        label = { Text("Secret Text Note (optional)") },
                        modifier = Modifier.fillMaxWidth().testTag("studio_secret_text_input")
                    )
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        OutlinedButton(
                            onClick = {
                                secretPhotoPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                            },
                            modifier = Modifier.testTag("studio_add_secret_photo_button")
                        ) {
                            Text("Add Secret Photo")
                        }
                        OutlinedButton(
                            onClick = { secretFilePicker.launch(arrayOf("*/*")) },
                            modifier = Modifier.testTag("studio_add_secret_file_button")
                        ) {
                            Text("Add Secret Audio/File")
                        }
                        if (secretItems.isNotEmpty()) {
                            OutlinedButton(onClick = { secretItems = emptyList() }) {
                                Text("Clear (${secretItems.size})")
                            }
                        }
                    }
                    if (secretItems.isNotEmpty()) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                Text(
                                    text = "STAGED SECRET PAYLOADS (${secretItems.size})",
                                    style = MaterialTheme.typography.labelSmall,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                secretItems.forEachIndexed { idx, itm ->
                                    Text(
                                        text = "${idx + 1}. ${itm.fileName} (${itm.mimeType}, ${itm.data.size / 1024} KB)",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                }
                            }
                        }
                    }
                }
            }

            item {
                StudioCard(title = "3. Encryption, Stego Engine & Delivery", icon = Icons.Filled.VerifiedUser) {
                    Text("ENCRYPTION CIPHER", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MediaCipherAlgorithm.entries.forEach { alg ->
                            FilterChip(
                                selected = chosenCipher == alg,
                                onClick = { chosenCipher = alg },
                                label = { Text(alg.displayName) }
                            )
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Auto-Select Optimal Stego Engine", style = MaterialTheme.typography.bodySmall)
                        Switch(checked = autoSelectEngine, onCheckedChange = { autoSelectEngine = it })
                    }

                    if (!autoSelectEngine) {
                        FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                            ImageStegoMethod.entries.forEach { m ->
                                FilterChip(
                                    selected = chosenImageMethod == m,
                                    onClick = { chosenImageMethod = m },
                                    label = { Text(m.displayName) }
                                )
                            }
                        }
                    }

                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Text("Reed-Solomon GF(256) Error Correction", style = MaterialTheme.typography.bodySmall)
                        Switch(checked = useReedSolomon, onCheckedChange = { useReedSolomon = it })
                    }

                    OutlinedTextField(
                        value = stegoPassphrase,
                        onValueChange = { stegoPassphrase = it },
                        label = { Text("Optional Passphrase (in addition to peer X25519 keys)") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth()
                    )

                    Text(
                        text = "Stego protection: On recipient screenshot or gallery save, the secret buffer is wiped and the viewer reverts to the normal cover image. Lossless PNG is used; resizing or JPEG recompression destroys embedded bits.",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )

                    if (stegoError != null) {
                        Text(stegoError.orEmpty(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    if (stegoStatus != null) {
                        Text(stegoStatus.orEmpty(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
                    }

                    Button(
                        onClick = {
                            val cover = coverBitmap ?: generateCleanScenicCover(960, 720).also { coverBitmap = it }
                            val staged = buildList {
                                addAll(secretItems)
                                val txt = secretTextInput.trim()
                                if (txt.isNotEmpty()) {
                                    add(
                                        StegoSecretItem(
                                            mimeType = "text/plain",
                                            fileName = "secret_note_${System.currentTimeMillis()}.txt",
                                            data = txt.toByteArray(StandardCharsets.UTF_8)
                                        )
                                    )
                                }
                            }
                            if (staged.isEmpty()) {
                                stegoError = "Add a secret photo, text note, or file first."
                                return@Button
                            }
                            isProcessingStego = true
                            stegoError = null
                            stegoStatus = null
                            scope.launch {
                                val recipientKeys = buildList {
                                    // Always include active recipients AND self so sender can test/decrypt too
                                    activeRecipients.forEach { rec ->
                                        val uid = rec.recipientUid?.takeIf { it.isNotBlank() } ?: rec.id
                                        runCatching { CipherRelayCryptoEngine.fromB64(rec.publicEncKeyB64) }
                                            .getOrNull()?.takeIf { it.size == 32 }?.let { add(uid to it) }
                                    }
                                    add(viewModel.currentUserId to vaultState.activeIdentity.encPublicKey)
                                }.distinctBy { it.first }

                                val res = withContext(Dispatchers.Default) {
                                    MultimediaEncodingEngine.encryptAndEmbedInImage(
                                        coverBitmap = cover,
                                        secrets = staged,
                                        recipientEncPubKeys = recipientKeys,
                                        passphrase = stegoPassphrase.takeIf { it.isNotBlank() },
                                        cipher = chosenCipher,
                                        autoSelectStego = autoSelectEngine,
                                        preferredMethod = chosenImageMethod,
                                        enableReedSolomon = useReedSolomon,
                                        verifyRoundTrip = settings.verifyExtractionBeforeSend
                                    )
                                }
                                isProcessingStego = false
                                res.onSuccess { (convOut, embedRes) ->
                                    lastCarrierPng = convOut.outputBytes
                                    stegoStatus = "Verified (${embedRes.methodUsed.displayName}, ${embedRes.usedBytes / 1024}/${embedRes.capacityBytes / 1024} KB). Relaying lossless PNG carrier to active peer…"
                                    viewModel.handleCapturedDataAutomatically(
                                        rawPlaintext = convOut.outputBytes,
                                        captureType = "PHOTO",
                                        mimeType = "image/png",
                                        originalFileName = convOut.outputFileName
                                    )
                                    secretItems = emptyList()
                                    secretTextInput = ""
                                }.onFailure { err ->
                                    stegoError = err.message ?: "Steganography embedding failed."
                                }
                            }
                        },
                        enabled = !isProcessingStego,
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("studio_embed_and_relay_button")
                    ) {
                        if (isProcessingStego) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        } else {
                            Icon(Icons.Filled.HideImage, contentDescription = null, modifier = Modifier.size(18.dp))
                            Spacer(modifier = Modifier.size(8.dp))
                            Text("Hide Encrypted Secret & Relay PNG")
                        }
                    }

                    OutlinedButton(
                        onClick = {
                            inspectStegoPicker.launch(PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly))
                        },
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("studio_inspect_stego_button")
                    ) {
                        Icon(Icons.Filled.LockOpen, contentDescription = null, modifier = Modifier.size(18.dp))
                        Spacer(modifier = Modifier.size(8.dp))
                        Text("Inspect & Extract Any Stego PNG")
                    }

                    if (extractedPreviewText != null) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = MaterialTheme.colorScheme.secondaryContainer,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(
                                text = extractedPreviewText.orEmpty(),
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSecondaryContainer,
                                modifier = Modifier.padding(12.dp)
                            )
                        }
                    }
                }
            }
        } else {
            // ================= AUDIO ENCRYPTION & 12-FORMAT ENCODING STUDIO =================
            item {
                StudioCard(title = "1. Source Audio, Photo, File or Message", icon = Icons.Filled.AudioFile) {
                    Text(audioInputName, style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurface)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Button(
                            onClick = {
                                if (isRecording) {
                                    isRecording = false
                                    scope.launch {
                                        val bytes = withContext(Dispatchers.IO) { audioRecorder.stopAndConsumeBytes() }
                                        if (bytes != null && bytes.isNotEmpty()) {
                                            audioInputBytes = bytes
                                            audioInputMime = "audio/mp4"
                                            audioInputName = "Recorded Voice (${bytes.size / 1024} KB)"
                                            audioError = null
                                        }
                                    }
                                } else {
                                    if (hasAudioPerm) {
                                        if (audioRecorder.startRecording()) isRecording = true
                                    } else {
                                        audioPermLauncher.launch(Manifest.permission.RECORD_AUDIO)
                                    }
                                }
                            },
                            modifier = Modifier.testTag("studio_record_audio_button")
                        ) {
                            Icon(if (isRecording) Icons.Filled.Stop else Icons.Filled.Mic, contentDescription = null, modifier = Modifier.size(16.dp))
                            Spacer(modifier = Modifier.size(6.dp))
                            Text(if (isRecording) "Stop Recording" else "Record Audio")
                        }
                        OutlinedButton(
                            onClick = { audioSourcePicker.launch(arrayOf("*/*")) },
                            modifier = Modifier.testTag("studio_pick_audio_source_button")
                        ) {
                            Text("Pick Audio / Image / File")
                        }
                    }
                    OutlinedTextField(
                        value = audioTextSeed,
                        onValueChange = { audioTextSeed = it },
                        label = { Text("Or type secret text to encrypt & modulate") },
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth().testTag("studio_audio_text_input")
                    )
                }
            }

            item {
                StudioCard(title = "2. Cipher & Target Format (12 Encoders)", icon = Icons.Filled.GraphicEq) {
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        MediaCipherAlgorithm.entries.forEach { alg ->
                            FilterChip(
                                selected = chosenCipher == alg,
                                onClick = { chosenCipher = alg },
                                label = { Text(alg.displayName) }
                            )
                        }
                    }

                    Text("SELECT REPRESENTATION / CARRIER FORMAT", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                    FlowRow(horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        AudioEncodingFormat.entries.forEach { fmt ->
                            FilterChip(
                                selected = selectedAudioFormat == fmt,
                                onClick = { selectedAudioFormat = fmt },
                                label = { Text(fmt.displayName) },
                                modifier = Modifier.testTag("audio_format_${fmt.id}")
                            )
                        }
                    }

                    Text(
                        text = if (selectedAudioFormat.isReversibleExact) {
                            "Reversible Exact: Encrypts first, then encodes losslessly. Recipient can decode & verify exact SHA-256 hash."
                        } else {
                            "Experimental / Lossy representation: Visual or echo-based transform. Use WAV PCM LSB or Audio → PNG Matrix for guaranteed bit-exact reconstruction."
                        },
                        style = MaterialTheme.typography.labelSmall,
                        color = if (selectedAudioFormat.isReversibleExact) MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.tertiary
                    )

                    if (selectedAudioFormat == AudioEncodingFormat.WAV_LSB || selectedAudioFormat == AudioEncodingFormat.ECHO_HIDING_WAV) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.SpaceBetween,
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Text(coverWavName, style = MaterialTheme.typography.labelSmall, modifier = Modifier.weight(1f))
                            OutlinedButton(onClick = { coverWavPicker.launch(arrayOf("audio/wav", "audio/x-wav", "*/*")) }) {
                                Text("Custom Cover WAV")
                            }
                        }
                    }

                    if (audioError != null) {
                        Text(audioError.orEmpty(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.error)
                    }
                    if (audioStatus != null) {
                        Text(audioStatus.orEmpty(), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.secondary)
                    }

                    Button(
                        onClick = {
                            val rawBytes = audioInputBytes ?: audioTextSeed.trim().takeIf { it.isNotEmpty() }?.toByteArray(StandardCharsets.UTF_8)
                            if (rawBytes == null || rawBytes.isEmpty()) {
                                audioError = "Record audio, pick a file, or enter text first."
                                return@Button
                            }
                            val inMime = if (audioInputBytes != null) audioInputMime else "text/plain"
                            val inName = if (audioInputBytes != null) audioInputName.substringBefore(" (") else "secret_audio_msg.txt"

                            isEncodingAudio = true
                            audioError = null
                            audioStatus = null
                            scope.launch {
                                val recipientKeys = buildList {
                                    activeRecipients.forEach { rec ->
                                        val uid = rec.recipientUid?.takeIf { it.isNotBlank() } ?: rec.id
                                        runCatching { CipherRelayCryptoEngine.fromB64(rec.publicEncKeyB64) }
                                            .getOrNull()?.takeIf { it.size == 32 }?.let { add(uid to it) }
                                    }
                                    add(viewModel.currentUserId to vaultState.activeIdentity.encPublicKey)
                                }.distinctBy { it.first }

                                val res = withContext(Dispatchers.Default) {
                                    MultimediaEncodingEngine.encryptAndEncodeMultimedia(
                                        plaintext = rawBytes,
                                        inputMimeType = inMime,
                                        inputFileName = inName,
                                        targetFormat = selectedAudioFormat,
                                        recipientEncPubKeys = recipientKeys,
                                        cipher = chosenCipher,
                                        coverWavBytes = coverWavBytes,
                                        enableReedSolomon = useReedSolomon
                                    )
                                }
                                isEncodingAudio = false
                                res.onSuccess { out ->
                                    lastAudioOutput = out
                                    audioStatus = "${out.details} · Output: ${out.outputBytes.size / 1024} KB"
                                }.onFailure { err ->
                                    audioError = err.message ?: "Encoding failed."
                                }
                            }
                        },
                        enabled = !isEncodingAudio,
                        modifier = Modifier.fillMaxWidth().height(48.dp).testTag("studio_encrypt_encode_audio_button")
                    ) {
                        if (isEncodingAudio) {
                            CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                        } else {
                            Text("Encrypt & Encode Now")
                        }
                    }

                    // Preview & Actions for Generated Output
                    val out = lastAudioOutput
                    if (out != null) {
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                                Text(
                                    text = "${out.outputFileName} (${out.fidelity.name})",
                                    style = MaterialTheme.typography.labelLarge,
                                    color = MaterialTheme.colorScheme.primary
                                )
                                if (out.outputMimeType == "image/png") {
                                    val bmp = remember(out.outputBytes) {
                                        BitmapFactory.decodeByteArray(out.outputBytes, 0, out.outputBytes.size)
                                    }
                                    if (bmp != null) {
                                        Image(
                                            bitmap = bmp.asImageBitmap(),
                                            contentDescription = "Encoded multimedia PNG output",
                                            contentScale = ContentScale.Fit,
                                            modifier = Modifier.fillMaxWidth().height(160.dp).clip(RoundedCornerShape(10.dp))
                                        )
                                    }
                                } else if (!out.textPreview.isNullOrBlank()) {
                                    Text(
                                        text = out.textPreview,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurface,
                                        maxLines = 5,
                                        overflow = TextOverflow.Ellipsis
                                    )
                                }

                                FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                    if (out.outputMimeType == "audio/wav") {
                                        OutlinedButton(onClick = {
                                            if (playingPreview) {
                                                runCatching { previewPlayer?.stop(); previewPlayer?.release() }
                                                previewPlayer = null
                                                playingPreview = false
                                            } else {
                                                val f = File(context.cacheDir, "studio_preview.wav")
                                                f.writeBytes(out.outputBytes)
                                                val mp = MediaPlayer().apply {
                                                    setDataSource(f.absolutePath)
                                                    prepare()
                                                    setOnCompletionListener { playingPreview = false; runCatching { f.delete() } }
                                                    start()
                                                }
                                                previewPlayer = mp
                                                playingPreview = true
                                            }
                                        }) {
                                            Icon(if (playingPreview) Icons.Filled.Stop else Icons.Filled.PlayArrow, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(modifier = Modifier.size(4.dp))
                                            Text(if (playingPreview) "Stop WAV" else "Play WAV")
                                        }
                                    }
                                    if (!out.textPreview.isNullOrBlank()) {
                                        OutlinedButton(onClick = {
                                            val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                            cb.setPrimaryClip(ClipData.newPlainText("CipherRelay Encoded", String(out.outputBytes, StandardCharsets.UTF_8)))
                                            audioStatus = "Copied encoded text to clipboard."
                                        }) {
                                            Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(modifier = Modifier.size(4.dp))
                                            Text("Copy")
                                        }
                                    }
                                    if (out.fidelity == ConversionFidelity.REVERSIBLE_EXACT) {
                                        OutlinedButton(onClick = {
                                            scope.launch {
                                                val check = withContext(Dispatchers.Default) {
                                                    MultimediaEncodingEngine.decodeAndDecryptMultimedia(
                                                        encodedBytes = out.outputBytes,
                                                        format = selectedAudioFormat,
                                                        recipientId = viewModel.currentUserId,
                                                        recipientEncPrivKeys = viewModel.getAllLocalEncPrivateKeys()
                                                    )
                                                }
                                                check.onSuccess { dec ->
                                                    val matched = dec.plaintextSha256Hex == out.plaintextSha256Hex
                                                    audioStatus = if (matched) {
                                                        "Round-trip verified! Exact SHA-256 match (${dec.plaintextSha256Hex.take(16)}…), ${dec.plaintext.size} bytes recovered."
                                                    } else {
                                                        "Decoded but hash mismatch."
                                                    }
                                                }.onFailure { err ->
                                                    audioError = err.message ?: "Round-trip decode failed."
                                                }
                                            }
                                        }) {
                                            Icon(Icons.Filled.CheckCircle, contentDescription = null, modifier = Modifier.size(16.dp))
                                            Spacer(modifier = Modifier.size(4.dp))
                                            Text("Verify Round-Trip")
                                        }
                                    }
                                    Button(onClick = {
                                        val capType = when {
                                            out.outputMimeType.startsWith("image/") -> "PHOTO"
                                            out.outputMimeType.startsWith("audio/") -> "AUDIO"
                                            else -> "FILE"
                                        }
                                        viewModel.handleCapturedDataAutomatically(
                                            rawPlaintext = out.outputBytes,
                                            captureType = capType,
                                            mimeType = out.outputMimeType,
                                            originalFileName = out.outputFileName
                                        )
                                        audioStatus = "Relaying ${out.outputFileName} to active peer…"
                                    }) {
                                        Text("Relay to Peer")
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun StudioCard(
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
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(icon, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                Text(title, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.onSurface)
            }
            content()
        }
    }
}

private fun loadScaledBitmap(context: Context, uri: Uri, maxDim: Int): Bitmap? = runCatching {
    val raw = context.contentResolver.openInputStream(uri)?.use { BitmapFactory.decodeStream(it) } ?: return null
    if (raw.width <= maxDim && raw.height <= maxDim) return raw
    val scale = maxDim.toFloat() / maxOf(raw.width, raw.height)
    Bitmap.createScaledBitmap(raw, (raw.width * scale).toInt().coerceAtLeast(32), (raw.height * scale).toInt().coerceAtLeast(32), true)
}.getOrNull()

private fun resolveStudioFileName(context: Context, uri: Uri): String {
    context.contentResolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { c ->
        if (c.moveToFirst()) {
            val idx = c.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (idx >= 0) return c.getString(idx) ?: "payload.bin"
        }
    }
    return "payload_${System.currentTimeMillis()}.bin"
}

/** Generates a natural-looking high-entropy gradient+horizon cover photo locally when user taps "Use Clean Scenic Cover". */
private fun generateCleanScenicCover(width: Int, height: Int): Bitmap {
    val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
    val canvas = AndroidCanvas(bmp)
    val skyPaint = Paint().apply {
        shader = LinearGradient(
            0f, 0f, 0f, height.toFloat(),
            intArrayOf(
                AndroidColor.rgb(24, 52, 92),
                AndroidColor.rgb(54, 118, 168),
                AndroidColor.rgb(228, 178, 134),
                AndroidColor.rgb(42, 62, 74)
            ),
            floatArrayOf(0f, 0.45f, 0.72f, 1f),
            Shader.TileMode.CLAMP
        )
    }
    canvas.drawRect(0f, 0f, width.toFloat(), height.toFloat(), skyPaint)
    val sunPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = AndroidColor.argb(180, 255, 224, 168) }
    canvas.drawCircle(width * 0.72f, height * 0.52f, width * 0.11f, sunPaint)
    val hillPaint = Paint(Paint.ANTI_ALIAS_FLAG).apply { color = AndroidColor.rgb(28, 48, 58) }
    canvas.drawOval(-width * 0.1f, height * 0.68f, width * 0.75f, height * 1.15f, hillPaint)
    canvas.drawOval(width * 0.35f, height * 0.72f, width * 1.15f, height * 1.18f, hillPaint)
    return bmp
}
