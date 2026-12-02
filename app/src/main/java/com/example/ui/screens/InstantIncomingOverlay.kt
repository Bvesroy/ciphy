package com.example.ui.screens

import android.app.Activity
import android.content.ContentValues
import android.content.Context
import android.content.ContextWrapper
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.media.MediaPlayer
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.view.WindowManager
import androidx.activity.compose.BackHandler
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.Spring
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.scaleIn
import androidx.compose.animation.slideInVertically
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.gestures.detectHorizontalDragGestures
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ChatBubble
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.GraphicEq
import androidx.compose.material.icons.filled.HideImage
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PhotoCamera
import androidx.compose.material.icons.filled.SaveAlt
import androidx.compose.material.icons.filled.Security
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableFloatStateOf
import androidx.compose.runtime.mutableIntStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.example.crypto.CipherRelayCryptoEngine
import com.example.crypto.DecryptedPackageResult
import com.example.data.EncryptedPackageDoc
import com.example.data.IncomingAnimationStyle
import com.example.data.IncomingExperienceSettings
import com.example.data.IncomingWindowStyle
import com.example.stego.ImageStegoEngine
import com.example.stego.StegoSecretItem
import com.example.ui.viewmodel.InstantPreviewState
import com.example.ui.viewmodel.StegoSecretViewPayload
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.charset.StandardCharsets
import kotlin.math.abs

/**
 * Automatic Opened Foreground Incoming Window & Protected Steganographic Viewer.
 *
 * Completely replaces traditional top-of-screen notification dropdowns:
 * - When `autoOpenIncoming` is enabled in Settings, incoming messages, photos, audio, files,
 *   and steganographic images automatically appear in an opened, visible window on screen
 *   (Centered, Floating, or Expanded with configurable size, animation, auto-close, and grouping).
 * - Zero action buttons on ordinary previews — dismiss smoothly with a left-side slide.
 * - For steganographic images ONLY:
 *   1. Applies `FLAG_SECURE` to block OS screenshots & app-switcher thumbnails.
 *   2. Registers Android 14+ `Activity.ScreenCaptureCallback` and lifecycle-pause guard.
 *   3. On any supported capture event OR when saving to gallery, immediately wipes secret
 *      plaintext buffers from memory and reverts the viewer to the harmless normal cover image
 *      (writing only a scrubbed cover image to gallery with zero trace of the secret payload).
 */
@Composable
fun IncomingOpenedWindowOverlay(
    state: InstantPreviewState,
    queuedCount: Int,
    settings: IncomingExperienceSettings,
    onSelectQueuedNext: () -> Unit,
    onSubmitPasscode: (EncryptedPackageDoc, String) -> Unit,
    onStegoSecretConcealed: (String) -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    val visible = state !is InstantPreviewState.Hidden
    val enterAnim = when (settings.animationStyle) {
        IncomingAnimationStyle.SPRING -> scaleIn(
            initialScale = 0.88f,
            animationSpec = spring(dampingRatio = 0.78f, stiffness = Spring.StiffnessMediumLow)
        ) + fadeIn(tween(180))
        IncomingAnimationStyle.FADE -> fadeIn(tween(220))
        IncomingAnimationStyle.SLIDE_UP -> slideInVertically(
            initialOffsetY = { it / 2 },
            animationSpec = spring(dampingRatio = 0.82f, stiffness = Spring.StiffnessMediumLow)
        ) + fadeIn(tween(180))
    }

    AnimatedVisibility(
        visible = visible,
        enter = enterAnim,
        exit = fadeOut(tween(160)),
        modifier = modifier
    ) {
        if (state is InstantPreviewState.Hidden) return@AnimatedVisibility

        BackHandler(enabled = true) {
            onDismiss()
        }

        val context = LocalContext.current
        val activity = remember(context) { context.findHostActivity() }
        val lifecycleOwner = LocalLifecycleOwner.current
        val scope = rememberCoroutineScope()
        val density = LocalDensity.current
        val dismissThresholdPx = remember(density) { with(density) { 105.dp.toPx() } }
        val offsetX = remember(state) { Animatable(0f) }

        val readyState = state as? InstantPreviewState.Ready
        val isStegoActive = readyState?.stegoSecret != null && !readyState.revertedToCoverOnly

        // 1. Auto-close timer (if configured in Incoming Experience settings)
        LaunchedEffect(state, settings.autoCloseAfterSeconds) {
            if (state is InstantPreviewState.Ready && settings.autoCloseAfterSeconds > 0) {
                delay(settings.autoCloseAfterSeconds * 1000L)
                onDismiss()
            }
        }

        // 2. Stego-only temporary viewing expiry timer
        var remainingStegoSecs by remember(readyState?.pkg?.objectId, settings.stegoViewExpirySeconds) {
            mutableIntStateOf(settings.stegoViewExpirySeconds)
        }
        LaunchedEffect(isStegoActive, settings.stegoViewExpirySeconds) {
            if (isStegoActive && settings.stegoViewExpirySeconds > 0) {
                var sec = settings.stegoViewExpirySeconds
                while (sec > 0) {
                    remainingStegoSecs = sec
                    delay(1000L)
                    sec--
                }
                remainingStegoSecs = 0
                onStegoSecretConcealed("Viewing timer expired — secret cleared and normal cover restored.")
            }
        }

        // 3. Android FLAG_SECURE + Android 14+ ScreenCaptureCallback (ONLY for steganographic secret viewing!)
        DisposableEffect(isStegoActive, settings.flagSecureOnStego, settings.revertToCoverOnCaptureAttempt, activity) {
            if (isStegoActive && activity != null) {
                if (settings.flagSecureOnStego) {
                    activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                var captureCallback: Activity.ScreenCaptureCallback? = null
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && settings.revertToCoverOnCaptureAttempt) {
                    val cb = Activity.ScreenCaptureCallback {
                        onStegoSecretConcealed("Screenshot event detected — secret wiped from memory; normal cover restored.")
                    }
                    captureCallback = cb
                    runCatching {
                        activity.registerScreenCaptureCallback(ContextCompat.getMainExecutor(activity), cb)
                    }
                }
                onDispose {
                    if (settings.flagSecureOnStego) {
                        activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE && captureCallback != null) {
                        runCatching { activity.unregisterScreenCaptureCallback(captureCallback) }
                    }
                }
            } else {
                onDispose { }
            }
        }

        // 4. App-switcher / background pause concealment for steganographic secrets
        DisposableEffect(lifecycleOwner, isStegoActive, settings.revertToCoverOnCaptureAttempt) {
            val observer = LifecycleEventObserver { _, event ->
                if (event == Lifecycle.Event.ON_PAUSE && isStegoActive && settings.revertToCoverOnCaptureAttempt) {
                    onStegoSecretConcealed("App backgrounded — secret cleared; normal cover image shown.")
                }
            }
            lifecycleOwner.lifecycle.addObserver(observer)
            onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
        }

        val dragProgress = (abs(offsetX.value) / (dismissThresholdPx * 2.4f)).coerceIn(0f, 1f)
        val backdropAlpha = when (settings.windowStyle) {
            IncomingWindowStyle.FLOATING -> (0.48f * (1f - dragProgress * 0.75f)).coerceIn(0.05f, 0.48f)
            IncomingWindowStyle.CENTERED -> (0.78f * (1f - dragProgress * 0.75f)).coerceIn(0.08f, 0.78f)
            IncomingWindowStyle.EXPANDED -> (0.94f * (1f - dragProgress * 0.75f)).coerceIn(0.12f, 0.94f)
        }
        val contentAlignment = when (settings.windowStyle) {
            IncomingWindowStyle.FLOATING -> Alignment.Center
            IncomingWindowStyle.CENTERED -> Alignment.Center
            IncomingWindowStyle.EXPANDED -> Alignment.Center
        }
        val windowWidthFraction = if (settings.windowStyle == IncomingWindowStyle.EXPANDED) {
            1f
        } else {
            settings.windowSize.widthFraction
        }
        val windowHeightFraction = when (settings.windowStyle) {
            IncomingWindowStyle.FLOATING -> 0.56f
            IncomingWindowStyle.CENTERED -> 0.76f
            IncomingWindowStyle.EXPANDED -> 1f
        }

        Box(
            modifier = Modifier
                .fillMaxSize()
                .background(Color.Black.copy(alpha = backdropAlpha))
                .pointerInput(state) {
                    detectHorizontalDragGestures(
                        onDragEnd = {
                            scope.launch {
                                if (offsetX.value < -dismissThresholdPx) {
                                    offsetX.animateTo(-1600f, tween(175))
                                    onDismiss()
                                } else {
                                    offsetX.animateTo(
                                        0f,
                                        spring(dampingRatio = 0.75f, stiffness = Spring.StiffnessMedium)
                                    )
                                }
                            }
                        },
                        onDragCancel = {
                            scope.launch {
                                offsetX.animateTo(0f, spring(dampingRatio = 0.75f, stiffness = Spring.StiffnessMedium))
                            }
                        },
                        onHorizontalDrag = { change, dragAmount ->
                            change.consume()
                            scope.launch {
                                // Strictly slide left to dismiss
                                val target = (offsetX.value + dragAmount).coerceAtMost(0f)
                                offsetX.snapTo(target)
                            }
                        }
                    )
                }
                .testTag("instant_preview_overlay"),
            contentAlignment = contentAlignment
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth(windowWidthFraction)
                    .fillMaxHeight(windowHeightFraction)
                    .widthIn(max = 680.dp)
                    .windowInsetsPadding(WindowInsets.safeDrawing)
                    .padding(horizontal = if (settings.windowStyle == IncomingWindowStyle.EXPANDED) 12.dp else 14.dp, vertical = 14.dp)
                    .graphicsLayer {
                        translationX = offsetX.value
                        val scale = 1f - (dragProgress * 0.06f)
                        scaleX = scale
                        scaleY = scale
                        alpha = 1f - (dragProgress * 0.65f)
                    },
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.SpaceBetween
            ) {
                // Top minimal identity + stego protection pill (zero buttons)
                val senderTitle = when (state) {
                    is InstantPreviewState.Loading -> state.senderLabel
                    is InstantPreviewState.NeedsPasscode -> state.senderLabel
                    is InstantPreviewState.Ready -> state.senderLabel
                    is InstantPreviewState.Error -> state.senderLabel
                    InstantPreviewState.Hidden -> ""
                }

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.Center,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.94f),
                        modifier = Modifier.border(
                            1.dp,
                            if (isStegoActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                            RoundedCornerShape(999.dp)
                        )
                    ) {
                        Row(
                            modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(7.dp)
                        ) {
                            Icon(
                                imageVector = if (isStegoActive) Icons.Filled.Security else Icons.Filled.VerifiedUser,
                                contentDescription = null,
                                tint = if (isStegoActive) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.secondary,
                                modifier = Modifier.size(16.dp)
                            )
                            Text(
                                text = buildString {
                                    append(senderTitle)
                                    if (isStegoActive) {
                                        append(" · Protected Stego")
                                        if (remainingStegoSecs > 0) append(" (${remainingStegoSecs}s)")
                                    } else if (readyState?.revertedToCoverOnly == true) {
                                        append(" · Normal Cover Only")
                                    }
                                },
                                style = MaterialTheme.typography.labelLarge,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                        }
                    }

                    if (settings.groupMultipleIncoming && queuedCount > 0) {
                        Spacer(modifier = Modifier.size(8.dp))
                        Surface(
                            shape = RoundedCornerShape(999.dp),
                            color = MaterialTheme.colorScheme.primaryContainer,
                            modifier = Modifier
                                .clip(RoundedCornerShape(999.dp))
                                .clickable { onSelectQueuedNext() }
                                .testTag("incoming_grouped_next_pill")
                        ) {
                            Text(
                                text = "+$queuedCount more",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.onPrimaryContainer,
                                modifier = Modifier.padding(horizontal = 12.dp, vertical = 7.dp)
                            )
                        }
                    }
                }

                // Main Opened Content Body
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxWidth()
                        .padding(vertical = 12.dp),
                    contentAlignment = Alignment.Center
                ) {
                    when (state) {
                        is InstantPreviewState.Loading -> {
                            Surface(
                                shape = RoundedCornerShape(24.dp),
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                modifier = Modifier.fillMaxWidth(0.88f)
                            ) {
                                Column(
                                    modifier = Modifier.padding(28.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(14.dp)
                                ) {
                                    CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                                    Text(
                                        text = "Decrypting locally…",
                                        style = MaterialTheme.typography.titleSmall,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                }
                            }
                        }

                        is InstantPreviewState.NeedsPasscode -> {
                            var passcodeInput by remember(state.pkg.id) { mutableStateOf("") }
                            Surface(
                                shape = RoundedCornerShape(24.dp),
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(24.dp))
                            ) {
                                Column(
                                    modifier = Modifier.padding(22.dp),
                                    horizontalAlignment = Alignment.CenterHorizontally,
                                    verticalArrangement = Arrangement.spacedBy(12.dp)
                                ) {
                                    Icon(
                                        Icons.Filled.Lock,
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.primary,
                                        modifier = Modifier.size(32.dp)
                                    )
                                    Text(
                                        text = "Passcode Protected (Level ${state.pkg.securityLevel})",
                                        style = MaterialTheme.typography.titleMedium,
                                        color = MaterialTheme.colorScheme.onSurface
                                    )
                                    OutlinedTextField(
                                        value = passcodeInput,
                                        onValueChange = { passcodeInput = it },
                                        label = { Text("Enter unlock passcode & press Done") },
                                        visualTransformation = PasswordVisualTransformation(),
                                        singleLine = true,
                                        keyboardOptions = KeyboardOptions(imeAction = ImeAction.Done),
                                        keyboardActions = KeyboardActions(
                                            onDone = {
                                                if (passcodeInput.isNotBlank()) {
                                                    onSubmitPasscode(state.pkg, passcodeInput)
                                                }
                                            }
                                        ),
                                        modifier = Modifier
                                            .fillMaxWidth()
                                            .testTag("instant_preview_passcode_input")
                                    )
                                    if (!state.errorMessage.isNullOrBlank()) {
                                        Text(
                                            text = state.errorMessage,
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.error
                                        )
                                    }
                                }
                            }
                        }

                        is InstantPreviewState.Ready -> {
                            if (state.stegoSecret != null || state.revertedToCoverOnly) {
                                ProtectedStegoPreviewBody(
                                    state = state,
                                    onSaveCoverOnly = {
                                        scope.launch {
                                            val savedClean = withContext(Dispatchers.IO) {
                                                saveSanitizedCoverToGallery(context, state.result.plaintext)
                                            }
                                            val note = if (savedClean) {
                                                "Saved normal cover image only (all secret bits scrubbed & wiped from memory)."
                                            } else {
                                                "Secret cleared from memory — reverted to normal cover image."
                                            }
                                            onStegoSecretConcealed(note)
                                        }
                                    }
                                )
                            } else {
                                DecryptedInstantPreviewBody(result = state.result)
                            }
                        }

                        is InstantPreviewState.Error -> {
                            Surface(
                                shape = RoundedCornerShape(22.dp),
                                color = MaterialTheme.colorScheme.errorContainer,
                                modifier = Modifier.fillMaxWidth(0.92f)
                            ) {
                                Text(
                                    text = state.message,
                                    style = MaterialTheme.typography.bodyMedium,
                                    color = MaterialTheme.colorScheme.onErrorContainer,
                                    textAlign = TextAlign.Center,
                                    modifier = Modifier.padding(22.dp)
                                )
                            }
                        }

                        InstantPreviewState.Hidden -> Unit
                    }
                }

                // Bottom subtle gesture hint (zero buttons)
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color.White.copy(alpha = 0.13f)
                ) {
                    Text(
                        text = if (readyState?.concealmentNotice != null) {
                            readyState.concealmentNotice
                        } else {
                            "← Slide left to dismiss"
                        },
                        style = MaterialTheme.typography.labelMedium,
                        color = Color.White.copy(alpha = 0.88f),
                        textAlign = TextAlign.Center,
                        modifier = Modifier.padding(horizontal = 16.dp, vertical = 7.dp)
                    )
                }
            }
        }
    }
}

/**
 * Floating non-dropdown opened card used ONLY when user disables automatic full opening in Settings.
 * Still NOT a top notification dropdown — appears softly centered/bottom-floating, tap to open, slide left to dismiss.
 */
@Composable
fun ManualIncomingCard(
    pkg: EncryptedPackageDoc?,
    senderLabel: String,
    onTapToPreview: (EncryptedPackageDoc) -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier
) {
    val scope = rememberCoroutineScope()
    val density = LocalDensity.current
    val dismissThresholdPx = remember(density) { with(density) { 96.dp.toPx() } }

    AnimatedVisibility(
        visible = pkg != null,
        enter = scaleIn(initialScale = 0.9f, animationSpec = spring(dampingRatio = 0.8f)) + fadeIn(tween(180)),
        exit = fadeOut(tween(150)),
        modifier = modifier
    ) {
        val arrived = pkg ?: return@AnimatedVisibility
        val offsetX = remember(arrived.id, arrived.objectId) { Animatable(0f) }

        val typeIcon = when {
            arrived.captureType == "PHOTO" -> Icons.Filled.PhotoCamera
            arrived.captureType == "AUDIO" -> Icons.Filled.GraphicEq
            arrived.manifestJson.contains("text/plain", ignoreCase = true) -> Icons.Filled.ChatBubble
            else -> Icons.Filled.Description
        }
        val typeNoun = when {
            arrived.captureType == "PHOTO" -> "Photo"
            arrived.captureType == "AUDIO" -> "Voice Note"
            arrived.manifestJson.contains("text/plain", ignoreCase = true) -> "Message"
            else -> "Encrypted File"
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .windowInsetsPadding(WindowInsets.safeDrawing)
                .padding(horizontal = 18.dp, vertical = 18.dp),
            contentAlignment = Alignment.Center
        ) {
            Surface(
                shape = RoundedCornerShape(22.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                tonalElevation = 8.dp,
                shadowElevation = 12.dp,
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 460.dp)
                    .graphicsLayer {
                        translationX = offsetX.value
                        val progress = (abs(offsetX.value) / (dismissThresholdPx * 2.2f)).coerceIn(0f, 1f)
                        alpha = 1f - (progress * 0.7f)
                    }
                    .border(1.5.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.65f), RoundedCornerShape(22.dp))
                    .clip(RoundedCornerShape(22.dp))
                    .pointerInput(arrived.id, arrived.objectId) {
                        detectHorizontalDragGestures(
                            onDragEnd = {
                                scope.launch {
                                    if (offsetX.value < -dismissThresholdPx) {
                                        offsetX.animateTo(-1400f, tween(170))
                                        onDismiss()
                                    } else {
                                        offsetX.animateTo(0f, spring(dampingRatio = 0.74f))
                                    }
                                }
                            },
                            onHorizontalDrag = { change, dragAmount ->
                                change.consume()
                                scope.launch {
                                    offsetX.snapTo((offsetX.value + dragAmount).coerceAtMost(0f))
                                }
                            }
                        )
                    }
                    .clickable { onTapToPreview(arrived) }
                    .testTag("manual_incoming_card")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 18.dp, vertical = 16.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Box(
                        modifier = Modifier
                            .size(46.dp)
                            .clip(CircleShape)
                            .background(MaterialTheme.colorScheme.primaryContainer),
                        contentAlignment = Alignment.Center
                    ) {
                        Icon(typeIcon, contentDescription = typeNoun, tint = MaterialTheme.colorScheme.primary)
                    }
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Encrypted $typeNoun from $senderLabel",
                            style = MaterialTheme.typography.titleSmall,
                            color = MaterialTheme.colorScheme.onSurface
                        )
                        Text(
                            text = "Tap to open preview · ← Slide left to dismiss",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                }
            }
        }
    }
}

/**
 * Special viewing body for Steganographic Images ONLY.
 * Displays the decrypted hidden secret inside the FLAG_SECURE viewer; if a screenshot event
 * or gallery-save action occurs, reverts immediately to the scrubbed normal cover image.
 */
@Composable
private fun ProtectedStegoPreviewBody(
    state: InstantPreviewState.Ready,
    onSaveCoverOnly: () -> Unit
) {
    val coverBitmap by produceState<Bitmap?>(initialValue = null, key1 = state.result.manifest.objectId) {
        value = withContext(Dispatchers.Default) {
            BitmapFactory.decodeByteArray(state.result.plaintext, 0, state.result.plaintext.size)
        }
    }
    var selectedItemIdx by remember(state.stegoSecret) { mutableIntStateOf(0) }

    if (state.revertedToCoverOnly || state.stegoSecret == null) {
        // Reverted mode: show ONLY the normal cover image with zero secret trace
        Surface(
            shape = RoundedCornerShape(24.dp),
            color = MaterialTheme.colorScheme.surfaceContainerLowest,
            modifier = Modifier
                .fillMaxSize()
                .border(1.dp, Color.White.copy(alpha = 0.22f), RoundedCornerShape(24.dp))
                .testTag("stego_reverted_cover_view")
        ) {
            Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                val bmp = coverBitmap
                if (bmp != null) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Normal cover image",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier.fillMaxSize()
                    )
                }
                Surface(
                    shape = RoundedCornerShape(999.dp),
                    color = Color.Black.copy(alpha = 0.68f),
                    modifier = Modifier
                        .align(Alignment.BottomCenter)
                        .padding(14.dp)
                ) {
                    Row(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 7.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp)
                    ) {
                        Icon(Icons.Filled.HideImage, contentDescription = null, tint = Color.White, modifier = Modifier.size(16.dp))
                        Text(
                            text = "Normal cover image only — secret purged from view",
                            style = MaterialTheme.typography.labelSmall,
                            color = Color.White
                        )
                    }
                }
            }
        }
        return
    }

    val secretPayload: StegoSecretViewPayload = state.stegoSecret
    val items = secretPayload.items
    val activeSecret: StegoSecretItem = items.getOrElse(selectedItemIdx) { items.first() }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .testTag("stego_secret_viewer"),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // Subtle stego engine provenance + sanitized save strip
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text(
                text = "Hidden via ${secretPayload.engineInfo} · ${secretPayload.cipherName}",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.primary,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f)
            )
            Surface(
                shape = RoundedCornerShape(999.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh.copy(alpha = 0.85f),
                modifier = Modifier
                    .clip(RoundedCornerShape(999.dp))
                    .clickable { onSaveCoverOnly() }
                    .testTag("stego_save_cover_only_chip")
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(4.dp)
                ) {
                    Icon(Icons.Filled.SaveAlt, contentDescription = "Save clean cover to gallery", tint = MaterialTheme.colorScheme.onSurface, modifier = Modifier.size(14.dp))
                    Text("Save Cover", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurface)
                }
            }
        }

        // Multi-payload switcher chips when sender embedded >1 secret in one cover
        if (items.size > 1) {
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                items.forEachIndexed { idx, itm ->
                    val selected = idx == selectedItemIdx
                    Surface(
                        shape = RoundedCornerShape(999.dp),
                        color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier
                            .clip(RoundedCornerShape(999.dp))
                            .clickable { selectedItemIdx = idx }
                    ) {
                        Text(
                            text = "Secret ${idx + 1}",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 5.dp)
                        )
                    }
                }
            }
        }

        // Render the secret payload (Image, Text, Audio, or File)
        Box(modifier = Modifier.weight(1f).fillMaxWidth(), contentAlignment = Alignment.Center) {
            when {
                activeSecret.mimeType.startsWith("image/") -> {
                    val secretBmp by produceState<Bitmap?>(initialValue = null, key1 = activeSecret.fileName to selectedItemIdx) {
                        value = withContext(Dispatchers.Default) {
                            BitmapFactory.decodeByteArray(activeSecret.data, 0, activeSecret.data.size)
                        }
                    }
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.surfaceContainerLowest,
                        modifier = Modifier
                            .fillMaxSize()
                            .border(1.5.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.5f), RoundedCornerShape(24.dp))
                    ) {
                        val bmp = secretBmp
                        if (bmp != null) {
                            Image(
                                bitmap = bmp.asImageBitmap(),
                                contentDescription = "Decrypted hidden secret image",
                                contentScale = ContentScale.Fit,
                                modifier = Modifier.fillMaxSize()
                            )
                        } else {
                            Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                                CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                            }
                        }
                    }
                }
                activeSecret.mimeType.startsWith("text/") -> {
                    val secretText = remember(activeSecret.fileName, selectedItemIdx) {
                        String(activeSecret.data, StandardCharsets.UTF_8)
                    }
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        modifier = Modifier
                            .fillMaxWidth()
                            .border(1.5.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.5f), RoundedCornerShape(24.dp))
                    ) {
                        Column(
                            modifier = Modifier.verticalScroll(rememberScrollState()).padding(24.dp),
                            verticalArrangement = Arrangement.spacedBy(10.dp)
                        ) {
                            Text("HIDDEN SECRET MESSAGE", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
                            Text(secretText, style = MaterialTheme.typography.headlineSmall, color = MaterialTheme.colorScheme.onSurface)
                        }
                    }
                }
                activeSecret.mimeType.startsWith("audio/") -> {
                    RawBytesAudioPlayerCard(
                        audioId = "${state.result.manifest.objectId}_stego_$selectedItemIdx",
                        audioBytes = activeSecret.data,
                        extension = if (activeSecret.mimeType.contains("wav")) "wav" else "m4a"
                    )
                }
                else -> {
                    Surface(
                        shape = RoundedCornerShape(24.dp),
                        color = MaterialTheme.colorScheme.surfaceContainer,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(
                            modifier = Modifier.padding(24.dp),
                            horizontalAlignment = Alignment.CenterHorizontally,
                            verticalArrangement = Arrangement.spacedBy(8.dp)
                        ) {
                            Icon(Icons.Filled.Description, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(40.dp))
                            Text(activeSecret.fileName, style = MaterialTheme.typography.titleMedium, color = MaterialTheme.colorScheme.onSurface)
                            Text("${activeSecret.mimeType} · ${activeSecret.data.size} bytes", style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun DecryptedInstantPreviewBody(result: DecryptedPackageResult) {
    val mime = result.manifest.mimeType.lowercase()
    val captureType = result.manifest.captureType.uppercase()

    when {
        mime.startsWith("image/") || captureType == "PHOTO" -> {
            val bitmap by produceState<Bitmap?>(initialValue = null, key1 = result.manifest.objectId) {
                value = withContext(Dispatchers.Default) {
                    BitmapFactory.decodeByteArray(result.plaintext, 0, result.plaintext.size)
                }
            }
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainerLowest,
                modifier = Modifier
                    .fillMaxSize()
                    .border(1.dp, Color.White.copy(alpha = 0.18f), RoundedCornerShape(24.dp))
            ) {
                val bmp = bitmap
                if (bmp != null) {
                    Image(
                        bitmap = bmp.asImageBitmap(),
                        contentDescription = "Decrypted photo preview",
                        contentScale = ContentScale.Fit,
                        modifier = Modifier
                            .fillMaxSize()
                            .clip(RoundedCornerShape(24.dp))
                            .testTag("instant_preview_photo")
                    )
                } else {
                    Box(contentAlignment = Alignment.Center, modifier = Modifier.fillMaxSize()) {
                        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                    }
                }
            }
        }

        mime.startsWith("audio/") || captureType == "AUDIO" -> {
            RawBytesAudioPlayerCard(
                audioId = result.manifest.objectId,
                audioBytes = result.plaintext,
                extension = if (mime.contains("wav")) "wav" else "m4a"
            )
        }

        mime.startsWith("text/") || result.manifest.displayName.endsWith(".txt", ignoreCase = true) -> {
            val messageText = remember(result.manifest.objectId) {
                String(result.plaintext, StandardCharsets.UTF_8)
            }
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f), RoundedCornerShape(24.dp))
            ) {
                Column(
                    modifier = Modifier
                        .verticalScroll(rememberScrollState())
                        .padding(24.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.ChatBubble,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(26.dp)
                    )
                    Text(
                        text = messageText,
                        style = MaterialTheme.typography.headlineSmall,
                        color = MaterialTheme.colorScheme.onSurface,
                        modifier = Modifier.testTag("instant_preview_text")
                    )
                }
            }
        }

        else -> {
            Surface(
                shape = RoundedCornerShape(24.dp),
                color = MaterialTheme.colorScheme.surfaceContainer,
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(24.dp))
            ) {
                Column(
                    modifier = Modifier.padding(26.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                    verticalArrangement = Arrangement.spacedBy(10.dp)
                ) {
                    Icon(
                        imageVector = Icons.Filled.Description,
                        contentDescription = null,
                        tint = MaterialTheme.colorScheme.primary,
                        modifier = Modifier.size(44.dp)
                    )
                    Text(
                        text = result.manifest.displayName.ifBlank { "Decrypted File" },
                        style = MaterialTheme.typography.titleLarge,
                        color = MaterialTheme.colorScheme.onSurface,
                        textAlign = TextAlign.Center
                    )
                    Text(
                        text = "${result.manifest.mimeType} · ${result.plaintext.size / 1024} KB · Ed25519 Verified",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }
        }
    }
}

@Composable
private fun RawBytesAudioPlayerCard(
    audioId: String,
    audioBytes: ByteArray,
    extension: String
) {
    val context = LocalContext.current
    var isPlaying by remember { mutableStateOf(false) }
    var progress by remember { mutableFloatStateOf(0f) }
    var playerRef by remember { mutableStateOf<MediaPlayer?>(null) }

    DisposableEffect(audioId) {
        val tempFile = File(context.cacheDir, "ephemeral_preview_${audioId}.$extension")
        var mp: MediaPlayer? = null
        try {
            tempFile.writeBytes(audioBytes)
            mp = MediaPlayer().apply {
                setDataSource(tempFile.absolutePath)
                prepare()
                setOnCompletionListener {
                    isPlaying = false
                    progress = 1f
                }
                start()
            }
            playerRef = mp
            isPlaying = true
        } catch (_: Exception) {
            isPlaying = false
        }

        onDispose {
            runCatching { mp?.stop() }
            runCatching { mp?.release() }
            runCatching { tempFile.delete() }
            playerRef = null
        }
    }

    LaunchedEffect(isPlaying, playerRef) {
        while (isPlaying) {
            val mp = playerRef
            if (mp != null && mp.duration > 0) {
                progress = (mp.currentPosition.toFloat() / mp.duration.toFloat()).coerceIn(0f, 1f)
            }
            delay(80L)
        }
    }

    val waveTransition = rememberInfiniteTransition(label = "audio_wave")
    val wavePhase by waveTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(tween(650), RepeatMode.Reverse),
        label = "wave_phase"
    )
    val accent = MaterialTheme.colorScheme.primary

    Surface(
        shape = RoundedCornerShape(24.dp),
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, accent.copy(alpha = 0.4f), RoundedCornerShape(24.dp))
            .clickable(
                interactionSource = remember { MutableInteractionSource() },
                indication = null
            ) {
                val mp = playerRef ?: return@clickable
                if (mp.isPlaying) {
                    mp.pause()
                    isPlaying = false
                } else {
                    if (progress >= 0.99f) mp.seekTo(0)
                    mp.start()
                    isPlaying = true
                }
            }
            .testTag("instant_preview_audio")
    ) {
        Column(
            modifier = Modifier.padding(26.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Canvas(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(64.dp)
            ) {
                val bars = 18
                val spacing = size.width / (bars + 1)
                val midY = size.height / 2f
                for (i in 0 until bars) {
                    val norm = if (isPlaying) {
                        val wave = ((i * 37 % 10) / 10f) * 0.6f + wavePhase * 0.4f
                        wave.coerceIn(0.2f, 1f)
                    } else {
                        0.22f
                    }
                    val halfH = (size.height * 0.44f) * norm
                    val x = spacing * (i + 1)
                    drawLine(
                        color = accent,
                        start = Offset(x, midY - halfH),
                        end = Offset(x, midY + halfH),
                        strokeWidth = 5.dp.toPx(),
                        cap = StrokeCap.Round
                    )
                }
            }

            LinearProgressIndicator(
                progress = { progress },
                modifier = Modifier
                    .fillMaxWidth()
                    .height(4.dp)
                    .clip(RoundedCornerShape(999.dp)),
                color = accent
            )

            Text(
                text = if (isPlaying) "Playing encrypted audio · Tap to pause" else "Paused · Tap to play",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )
        }
    }
}

/**
 * Strips all steganographic payload bits from a carrier image and writes ONLY the clean,
 * harmless normal cover image into MediaStore Pictures (never exposing any secret!).
 */
private fun saveSanitizedCoverToGallery(context: Context, carrierBytes: ByteArray): Boolean = runCatching {
    val bmp = BitmapFactory.decodeByteArray(carrierBytes, 0, carrierBytes.size) ?: return false
    val cleanCoverJpeg = ImageStegoEngine.stripStegoToCleanCover(bmp)
    val values = ContentValues().apply {
        put(MediaStore.Images.Media.DISPLAY_NAME, "cover_${System.currentTimeMillis()}.jpg")
        put(MediaStore.Images.Media.MIME_TYPE, "image/jpeg")
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            put(MediaStore.Images.Media.RELATIVE_PATH, Environment.DIRECTORY_PICTURES + "/CipherRelay")
            put(MediaStore.Images.Media.IS_PENDING, 1)
        }
    }
    val resolver = context.contentResolver
    val uri = resolver.insert(MediaStore.Images.Media.EXTERNAL_CONTENT_URI, values) ?: return false
    resolver.openOutputStream(uri)?.use { it.write(cleanCoverJpeg) }
    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
        values.clear()
        values.put(MediaStore.Images.Media.IS_PENDING, 0)
        resolver.update(uri, values, null, null)
    }
    true
}.getOrDefault(false)

private tailrec fun Context.findHostActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findHostActivity()
    else -> null
}
