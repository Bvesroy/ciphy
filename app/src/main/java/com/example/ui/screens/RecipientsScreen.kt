package com.example.ui.screens

import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.GppBad
import androidx.compose.material.icons.filled.PersonAdd
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Star
import androidx.compose.material.icons.filled.VerifiedUser
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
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
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.graphics.BitmapFactory
import android.net.Uri
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.material.icons.filled.Bolt
import androidx.compose.material.icons.filled.ContentCopy
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.QrCode2
import androidx.compose.material.icons.filled.QrCodeScanner
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Visibility
import androidx.compose.material.icons.filled.VisibilityOff
import androidx.compose.material3.SegmentedButton
import androidx.compose.material3.SegmentedButtonDefaults
import androidx.compose.material3.SingleChoiceSegmentedButtonRow
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import com.example.crypto.PairingQrCodec
import com.example.data.RecipientProfileDoc
import com.example.delivery.DeliveryChannelType
import com.example.delivery.RoutingPolicy
import com.example.ui.viewmodel.CipherRelayViewModel
import com.example.ui.viewmodel.UiStreamState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import org.json.JSONObject

@OptIn(ExperimentalMaterial3Api::class, ExperimentalLayoutApi::class)
@Composable
fun RecipientsScreen(
    viewModel: CipherRelayViewModel,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val recipientsState by viewModel.recipientsState.collectAsStateWithLifecycle()
    val vaultState by viewModel.vaultState.collectAsStateWithLifecycle()
    val myPairingPassword by viewModel.myPairingPassword.collectAsStateWithLifecycle()
    val selectedIds by viewModel.selectedRecipientIds.collectAsStateWithLifecycle()

    val myQrPayload = remember(vaultState, myPairingPassword, viewModel.currentUserId) {
        viewModel.buildMyPairingQrString(vaultState, myPairingPassword)
    }

    var showAddSheet by remember { mutableStateOf(false) }
    var showMyQrDialog by remember { mutableStateOf(false) }
    var showQrScannerDialog by remember { mutableStateOf(false) }
    var editingMyPassword by remember { mutableStateOf(false) }
    var customMyPasswordInput by remember(myPairingPassword) { mutableStateOf(myPairingPassword) }

    // Two explicit connection methods: 0 = ID + Pairing Password, 1 = Scan QR Code
    var connectMethodIndex by remember { mutableStateOf(0) }

    // Peer Pairing inputs
    var pairPeerUid by remember { mutableStateOf("") }
    var pairPeerPassword by remember { mutableStateOf("") }
    var showPeerPassword by remember { mutableStateOf(false) }
    var pairPeerNickname by remember { mutableStateOf("") }
    var isPairingPeer by remember { mutableStateOf(false) }
    var pairingFeedback by remember { mutableStateOf<String?>(null) }
    var pairingError by remember { mutableStateOf<String?>(null) }

    // Direct Photo Picker QR import (zero storage permissions)
    val qrPhotoPickerLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.PickVisualMedia()
    ) { uri: Uri? ->
        if (uri == null) return@rememberLauncherForActivityResult
        isPairingPeer = true
        pairingError = null
        pairingFeedback = null
        scope.launch {
            val decoded = withContext(Dispatchers.IO) {
                runCatching {
                    context.contentResolver.openInputStream(uri)?.use { stream ->
                        BitmapFactory.decodeStream(stream)?.let { PairingQrCodec.decodeFromBitmap(it) }
                    }
                }.getOrNull()
            }
            if (decoded.isNullOrBlank()) {
                isPairingPeer = false
                pairingError = "No QR code found in the selected photo. Try a sharper screenshot or use live camera scan."
                return@launch
            }
            val res = viewModel.pairByQrPayload(decoded, selectImmediately = true)
            isPairingPeer = false
            res.onSuccess { label ->
                pairingFeedback = "QR verified & connected to $label — every photo, audio, or file now transfers instantly."
            }.onFailure { err ->
                pairingError = err.message ?: "QR connection failed."
            }
        }
    }

    Box(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 10.dp),
        contentAlignment = Alignment.TopCenter
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .widthIn(max = 680.dp)
        ) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Column {
                    Text(
                        text = "Recipients & Instant Pairing",
                        style = MaterialTheme.typography.headlineMedium,
                        color = MaterialTheme.colorScheme.onBackground
                    )
                    Text(
                        text = "Connect by User ID + Pairing Password or by scanning a QR code. Select a peer and every capture transfers instantly.",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))

            when (val state = recipientsState) {
                is UiStreamState.Loading -> {
                    Box(modifier = Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator(color = MaterialTheme.colorScheme.primary)
                    }
                }
                is UiStreamState.Error -> {
                    Surface(
                        color = MaterialTheme.colorScheme.errorContainer,
                        shape = MaterialTheme.shapes.medium,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(
                            text = state.message,
                            color = MaterialTheme.colorScheme.onErrorContainer,
                            style = MaterialTheme.typography.bodySmall,
                            modifier = Modifier.padding(14.dp)
                        )
                    }
                }
                is UiStreamState.Success -> {
                    val activeSet = viewModel.resolveActiveRecipients(state.data).map { it.id }.toSet()
                    LazyColumn(
                        verticalArrangement = Arrangement.spacedBy(10.dp),
                        contentPadding = PaddingValues(bottom = 88.dp)
                    ) {
                        // --- Card 1: Share My Relay ID, Pairing Password & QR Code ---
                        item {
                            Surface(
                                shape = MaterialTheme.shapes.large,
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, MaterialTheme.colorScheme.primary.copy(alpha = 0.35f), MaterialTheme.shapes.large)
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Icon(Icons.Filled.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary, modifier = Modifier.size(18.dp))
                                        Text(
                                            text = "My Relay ID, Password & QR Code",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }
                                    Text(
                                        text = "Let another CipherRelay user scan your QR code or enter your User ID + Pairing Password to verify your keys and connect instantly.",
                                        style = MaterialTheme.typography.bodySmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant
                                    )

                                    Row(
                                        modifier = Modifier.fillMaxWidth(),
                                        horizontalArrangement = Arrangement.spacedBy(12.dp),
                                        verticalAlignment = Alignment.CenterVertically
                                    ) {
                                        PairingQrBitmapCard(
                                            qrPayload = myQrPayload,
                                            size = 104.dp,
                                            modifier = Modifier
                                                .clickable { showMyQrDialog = true }
                                                .testTag("my_inline_qr_preview")
                                        )
                                        Surface(
                                            shape = RoundedCornerShape(10.dp),
                                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                            modifier = Modifier.weight(1f)
                                        ) {
                                            Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                                                Text("MY USER ID", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                                Text(
                                                    text = viewModel.currentUserId,
                                                    style = MaterialTheme.typography.labelMedium,
                                                    color = MaterialTheme.colorScheme.onSurface,
                                                    maxLines = 2,
                                                    overflow = TextOverflow.Ellipsis
                                                )
                                                Spacer(modifier = Modifier.height(4.dp))
                                                Text("MY PAIRING PASSWORD", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                                                Text(myPairingPassword, style = MaterialTheme.typography.titleSmall, color = MaterialTheme.colorScheme.primary)
                                            }
                                        }
                                    }

                                    if (editingMyPassword) {
                                        OutlinedTextField(
                                            value = customMyPasswordInput,
                                            onValueChange = { customMyPasswordInput = it },
                                            label = { Text("Custom Pairing Password (min 4 chars)") },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth().testTag("custom_pairing_password_input")
                                        )
                                        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                            Button(
                                                onClick = {
                                                    viewModel.updateMyPairingPassword(customMyPasswordInput)
                                                    editingMyPassword = false
                                                },
                                                enabled = customMyPasswordInput.trim().length >= 4
                                            ) {
                                                Text("Save Password")
                                            }
                                            OutlinedButton(onClick = { editingMyPassword = false }) {
                                                Text("Cancel")
                                            }
                                        }
                                    } else {
                                        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                                            Button(
                                                onClick = { showMyQrDialog = true },
                                                modifier = Modifier.testTag("show_my_qr_button")
                                            ) {
                                                Icon(Icons.Filled.QrCode2, contentDescription = null, modifier = Modifier.size(16.dp))
                                                Spacer(modifier = Modifier.size(6.dp))
                                                Text("Show Full QR")
                                            }
                                            OutlinedButton(
                                                onClick = {
                                                    val cb = context.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
                                                    cb.setPrimaryClip(
                                                        ClipData.newPlainText(
                                                            "CipherRelay Invite",
                                                            "CipherRelay User ID: ${viewModel.currentUserId}\nPairing Password: $myPairingPassword"
                                                        )
                                                    )
                                                },
                                                modifier = Modifier.testTag("copy_my_pairing_invite_button")
                                            ) {
                                                Icon(Icons.Filled.ContentCopy, contentDescription = null, modifier = Modifier.size(16.dp))
                                                Spacer(modifier = Modifier.size(6.dp))
                                                Text("Copy ID + Password")
                                            }
                                            OutlinedButton(onClick = { editingMyPassword = true }) {
                                                Text("Edit")
                                            }
                                            OutlinedButton(onClick = { viewModel.regenerateMyPairingPassword() }) {
                                                Icon(Icons.Filled.Refresh, contentDescription = null, modifier = Modifier.size(16.dp))
                                                Spacer(modifier = Modifier.size(4.dp))
                                                Text("New")
                                            }
                                        }
                                    }
                                }
                            }
                        }

                        // --- Card 2: Connect Peer (2 Methods: Pairing Password + User ID OR Scan QR Code) ---
                        item {
                            Surface(
                                shape = MaterialTheme.shapes.large,
                                color = MaterialTheme.colorScheme.surfaceContainer,
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.large)
                            ) {
                                Column(
                                    modifier = Modifier.padding(14.dp),
                                    verticalArrangement = Arrangement.spacedBy(10.dp)
                                ) {
                                    Row(
                                        verticalAlignment = Alignment.CenterVertically,
                                        horizontalArrangement = Arrangement.spacedBy(8.dp)
                                    ) {
                                        Icon(Icons.Filled.Bolt, contentDescription = null, tint = MaterialTheme.colorScheme.secondary, modifier = Modifier.size(18.dp))
                                        Text(
                                            text = "Connect Peer",
                                            style = MaterialTheme.typography.titleSmall,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                    }

                                    SingleChoiceSegmentedButtonRow(
                                        modifier = Modifier.fillMaxWidth()
                                    ) {
                                        SegmentedButton(
                                            selected = connectMethodIndex == 0,
                                            onClick = {
                                                connectMethodIndex = 0
                                                pairingError = null
                                            },
                                            shape = SegmentedButtonDefaults.itemShape(index = 0, count = 2),
                                            icon = {
                                                Icon(Icons.Filled.Key, contentDescription = null, modifier = Modifier.size(16.dp))
                                            },
                                            modifier = Modifier.testTag("connect_method_password_tab")
                                        ) {
                                            Text("ID + Password", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                        SegmentedButton(
                                            selected = connectMethodIndex == 1,
                                            onClick = {
                                                connectMethodIndex = 1
                                                pairingError = null
                                            },
                                            shape = SegmentedButtonDefaults.itemShape(index = 1, count = 2),
                                            icon = {
                                                Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp))
                                            },
                                            modifier = Modifier.testTag("connect_method_qr_tab")
                                        ) {
                                            Text("Scan QR Code", maxLines = 1, overflow = TextOverflow.Ellipsis)
                                        }
                                    }

                                    if (connectMethodIndex == 0) {
                                        OutlinedTextField(
                                            value = pairPeerUid,
                                            onValueChange = { pairPeerUid = it; pairingError = null; pairingFeedback = null },
                                            label = { Text("Peer's User ID") },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth().testTag("pair_peer_uid_input")
                                        )
                                        OutlinedTextField(
                                            value = pairPeerPassword,
                                            onValueChange = { pairPeerPassword = it; pairingError = null; pairingFeedback = null },
                                            label = { Text("Peer's Pairing Password") },
                                            visualTransformation = if (showPeerPassword) VisualTransformation.None else PasswordVisualTransformation(),
                                            trailingIcon = {
                                                IconButton(onClick = { showPeerPassword = !showPeerPassword }) {
                                                    Icon(
                                                        imageVector = if (showPeerPassword) Icons.Filled.VisibilityOff else Icons.Filled.Visibility,
                                                        contentDescription = if (showPeerPassword) "Hide password" else "Show password"
                                                    )
                                                }
                                            },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth().testTag("pair_peer_password_input")
                                        )
                                        OutlinedTextField(
                                            value = pairPeerNickname,
                                            onValueChange = { pairPeerNickname = it },
                                            label = { Text("Nickname (Optional)") },
                                            singleLine = true,
                                            modifier = Modifier.fillMaxWidth()
                                        )
                                        Button(
                                            onClick = {
                                                isPairingPeer = true
                                                pairingError = null
                                                pairingFeedback = null
                                                scope.launch {
                                                    val res = viewModel.pairAndAddPeerByPassword(
                                                        peerUid = pairPeerUid,
                                                        pairingPassword = pairPeerPassword,
                                                        customNickname = pairPeerNickname,
                                                        selectImmediately = true
                                                    )
                                                    isPairingPeer = false
                                                    res.onSuccess { label ->
                                                        pairingFeedback = "Verified & selected $label — every photo, audio, or file now transfers instantly."
                                                        pairPeerUid = ""
                                                        pairPeerPassword = ""
                                                        pairPeerNickname = ""
                                                    }.onFailure { err ->
                                                        pairingError = err.message ?: "Pairing failed."
                                                    }
                                                }
                                            },
                                            enabled = !isPairingPeer && pairPeerUid.isNotBlank() && pairPeerPassword.trim().length >= 4,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(48.dp)
                                                .testTag("pair_peer_button")
                                        ) {
                                            if (isPairingPeer) {
                                                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                                            } else {
                                                Icon(Icons.Filled.VerifiedUser, contentDescription = null, modifier = Modifier.size(18.dp))
                                                Spacer(modifier = Modifier.size(8.dp))
                                                Text("Verify Password & Connect")
                                            }
                                        }
                                    } else {
                                        Surface(
                                            shape = RoundedCornerShape(12.dp),
                                            color = MaterialTheme.colorScheme.surfaceContainerHigh,
                                            modifier = Modifier.fillMaxWidth()
                                        ) {
                                            Column(
                                                modifier = Modifier.padding(14.dp),
                                                verticalArrangement = Arrangement.spacedBy(8.dp),
                                                horizontalAlignment = Alignment.CenterHorizontally
                                            ) {
                                                Icon(
                                                    Icons.Filled.QrCodeScanner,
                                                    contentDescription = null,
                                                    tint = MaterialTheme.colorScheme.primary,
                                                    modifier = Modifier.size(34.dp)
                                                )
                                                Text(
                                                    text = "Point your camera at the other person's CipherRelay QR code to cryptographically verify their keys and connect immediately.",
                                                    style = MaterialTheme.typography.bodySmall,
                                                    color = MaterialTheme.colorScheme.onSurfaceVariant
                                                )
                                            }
                                        }
                                        Button(
                                            onClick = {
                                                pairingError = null
                                                pairingFeedback = null
                                                showQrScannerDialog = true
                                            },
                                            enabled = !isPairingPeer,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(48.dp)
                                                .testTag("scan_qr_code_button")
                                        ) {
                                            if (isPairingPeer) {
                                                CircularProgressIndicator(modifier = Modifier.size(18.dp), strokeWidth = 2.dp, color = MaterialTheme.colorScheme.onPrimary)
                                            } else {
                                                Icon(Icons.Filled.QrCodeScanner, contentDescription = null, modifier = Modifier.size(18.dp))
                                                Spacer(modifier = Modifier.size(8.dp))
                                                Text("Scan Peer's QR Code")
                                            }
                                        }
                                        OutlinedButton(
                                            onClick = {
                                                qrPhotoPickerLauncher.launch(
                                                    PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageOnly)
                                                )
                                            },
                                            enabled = !isPairingPeer,
                                            modifier = Modifier
                                                .fillMaxWidth()
                                                .height(48.dp)
                                                .testTag("import_qr_photo_button")
                                        ) {
                                            Icon(Icons.Filled.PhotoLibrary, contentDescription = null, modifier = Modifier.size(18.dp))
                                            Spacer(modifier = Modifier.size(8.dp))
                                            Text("Scan QR from Photo")
                                        }
                                    }

                                    if (pairingError != null) {
                                        Text(
                                            text = pairingError.orEmpty(),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.error
                                        )
                                    }
                                    if (pairingFeedback != null) {
                                        Text(
                                            text = pairingFeedback.orEmpty(),
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.secondary
                                        )
                                    }
                                }
                            }
                        }

                        if (state.data.isEmpty()) {
                            item {
                                Surface(
                                    shape = MaterialTheme.shapes.large,
                                    color = MaterialTheme.colorScheme.surfaceContainer,
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .border(1.dp, MaterialTheme.colorScheme.outlineVariant, MaterialTheme.shapes.large)
                                ) {
                                    Column(
                                        modifier = Modifier.padding(20.dp),
                                        verticalArrangement = Arrangement.spacedBy(10.dp)
                                    ) {
                                        Text(
                                            text = "No Paired Recipients Yet",
                                            style = MaterialTheme.typography.titleMedium,
                                            color = MaterialTheme.colorScheme.onSurface
                                        )
                                        Text(
                                            text = "Pair another user above with their User ID & Pairing Password, or enroll your own verified device as Self-Relay to test instant end-to-end delivery immediately.",
                                            style = MaterialTheme.typography.bodySmall,
                                            color = MaterialTheme.colorScheme.onSurfaceVariant
                                        )
                                        Button(
                                            onClick = { viewModel.enrollSelfRelayRecipient() },
                                            modifier = Modifier.testTag("enroll_self_relay_button")
                                        ) {
                                            Icon(Icons.Filled.PersonAdd, contentDescription = null, modifier = Modifier.size(18.dp))
                                            Spacer(modifier = Modifier.size(8.dp))
                                            Text("Enroll Self-Relay (Verified Default)")
                                        }
                                    }
                                }
                            }
                        } else {
                            item {
                                OutlinedButton(
                                    onClick = { viewModel.enrollSelfRelayRecipient() },
                                    modifier = Modifier.fillMaxWidth()
                                ) {
                                    Icon(Icons.Filled.PersonAdd, contentDescription = null, modifier = Modifier.size(16.dp))
                                    Spacer(modifier = Modifier.size(6.dp))
                                    Text("Enroll Current Device (Self-Relay)")
                                }
                            }
                            items(state.data, key = { it.id }) { recipient ->
                                val isActiveTarget = recipient.id in activeSet || recipient.id in selectedIds
                                RecipientProfileCard(
                                    recipient = recipient,
                                    isActiveTarget = isActiveTarget,
                                    onSelectActive = { viewModel.selectSingleRecipient(recipient.id) },
                                    onVerifyToggle = {
                                        val next = if (recipient.trustStatus == "VERIFIED") "UNVERIFIED" else "VERIFIED"
                                        viewModel.setRecipientTrustStatus(recipient.id, next)
                                    },
                                    onDelete = { viewModel.deleteRecipient(recipient.id) }
                                )
                            }
                        }
                    }
                }
            }
        }

        FloatingActionButton(
            onClick = { showAddSheet = true },
            containerColor = MaterialTheme.colorScheme.primary,
            contentColor = MaterialTheme.colorScheme.onPrimary,
            modifier = Modifier
                .align(Alignment.BottomEnd)
                .padding(bottom = 12.dp, end = 4.dp)
                .testTag("add_recipient_fab")
        ) {
            Icon(Icons.Filled.Add, contentDescription = "Add recipient profile")
        }
    }

    if (showMyQrDialog) {
        MyPairingQrDialog(
            userId = viewModel.currentUserId,
            pairingPassword = myPairingPassword,
            qrPayload = myQrPayload,
            onDismiss = { showMyQrDialog = false }
        )
    }

    if (showQrScannerDialog) {
        QrPeerScannerDialog(
            onQrCodeDetected = { rawQr ->
                viewModel.pairByQrPayload(rawQr, selectImmediately = true)
            },
            onConnectedAndDismiss = { peerLabel ->
                showQrScannerDialog = false
                pairingError = null
                pairingFeedback = "QR verified & connected to $peerLabel — every photo, audio, or file now transfers instantly."
            },
            onDismiss = { showQrScannerDialog = false }
        )
    }

    if (showAddSheet) {
        ModalBottomSheet(
            onDismissRequest = { showAddSheet = false },
            containerColor = MaterialTheme.colorScheme.surfaceContainer
        ) {
            AddRecipientSheet(
                viewModel = viewModel,
                onDismiss = { showAddSheet = false }
            )
        }
    }
}

@Composable
private fun RecipientProfileCard(
    recipient: RecipientProfileDoc,
    isActiveTarget: Boolean,
    onSelectActive: () -> Unit,
    onVerifyToggle: () -> Unit,
    onDelete: () -> Unit
) {
    val trustColor = when (recipient.trustStatus) {
        "VERIFIED" -> MaterialTheme.colorScheme.secondary
        "KEY_CHANGED" -> MaterialTheme.colorScheme.tertiary
        "REVOKED" -> MaterialTheme.colorScheme.error
        else -> MaterialTheme.colorScheme.onSurfaceVariant
    }
    val trustIcon = when (recipient.trustStatus) {
        "VERIFIED" -> Icons.Filled.VerifiedUser
        "KEY_CHANGED" -> Icons.Filled.Warning
        "REVOKED" -> Icons.Filled.GppBad
        else -> Icons.Filled.VerifiedUser
    }

    Surface(
        shape = MaterialTheme.shapes.medium,
        color = MaterialTheme.colorScheme.surfaceContainer,
        modifier = Modifier
            .fillMaxWidth()
            .border(
                width = if (isActiveTarget) 1.5.dp else 1.dp,
                color = if (isActiveTarget) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.outlineVariant,
                shape = MaterialTheme.shapes.medium
            )
            .clickable(onClick = onSelectActive)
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
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                    modifier = Modifier.weight(1f)
                ) {
                    Icon(trustIcon, contentDescription = recipient.trustStatus, tint = trustColor, modifier = Modifier.size(20.dp))
                    Column {
                        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            Text(
                                text = recipient.displayName,
                                style = MaterialTheme.typography.titleMedium,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis
                            )
                            if (recipient.defaultRecipient) {
                                Icon(
                                    Icons.Filled.Star,
                                    contentDescription = "Default recipient",
                                    tint = MaterialTheme.colorScheme.primary,
                                    modifier = Modifier.size(14.dp)
                                )
                            }
                        }
                        Text(
                            text = buildString {
                                append(recipient.trustStatus)
                                if (!recipient.groupName.isNullOrBlank()) append(" · Group: ${recipient.groupName}")
                            },
                            style = MaterialTheme.typography.labelSmall,
                            color = trustColor
                        )
                    }
                }
                IconButton(onClick = onDelete) {
                    Icon(Icons.Filled.Delete, contentDescription = "Remove recipient", tint = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }

            Surface(
                shape = RoundedCornerShape(10.dp),
                color = MaterialTheme.colorScheme.surfaceContainerHigh,
                modifier = Modifier.fillMaxWidth()
            ) {
                Column(modifier = Modifier.padding(10.dp), verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Text(
                        text = "BLAKE2B-256 FINGERPRINT",
                        style = MaterialTheme.typography.labelSmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant
                    )
                    Text(
                        text = recipient.verifiedFingerprint,
                        style = MaterialTheme.typography.labelMedium,
                        color = MaterialTheme.colorScheme.primary
                    )
                }
            }

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "${recipient.channelPolicy} · ${recipient.preferredChannels.joinToString(", ")}",
                    style = MaterialTheme.typography.labelSmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.weight(1f)
                )
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (isActiveTarget) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surfaceContainerHigh,
                        modifier = Modifier.clickable(onClick = onSelectActive)
                    ) {
                        Text(
                            text = if (isActiveTarget) "Active Target" else "Select Target",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (isActiveTarget) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurface,
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                    Surface(
                        shape = RoundedCornerShape(10.dp),
                        color = if (recipient.trustStatus == "VERIFIED") {
                            MaterialTheme.colorScheme.secondaryContainer
                        } else {
                            MaterialTheme.colorScheme.primaryContainer
                        },
                        modifier = Modifier.clickable(onClick = onVerifyToggle)
                    ) {
                        Text(
                            text = if (recipient.trustStatus == "VERIFIED") "Verified" else "Verify Key",
                            style = MaterialTheme.typography.labelSmall,
                            color = if (recipient.trustStatus == "VERIFIED") {
                                MaterialTheme.colorScheme.secondary
                            } else {
                                MaterialTheme.colorScheme.primary
                            },
                            modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp)
                        )
                    }
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun AddRecipientSheet(
    viewModel: CipherRelayViewModel,
    onDismiss: () -> Unit
) {
    val scope = rememberCoroutineScope()
    var peerUid by remember { mutableStateOf("") }
    var lookupStatus by remember { mutableStateOf<String?>(null) }
    var displayName by remember { mutableStateOf("") }
    var groupName by remember { mutableStateOf("") }
    var encPubKey by remember { mutableStateOf("") }
    var signPubKey by remember { mutableStateOf("") }
    var markVerified by remember { mutableStateOf(false) }
    var setDefault by remember { mutableStateOf(true) }
    var policy by remember { mutableStateOf(RoutingPolicy.FALLBACK) }
    var selectedChannels by remember { mutableStateOf(setOf(DeliveryChannelType.RELAY_VAULT)) }
    var telegramTarget by remember { mutableStateOf("") }
    var matrixRoomTarget by remember { mutableStateOf("") }
    var emailTarget by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp, vertical = 8.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp)
    ) {
        Text(
            text = "Enroll Recipient Identity",
            style = MaterialTheme.typography.titleLarge,
            color = MaterialTheme.colorScheme.onSurface
        )

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically
        ) {
            OutlinedTextField(
                value = peerUid,
                onValueChange = { peerUid = it },
                label = { Text("Peer UID (Directory Lookup)") },
                singleLine = true,
                modifier = Modifier.weight(1f)
            )
            OutlinedButton(
                onClick = {
                    scope.launch {
                        lookupStatus = "Looking up public keys…"
                        val res = viewModel.lookupPeerByUid(peerUid)
                        val found = res.getOrNull()
                        if (found != null) {
                            displayName = displayName.ifBlank { found.displayHandle }
                            encPubKey = found.publicEncKeyB64
                            signPubKey = found.publicSignKeyB64
                            lookupStatus = "Loaded keys (${found.fingerprint.take(14)}…)"
                        } else {
                            lookupStatus = res.exceptionOrNull()?.message ?: "No public identity found for UID."
                        }
                    }
                },
                modifier = Modifier.testTag("lookup_peer_uid_button")
            ) {
                Icon(Icons.Filled.Search, contentDescription = "Lookup UID", modifier = Modifier.size(18.dp))
            }
        }
        if (lookupStatus != null) {
            Text(lookupStatus ?: "", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.primary)
        }

        OutlinedTextField(
            value = displayName,
            onValueChange = { displayName = it },
            label = { Text("Recipient Display Name") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = groupName,
            onValueChange = { groupName = it },
            label = { Text("Recipient Group (optional, e.g. Legal)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = encPubKey,
            onValueChange = { encPubKey = it },
            label = { Text("X25519 Encryption Public Key (Base64)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )
        OutlinedTextField(
            value = signPubKey,
            onValueChange = { signPubKey = it },
            label = { Text("Ed25519 Signing Public Key (Base64)") },
            singleLine = true,
            modifier = Modifier.fillMaxWidth()
        )

        Text("ROUTING POLICY", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            RoutingPolicy.entries.forEach { p ->
                FilterChip(
                    selected = policy == p,
                    onClick = { policy = p },
                    label = { Text(p.name) }
                )
            }
        }

        Text("DELIVERY CHANNELS", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            listOf(
                DeliveryChannelType.RELAY_VAULT,
                DeliveryChannelType.MATRIX,
                DeliveryChannelType.TELEGRAM,
                DeliveryChannelType.GMAIL,
                DeliveryChannelType.WHATSAPP,
                DeliveryChannelType.MESSENGER
            ).forEach { ch ->
                val active = ch in selectedChannels
                FilterChip(
                    selected = active,
                    onClick = {
                        selectedChannels = if (active && selectedChannels.size > 1) {
                            selectedChannels - ch
                        } else {
                            selectedChannels + ch
                        }
                    },
                    label = { Text(ch.name) }
                )
            }
        }

        if (DeliveryChannelType.TELEGRAM in selectedChannels) {
            OutlinedTextField(
                value = telegramTarget,
                onValueChange = { telegramTarget = it },
                label = { Text("Telegram chat_id") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (DeliveryChannelType.MATRIX in selectedChannels) {
            OutlinedTextField(
                value = matrixRoomTarget,
                onValueChange = { matrixRoomTarget = it },
                label = { Text("Matrix Room ID (!room:server)") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }
        if (DeliveryChannelType.GMAIL in selectedChannels) {
            OutlinedTextField(
                value = emailTarget,
                onValueChange = { emailTarget = it },
                label = { Text("Recipient Email Address") },
                singleLine = true,
                modifier = Modifier.fillMaxWidth()
            )
        }

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Mark Fingerprint Verified", style = MaterialTheme.typography.bodyMedium)
            Switch(checked = markVerified, onCheckedChange = { markVerified = it })
        }
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween,
            verticalAlignment = Alignment.CenterVertically
        ) {
            Text("Set as Default Recipient", style = MaterialTheme.typography.bodyMedium)
            Switch(checked = setDefault, onCheckedChange = { setDefault = it })
        }

        Button(
            onClick = {
                val targets = JSONObject().apply {
                    if (telegramTarget.isNotBlank()) put(DeliveryChannelType.TELEGRAM.name, telegramTarget.trim())
                    if (matrixRoomTarget.isNotBlank()) put(DeliveryChannelType.MATRIX.name, matrixRoomTarget.trim())
                    if (emailTarget.isNotBlank()) put(DeliveryChannelType.GMAIL.name, emailTarget.trim())
                }.toString()
                viewModel.saveRecipientProfile(
                    existingId = null,
                    displayName = displayName,
                    recipientUid = peerUid.takeIf { it.isNotBlank() },
                    publicEncKeyB64 = encPubKey,
                    publicSignKeyB64 = signPubKey,
                    trustStatus = if (markVerified) "VERIFIED" else "UNVERIFIED",
                    preferredChannels = selectedChannels.map { it.name },
                    channelPolicy = policy.name,
                    channelTargetsJson = targets,
                    groupName = groupName.takeIf { it.isNotBlank() },
                    defaultRecipient = setDefault
                )
                onDismiss()
            },
            enabled = displayName.isNotBlank() && encPubKey.isNotBlank() && signPubKey.isNotBlank(),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .testTag("save_recipient_button")
        ) {
            Text("Save Recipient Profile")
        }
        Spacer(modifier = Modifier.height(22.dp))
    }
}
