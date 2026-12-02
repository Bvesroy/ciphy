package com.example

import android.os.Bundle
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.AutoFixHigh
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.History
import androidx.compose.material.icons.filled.People
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.outlined.AutoFixHigh
import androidx.compose.material.icons.outlined.CameraAlt
import androidx.compose.material.icons.outlined.History
import androidx.compose.material.icons.outlined.People
import androidx.compose.material.icons.outlined.Shield
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Text
import androidx.compose.ui.Alignment
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.key
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.credentials.CredentialManager
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.example.crypto.HardwareKeyVault
import com.example.data.CipherRelayFirestoreRepository
import com.example.data.local.OutboxDatabase
import com.example.delivery.CapturePipelineCoordinator
import com.example.ui.auth.AuthScreen
import com.example.ui.auth.performSafeSignOut
import com.example.ui.screens.ActivityAndDecryptScreen
import com.example.ui.screens.CaptureHomeScreen
import com.example.ui.screens.IncomingOpenedWindowOverlay
import com.example.ui.screens.ManualIncomingCard
import com.example.ui.screens.MediaStudioScreen
import com.example.ui.screens.RecipientsScreen
import com.example.ui.screens.SecuritySettingsScreen
import com.example.ui.theme.CipherRelayTheme
import com.example.ui.viewmodel.CipherRelayViewModel
import com.example.ui.viewmodel.InstantPreviewState
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.auth
import com.google.firebase.firestore.FirebaseFirestore

enum class CipherRelayTab(
    val route: String,
    val label: String,
    val selectedIcon: ImageVector,
    val unselectedIcon: ImageVector
) {
    CAPTURE("capture", "Capture", Icons.Filled.CameraAlt, Icons.Outlined.CameraAlt),
    STUDIO("studio", "Studio", Icons.Filled.AutoFixHigh, Icons.Outlined.AutoFixHigh),
    ACTIVITY("activity", "Activity", Icons.Filled.History, Icons.Outlined.History),
    RECIPIENTS("recipients", "Recipients", Icons.Filled.People, Icons.Outlined.People),
    SECURITY("security", "Security", Icons.Filled.Shield, Icons.Outlined.Shield)
}

class MainActivity : FragmentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        setContent {
            CipherRelayTheme {
                CipherRelayAppRoot()
            }
        }
    }
}

@Composable
fun CipherRelayAppRoot() {
    var currentUser by remember { mutableStateOf(Firebase.auth.currentUser) }
    var offlineLocalMode by rememberSaveable { mutableStateOf(false) }

    DisposableEffect(Unit) {
        val listener = FirebaseAuth.AuthStateListener { auth ->
            currentUser = auth.currentUser
            if (auth.currentUser != null) {
                offlineLocalMode = false
            }
        }
        Firebase.auth.addAuthStateListener(listener)
        onDispose { Firebase.auth.removeAuthStateListener(listener) }
    }

    val user = currentUser
    when {
        user != null -> {
            key(user.uid) {
                CipherRelayAuthenticatedShell(
                    currentUserId = user.uid,
                    userDisplayName = user.displayName ?: "relay.${user.uid.take(6)}",
                    isCloudAuthenticated = true,
                    onExitLocalMode = {}
                )
            }
        }
        offlineLocalMode -> {
            key("local_vault_user") {
                CipherRelayAuthenticatedShell(
                    currentUserId = "local_vault_user",
                    userDisplayName = "Local Vault",
                    isCloudAuthenticated = false,
                    onExitLocalMode = { offlineLocalMode = false }
                )
            }
        }
        else -> {
            AuthScreen(
                onAuthSuccess = {
                    offlineLocalMode = false
                    currentUser = Firebase.auth.currentUser
                },
                onOpenLocalVault = { offlineLocalMode = true }
            )
        }
    }
}

@Composable
private fun CipherRelayAuthenticatedShell(
    currentUserId: String,
    userDisplayName: String,
    isCloudAuthenticated: Boolean,
    onExitLocalMode: () -> Unit
) {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val credentialManager = remember(context) { CredentialManager.create(context) }

    val viewModel: CipherRelayViewModel = viewModel(
        key = "${if (isCloudAuthenticated) "cloud" else "local"}_$currentUserId",
        factory = viewModelFactory {
            initializer {
                val app = checkNotNull(this[APPLICATION_KEY]) {
                    "APPLICATION_KEY missing from CreationExtras"
                }
                val repo = if (isCloudAuthenticated) {
                    val databaseId = app.getString(R.string.firestore_database_id)
                    CipherRelayFirestoreRepository(FirebaseFirestore.getInstance(databaseId))
                } else {
                    null
                }
                CipherRelayViewModel(
                    appContext = app,
                    firestoreRepo = repo,
                    outboxDao = OutboxDatabase.getInstance(app).outboxDao(),
                    keyVault = HardwareKeyVault(app),
                    captureCoordinator = CapturePipelineCoordinator(app),
                    currentUserId = currentUserId,
                    userDisplayName = userDisplayName,
                    isCloudAuthenticated = isCloudAuthenticated
                )
            }
        }
    )

    var activeTab by rememberSaveable { mutableStateOf(CipherRelayTab.CAPTURE) }
    val statusBanner by viewModel.statusBanner.collectAsStateWithLifecycle()
    val incomingSettings by viewModel.incomingSettings.collectAsStateWithLifecycle()
    val incomingPkg by viewModel.latestIncomingPackage.collectAsStateWithLifecycle()
    val queuedIncoming by viewModel.queuedIncomingPackages.collectAsStateWithLifecycle()
    val instantPreviewState by viewModel.instantPreviewState.collectAsStateWithLifecycle()
    val snackbarHostState = remember { SnackbarHostState() }

    LaunchedEffect(statusBanner) {
        val msg = statusBanner
        if (!msg.isNullOrBlank()) {
            snackbarHostState.showSnackbar(msg)
            viewModel.dismissBanner()
        }
    }

    // Back from secondary tabs returns to Capture home screen cleanly
    BackHandler(enabled = activeTab != CipherRelayTab.CAPTURE) {
        activeTab = CipherRelayTab.CAPTURE
    }

    BoxWithConstraints(modifier = Modifier.fillMaxSize()) {
        val useRail = maxWidth >= 600.dp

        Scaffold(
            contentWindowInsets = WindowInsets.safeDrawing,
            containerColor = MaterialTheme.colorScheme.background,
            snackbarHost = { SnackbarHost(hostState = snackbarHostState) },
            bottomBar = {
                if (!useRail) {
                    NavigationBar(containerColor = MaterialTheme.colorScheme.surface) {
                        CipherRelayTab.entries.forEach { tab ->
                            val selected = activeTab == tab
                            NavigationBarItem(
                                selected = selected,
                                onClick = { activeTab = tab },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = tab.label
                                    )
                                },
                                label = { Text(tab.label) },
                                modifier = Modifier.testTag("nav_tab_${tab.route}")
                            )
                        }
                    }
                }
            }
        ) { innerPadding ->
            Row(
                modifier = Modifier
                    .fillMaxSize()
                    .padding(innerPadding)
            ) {
                if (useRail) {
                    NavigationRail(containerColor = MaterialTheme.colorScheme.surface) {
                        CipherRelayTab.entries.forEach { tab ->
                            val selected = activeTab == tab
                            NavigationRailItem(
                                selected = selected,
                                onClick = { activeTab = tab },
                                icon = {
                                    Icon(
                                        imageVector = if (selected) tab.selectedIcon else tab.unselectedIcon,
                                        contentDescription = tab.label
                                    )
                                },
                                label = { Text(tab.label) },
                                modifier = Modifier.testTag("rail_tab_${tab.route}")
                            )
                        }
                    }
                }

                when (activeTab) {
                    CipherRelayTab.CAPTURE -> CaptureHomeScreen(
                        viewModel = viewModel,
                        onOpenSecurityProfiles = { activeTab = CipherRelayTab.SECURITY },
                        onOpenRecipients = { activeTab = CipherRelayTab.RECIPIENTS },
                        onOpenActivity = { activeTab = CipherRelayTab.ACTIVITY },
                        modifier = Modifier.weight(1f)
                    )
                    CipherRelayTab.STUDIO -> MediaStudioScreen(
                        viewModel = viewModel,
                        modifier = Modifier.weight(1f)
                    )
                    CipherRelayTab.ACTIVITY -> ActivityAndDecryptScreen(
                        viewModel = viewModel,
                        modifier = Modifier.weight(1f)
                    )
                    CipherRelayTab.RECIPIENTS -> RecipientsScreen(
                        viewModel = viewModel,
                        modifier = Modifier.weight(1f)
                    )
                    CipherRelayTab.SECURITY -> SecuritySettingsScreen(
                        viewModel = viewModel,
                        onSignOut = {
                            if (isCloudAuthenticated) {
                                performSafeSignOut(
                                    credentialManager = credentialManager,
                                    scope = scope
                                )
                            } else {
                                onExitLocalMode()
                            }
                        },
                        modifier = Modifier.weight(1f)
                    )
                }
            }
        }

        // Manual floating card ONLY when automatic opening is explicitly disabled in Incoming Experience settings
        val manualPkg = if (!incomingSettings.autoOpenIncoming && instantPreviewState is InstantPreviewState.Hidden) {
            incomingPkg
        } else {
            null
        }
        ManualIncomingCard(
            pkg = manualPkg,
            senderLabel = manualPkg?.let { viewModel.resolveSenderDisplayName(it.senderId) }.orEmpty(),
            onTapToPreview = { pkg -> viewModel.openInstantPackagePreview(pkg) },
            onDismiss = { viewModel.dismissIncomingPackageBanner() },
            modifier = Modifier.align(Alignment.Center)
        )

        // Automatic opened foreground window (Centered / Floating / Expanded) + Protected Stego Viewer
        IncomingOpenedWindowOverlay(
            state = instantPreviewState,
            queuedCount = queuedIncoming.size,
            settings = incomingSettings,
            onSelectQueuedNext = { viewModel.openNextQueuedIncoming() },
            onSubmitPasscode = { pkg, pass -> viewModel.openInstantPackagePreview(pkg, pass) },
            onStegoSecretConcealed = { note -> viewModel.concealActiveStegoSecret(note) },
            onDismiss = { viewModel.closeInstantPackagePreview() }
        )
    }
}
