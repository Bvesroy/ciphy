# Initial Repository Audit — Ciphy (CipherRelay)

Date: 2026-12-12 · Auditor: orchestrator (swarm coordinator) · Baseline commit: `58996260d9e64c46739063ab6d90a6220c46ed66`

## What the repository was

A single-purpose **Android** application ("CipherRelay", package `com.example`, applicationId `com.aistudio.cipherrelay.vxkqzm`): Kotlin + Jetpack Compose, Firebase Auth/Firestore backend, Room outbox + WorkManager. 38 Kotlin source files (~8,500 LOC incl. tests), Gradle wrapper 9.3.1, AGP 9.1.1, Kotlin 2.4.21, compileSdk/targetSdk 36, minSdk 24.

There was **no Go code, no CLI, no self-hostable server** in the baseline. The task therefore *adds* the terminal ecosystem alongside the preserved Android app (ADR-0001); nothing in `app/` was modified.

## Baseline build/test status (measured 2026-12-12)

| Check | Result |
|---|---|
| `./gradlew testDebugUnitTest` | **FAIL — environment**: `SDK location not found. Define a valid SDK location with ANDROID_HOME...` (no Android SDK on this host; JDK 21 present). Matches the README's own "Limitations" note. Status: NOT VERIFIED (not "passing"). |
| `app/google-services.json` | Absent (gitignored by design; `MissingGoogleServicesStrategy.WARN`). Live Firebase calls need the owner's file. |
| Firestore rules tests (`firestore.test.js`, 420 lines) | Not run: requires Firebase emulator (`firebase.json`, port 8085). NOT VERIFIED. |
| Existing CI | `.github/workflows/security.yml` only: gitleaks on push/PR/weekly. No build/test CI existed. |

## Repository inventory (baseline)

- `app/src/main/java/com/example/crypto/` — CipherRelayCryptoEngine (XChaCha20-Poly1305 chunked AEAD, X25519 sealed envelopes, Ed25519 manifests, Argon2id passcode envelopes via BouncyCastle), HardwareKeyVault, SecurityProfileCatalog (levels 1–10), ExifStripper, PairingQrCodec, ContextPolicyEvaluator.
- `.../stego/` — ImageStegoEngine, ErrorCorrectionEngine. `.../audio/` — WAV PCM codec + multimedia encoding.
- `.../delivery/` — InstantTransferEngine, EncryptedDeliveryWorker (WorkManager), CapturePipelineCoordinator, DeliveryAdapters (Relay/S3/Gmail/Telegram/WhatsApp/Messenger/Matrix/SMTP), BrowserDecryptorExporter.
- `.../data/` — FirestoreModels, CipherRelayFirestoreRepository, Room OutboxDatabase, error handler, incoming-experience settings.
- `.../ui/` — MainActivity (5 tabs: Capture/Studio/Activity/Recipients/Security), Compose screens, ViewModel.
- JVM tests: CipherRelayCryptoAndPipelineTest (715 lines), PairingQrCodecTest, ExampleUnitTest, Robolectric test. Instrumented: ExampleInstrumentedTest.
- Docs: README (73 lines), SECURITY.md, CONTRIBUTING.md, docs/assets SVGs, firebase-blueprint.json, metadata.json.

## Architectural limitations found

1. **Monolithic ViewModel** (~1,558 lines) and a **concrete Firebase repository with no interface** — hard to test/replace (see architecture-assessment.md).
2. **No server the user can self-host**: Firestore is the only backend; accounts are Firebase UIDs.
3. **No terminal client at all.**
4. **Release build has minification disabled** (`isMinifyEnabled = false`); signing via env-injected keystore (AI Studio convention — preserved as-is).
5. Several dependencies declared but commented out in `app/build.gradle.kts` (Retrofit/Moshi with no codegen — noted, kept).
6. Hand-rolled HChaCha20 in the legacy crypto engine (flagged in architecture-assessment; preserved, not relied upon by the Go stack).

## Disposition

Preserve `app/`, `firestore.rules`, `firestore.test.js`, Gradle files **byte-for-byte**. Add Go module at repo root (`cmd/cipherserver`, `cmd/ciphers`, `internal/...`). See `existing-feature-inventory.md` for the per-feature matrix and `technical-debt.md` for the register.
