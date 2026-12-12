<div align="center">
  <img src="docs/assets/social-preview.svg" alt="CipherRelay" width="100%" />
</div>

# CipherRelay

CipherRelay is a privacy-first Android application (Kotlin + Jetpack Compose) for locally encrypted media capture, steganographic/audio encoding, and multi-channel delivery routing.

All encryption, key wrapping, metadata stripping, and manifest signing happen on-device before any payload leaves the phone.

## Architecture

<div align="center">
  <img src="docs/assets/architecture.svg" alt="CipherRelay Architecture" width="100%" />
</div>

### Key Components (Verified from Source)

- **Cryptographic Core** ([`CipherRelayCryptoEngine.kt`](app/src/main/java/com/example/crypto/CipherRelayCryptoEngine.kt), [`HardwareKeyVault.kt`](app/src/main/java/com/example/crypto/HardwareKeyVault.kt)):
  - Fresh 256-bit Data Encryption Key (DEK) per capture with chunked XChaCha20-Poly1305 AEAD.
  - Recipient-specific X25519 sealed envelopes (`RecipientKeyEnvelope`).
  - Ed25519-signed canonical `ObjectManifest` for sender authenticity and integrity.
  - Optional Argon2id passcode key wrapping (`PasscodeKeyEnvelope`) via BouncyCastle (`bcprov-jdk18on` 1.80).
- **Security Profiles (Levels 1–10)** ([`SecurityProfileCatalog.kt`](app/src/main/java/com/example/crypto/SecurityProfileCatalog.kt), [`ExifStripper.kt`](app/src/main/java/com/example/crypto/ExifStripper.kt)):
  - Progressive policies from **L1 · Standard** and **L2 · Metadata** (opaque object IDs, automatic EXIF GPS/camera stripping) through **L3 · Expiring** (signed expiry windows and single-use tokens) and higher levels with biometric/context-policy gates.
- **Steganography & Audio Encoding** ([`ImageStegoEngine.kt`](app/src/main/java/com/example/stego/ImageStegoEngine.kt), [`AudioEncodingEngine.kt`](app/src/main/java/com/example/audio/AudioEncodingEngine.kt)):
  - Multi-payload steganographic bundles (`StegoMultiPayloadBundle`) with error correction (`ErrorCorrectionEngine.kt`).
  - Pure-Kotlin 16-bit PCM WAV codec (`WavPcmCodec`) for audio steganography and acoustic modulation.
- **Delivery & Offline Outbox** ([`InstantTransferEngine.kt`](app/src/main/java/com/example/delivery/InstantTransferEngine.kt), [`EncryptedDeliveryWorker.kt`](app/src/main/java/com/example/delivery/EncryptedDeliveryWorker.kt), [`DeliveryAdapters.kt`](app/src/main/java/com/example/delivery/DeliveryAdapters.kt), [`OutboxDatabase.kt`](app/src/main/java/com/example/data/local/OutboxDatabase.kt)):
  - Live in-process transfer via Firestore (`FIRESTORE_INLINE` / `FIRESTORE_CHUNKED`) or TLS 1.3 OkHttp (`SecureHttpClientFactory`).
  - AWS Signature V4 (`S3CompatibleUploader`) for S3-compatible object storage (S3, Cloudflare R2, MinIO).
  - Delivery adapters for Relay Vault, S3 Storage, Gmail, Telegram, WhatsApp, Messenger, Matrix, and SMTP, with Room + WorkManager durable background retries.
- **UI Navigation** ([`MainActivity.kt`](app/src/main/java/com/example/MainActivity.kt)):
  - Five primary tabs: **Capture**, **Studio**, **Activity**, **Recipients**, and **Security**.

## Installation & Setup

### Prerequisites

- [Android Studio](https://developer.android.com/studio) (or Android SDK command-line tools)
- JDK 11+
- Android SDK matching [`app/build.gradle.kts`](app/build.gradle.kts): `compileSdk` 36, `minSdk` 24, `targetSdk` 36

### Configuration

1. **Firebase configuration** (optional for local builds, required for live Firestore/Auth):
   - `app/google-services.json` is excluded via `.gitignore` so project API keys are not committed.
   - Place your own `google-services.json` from Firebase Console into `app/google-services.json`. If omitted, `app/build.gradle.kts` is configured with `MissingGoogleServicesStrategy.WARN`.
2. **Environment secrets** (optional):
   - Copy `.env.example` to `.env` and uncomment/set `GEMINI_API_KEY` if needed.

## Usage

### Build & Run Unit Tests

```bash
# Run JVM unit tests (includes Robolectric and crypto pipeline tests)
./gradlew testDebugUnitTest

# Assemble debug APK
./gradlew assembleDebug
```

### Firestore Security Rules Tests

Firestore rules and tests are located at [`firestore.rules`](firestore.rules) and [`firestore.test.js`](firestore.test.js), configured via [`firebase.json`](firebase.json) (emulator port `8085`).

## Limitations & Verification Status

- **Local test execution**: `./gradlew testDebugUnitTest` could not be executed in the publishing environment because no Android SDK (`ANDROID_HOME` / `local.properties`) was installed on that host.
- **Screenshots**: No emulator or device screenshots are included yet; diagrams in `docs/assets/` are SVG architecture and preview assets generated from the inspected codebase.
- **License**: Licensed under the [MIT License](LICENSE).
- **Cryptographic scope**: Offline file encryption does not provide interactive Double Ratchet forward secrecy, and messaging transport providers still observe transport metadata (timestamps, sizes, and account endpoints), as documented in [`SecurityProfileCatalog.kt`](app/src/main/java/com/example/crypto/SecurityProfileCatalog.kt).

## Ciphy Terminal Ecosystem (Go) — added 2026-12-12

Alongside the preserved Android app, this repository now contains a complete
Go terminal communication ecosystem: `ciphy` CLI (Cobra + Bubble Tea line/TUI
fallback), `ciphy-server` (HTTP/WebSocket, SQLite), a pluggable transport
engine (HTTPS, WebSocket, LAN, SSH tunnel, Tor SOCKS5, relay, offline queue;
QUIC/Bluetooth/Wi-Fi Direct experimental), E2EE messaging + encrypted files,
chunked resumable transfers, groups/channels, webhooks, plugins, federation
v1, and a fail-closed quality gate (`ciphy quality`, `make verify`).

```bash
# Server (self-hosted, SQLite inside the data dir)
go build -o cipherserver ./cmd/cipherserver && ./cipherserver -addr :8787 -data ./ciphy-data

# Client (macOS/Linux/Termux/Windows)
curl -fsSL https://raw.githubusercontent.com/Bvesroy/cipher/main/install.sh | sh   # or install.ps1 on Windows
ciphy register alice && ciphy msg @bob "hello" && ciphy        # interactive UI

# Verify everything
make verify        # full quality gate (17 gates; see quality/reports/latest/)
go test ./...
```

Verified on macOS (darwin/arm64) and on a Samsung Galaxy F23 under Termux
(register/DM/chat/files/paste over LAN). Cross-builds: darwin/linux/windows
amd64+arm64 builds pass in CI. Android app above is unchanged (coexists, no
crypto interop claimed). Docs: `docs/manual/user-manual.md`,
`docs/architecture/interface-contract.md`, `docs/audits/final-quality-report.md`.
