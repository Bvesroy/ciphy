# Existing Feature Inventory & Preservation Matrix

Every baseline feature receives an explicit disposition. "Preserve" = untouched code, kept building where the toolchain allows. Verification of the Android side is **NOT VERIFIED** on this host (no Android SDK — see initial-repository-audit.md); the Go side never modifies these files.

| Existing feature | Current status | Implementation location | Action | Verification |
|---|---|---|---|---|
| On-device media encryption (XChaCha20-Poly1305, per-capture DEK) | Working (source-complete) | `crypto/CipherRelayCryptoEngine.kt` | Preserve untouched | JVM tests exist (`CipherRelayCryptoAndPipelineTest.kt`); NOT RUN here (no SDK) |
| Recipient X25519 sealed envelopes + Ed25519 manifests | Working | `crypto/CipherRelayCryptoEngine.kt` | Preserve | Same as above |
| Hardware-backed key vault, biometric/context policies (Levels 1–10) | Working | `crypto/HardwareKeyVault.kt`, `SecurityProfileCatalog.kt`, `ContextPolicyEvaluator.kt` | Preserve | Same as above |
| EXIF/metadata stripping | Working | `crypto/ExifStripper.kt` | Preserve | Same as above |
| QR device pairing codec | Working | `crypto/PairingQrCodec.kt` + `PairingQrCodecTest.kt` | Preserve; Go CLI has its own pairing payload (no wire compat claimed) | Same as above |
| Image steganography + error correction | Working | `stego/ImageStegoEngine.kt`, `ErrorCorrectionEngine.kt` | Preserve | Same as above |
| Audio (WAV PCM) encoding | Working | `audio/AudioEncodingEngine.kt`, `MultimediaEncodingEngine.kt` | Preserve | Same as above |
| Firestore live delivery + chunked delivery | Working (needs owner's google-services.json) | `data/CipherRelayFirestoreRepository.kt`, `delivery/InstantTransferEngine.kt` | Preserve | Rules tests (`firestore.test.js`) NOT RUN (no emulator) |
| Durable offline outbox + WorkManager retries | Working | `data/local/OutboxDatabase.kt`, `delivery/EncryptedDeliveryWorker.kt` | Preserve; Go client implements an equivalent outbox independently | Same as above |
| Multi-channel delivery adapters (S3/R2/MinIO SigV4, Gmail, Telegram, WhatsApp, Messenger, Matrix, SMTP, Relay Vault) | Working | `delivery/DeliveryAdapters.kt` | Preserve | Same as above |
| Browser decryptor export | Working | `delivery/BrowserDecryptorExporter.kt` | Preserve | Same as above |
| Compose UI (Capture/Studio/Activity/Recipients/Security) | Working | `ui/**`, `MainActivity.kt` | Preserve | No emulator on host; NOT VERIFIED visually |
| Firestore security rules | Working (source) | `firestore.rules` (412 lines) | Preserve | Emulator tests NOT RUN |
| Secret-scan CI | Working | `.github/workflows/security.yml` (gitleaks) | Preserve; new Go workflows added alongside | YAML valid; runs on GitHub (not locally verifiable) |
| MIT license, README, SECURITY.md | Working | `LICENSE`, `README.md`, `SECURITY.md` | Preserve; README gains a Ciphy section (new content appended, existing kept) | — |

## New Go ecosystem (this build) — summary disposition

Implemented and verified by `go test ./...` + live smoke (see final report): CLI/TUI, server (auth/devices/DM/groups/channels/messages/files/presence/webhooks/federation/admin), transports (https/websocket/lan/ssh/tor/relay/offline), E2EE message + file encryption, quality gates, installers, Docker. Experimental/honest-unsupported: QUIC, Bluetooth/BLE, Wi-Fi Direct, VPN-detect-only. Crypto interop with the Android app is **explicitly not claimed** (different schemes; see architecture-assessment.md option A freeze/coexist).
