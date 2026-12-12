# Final Quality Report — Ciphy Terminal Ecosystem

Date: 2026-12-12 · Baseline commit: `5899626` · Host: macOS darwin/arm64, Go 1.27.5 (toolchain-pinned), Samsung Galaxy F23 (SM-E236B, Android 14) via adb/Termux.

## Verdict

**`ciphy quality --full`: 17/17 PASS** (formatting, vet, unit, race, coverage@interim-35% (37.8% actual), golangci-lint, staticcheck, govulncheck, gosec, secret scan (gitleaks), architecture, build, cross-platform builds, dependency scan, SBOM, installation syntax, shellcheck). Swarm `quality_gate.py`: **PASS** (175 tests, 0 failures; gosec 0 findings; govulncheck clean).

## What was already present

CipherRelay Android app (Kotlin/Compose/Firebase): on-device crypto engine (XChaCha20-Poly1305, X25519 sealed envelopes, Ed25519 manifests, Argon2id), security profiles 1–10, steganography/audio encoding, Firestore + multi-adapter delivery, Room outbox, Compose UI, Firestore rules + tests, gitleaks CI. **All preserved untouched** (see existing-feature-inventory.md).

## What was preserved / repaired / added

- Preserved: every Android/Firebase file byte-for-byte (git confirms only additions).
- Repaired during integration (found by tests/gates): swapped VerifyPassword argument order in login; unhydrated conversation members breaking pin authorization; chunk-size enforcement strictness; SBOM parser fragility (stderr merge + output cap); Android temp-dir resolution (no /tmp); govulncheck toolchain pin (go1.27.5); ~90 lint/security findings (69 gosec → 0 with justified per-site annotations; golangci 491 → 0 via fixes + tuned revive rules).
- Added: Go CLI (60+ commands incl. paste/voice/backup/who/admin/scheduled/pins/read-all), Bubble Tea TUI + line mode, server (auth/devices/DM/groups/channels/messages/files/presence/webhooks/federation/admin/metrics), SQLite+memory stores, transport engine (https/ws/lan/ssh/tor/relay/offline + manager + conformance suite), E2EE (X25519-wrap + AES-GCM messages, chunk-sealed files), offline outbox + download resume, quality engine + hooks + CI + installers + Docker + SBOM.

## Verified (executed this session)

- `go test ./...` — 175 tests PASS (unit, server HTTP, transport conformance, client cache/outbox, crypto, store both impls, TUI line/model, e2e scenarios incl. E2EE + encrypted file + dedup, repro edge cases incl. pins/scheduled/typing/download-resume tamper discrimination).
- `go test -race ./internal/... ./tests/...` PASS.
- Live smokes (Mac): register/login/DM/group/E2EE group+DM/file 200KB (cmp equal)/paste/pins/scheduled list+cancel/presence+who/admin audit/backup→restore whoami/unread+read-all/export --context/search-local/voice (fake recorder)/metrics curl.
- Live smokes (Galaxy F23): arm64 binary exec via adb shell and inside Termux app context (`run-as com.termux`): register, DM, line-mode chat, file send, paste, who. Found+fixed Android /tmp bug.
- Cross-builds PASS: darwin/arm64, darwin/amd64, linux/amd64, linux/arm64, linux/arm, windows/amd64, windows/arm64 (both binaries). Runtime only verified on darwin/arm64 + linux/arm64 (F23/Termux).

## Passed / failed / not verified

- Passed: everything above; full quality gate 17/17; swarm gate PASS.
- Failed (environment, honestly labeled): Android `./gradlew testDebugUnitTest` — no Android SDK on host (NOT VERIFIED, unchanged from baseline README). Firestore emulator tests not run.
- NOT VERIFIED: Bubble Tea rendering on a physical TTY (model logic unit-tested; line mode fully exercised), real-microphone voice recording, Termux on-device TUI, Windows/macOS-Intel/Linux runtime (CI builds only), Tor/SSH against live infra (conformance + loopback paths tested), QUIC/Bluetooth/Wi-Fi Direct (unsupported by design — honest ErrUnsupported).

## Experimental / partially implemented / planned

- Experimental: QUIC, Bluetooth/BLE, Wi-Fi Direct (unsupported placeholders), VPN (detect/delegate only).
- Partial: federation v1 (shared-secret HMAC ingest only); encrypted-file key distribution for plaintext conversations (refused explicitly in CLI); poll-transport queues in-memory; voice notes (recorder-dependent).
- Planned: PostgreSQL backend, plugin marketplace, message bridges, Double-Ratchet forward secrecy, per-server federation keys, coverage ratchet 35%→80% (ADR-0006).

## Security concerns remaining

No ratchet forward secrecy (static ECDH wrap — ADR-0003); server metadata visibility (documented); federation shared-secret trust (ADR-0002); hook-token + bearer-token handling reviewed, Argon2id + SHA-256 token hashes; 3 gitleaks false positives allowlisted with reasons in `.gitleaksignore` (dummy test passwords + doc comment). Coverage of security-critical cryptoeng is 73.3% (target 90% under ADR-0006 ratchet).

## Exact commands

```bash
# Install (user machine)
curl -fsSL https://raw.githubusercontent.com/Bvesroy/cipher/main/install.sh | sh   # macOS/Linux/Termux
irm https://raw.githubusercontent.com/Bvesroy/cipher/main/install.ps1 | iex          # Windows PowerShell

# Server
go build -o cipherserver ./cmd/cipherserver && ./cipherserver -addr :8787 -data ./ciphy-data

# Client
ciphy register alice; ciphy msg @bob "hello"; ciphy

# Development / quality
make verify        # full gate (ciphy quality --full)
make quality       # quick gate
make test          # go test ./...
make security      # security gates
make release-check # cross-builds + checksums + SBOM
go test -race ./internal/... ./tests/...
```
