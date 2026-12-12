# Technical Debt Register

Date: 2026-12-12. Pre-existing = present at baseline commit 5899626. Introduced = created by the Go build (honest register, tracked).

| ID | Origin | Area | Evidence | Impact | Remediation |
|---|---|---|---|---|---|
| TD-01 | Pre-existing | Android release minification disabled | `app/build.gradle.kts` `isMinifyEnabled = false` | Larger APK, less obfuscation | Enable + test R8 rules when releasing Android |
| TD-02 | Pre-existing | Monolithic ViewModel, concrete Firebase repo (no interface) | `ui/viewmodel/CipherRelayViewModel.kt`, `data/CipherRelayFirestoreRepository.kt` | Hard to unit-test/replace backend | Extract interfaces after Android tests run green (needs SDK) |
| TD-03 | Pre-existing | No Android build/test CI | Only `security.yml` existed | Regressions invisible | Added `.github/workflows/android.yml` (fails loudly without SDK) |
| TD-04 | Pre-existing | Hand-rolled HChaCha20 | `crypto/CipherRelayCryptoEngine.kt` | Non-standard crypto surface | Prefer reviewed lib in future Android work; Go stack does not use it |
| TD-05 | Pre-existing | Commented-out deps (Retrofit/Moshi/AppCheck) | `app/build.gradle.kts` | Dead weight/confusion | Remove or wire up deliberately |
| TD-06 | Introduced | Go test coverage 36.1% overall (cli/tui/quality ~0%) | `go tool cover` 2026-12-12 | Spec target 80% not met | ADR-0006 interim thresholds + ratchet; add CLI/TUI/quality tests per release |
| TD-07 | Introduced | Poll transport queues are in-memory only | `internal/server/transport_relay.go` | Frames lost on server restart (durable path = message polling) | Persist queues or document-only (currently documented) |
| TD-08 | Introduced | Federation v1 trusts shared HMAC secret; remote sender IDs unverified | `internal/server/federation.go`, ADR-0002 | Limited trust model | Per-server keypairs + signature verification in v2 |
| TD-09 | Introduced | Static-sender ECDH wrap has no forward secrecy / ratchet | ADR-0003 | Compromised device key exposes wrapped history | Double-Ratchet-style upgrade via future ADR (not claimed today) |
| TD-10 | Introduced | `ListFiles` returns only own files (conversation-shared files download by ID but don't list for recipients) | `internal/server/files.go` `handleListFiles` | UX gap | Add conversation-scoped file listing |
| TD-11 | Introduced | SQLite only; no PostgreSQL backend | `internal/store/` | Single-node deployments only | Store interface already isolates this; PG adapter is future work |
| TD-12 | Introduced | Encrypted file keys for CLI-sent files are stored in sender's local vault only (`filekey:<id>`); recipients need the key via the E2EE message envelope (full key-wrap for files is partial) | `internal/cli/root.go` | Recipient download of CLI-encrypted files may need manual key | Complete file-key wrapping to recipient devices (tracked partial) |

No debt item hides a failing test: `go test ./...` and `go test -race` pass at handoff. Items TD-06..TD-12 are classified in the final report, not silently dropped.
