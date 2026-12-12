# Ciphy Key Management

| Field | Value |
|---|---|
| Status | **PRELIMINARY — design-only, 2026-12-12** against `interface-contract.md`, ADR-0003, `internal/core/core.go`. Implementation landing in parallel; procedures below marked "verify" are not yet evidence. |
| Scope | Device keys, per-message keys, wrapped keys, server-side secret material (password hashes, token hashes, hook/webhook/federation secrets). Android legacy keystores are noted only where they differ. |

## 1. Key inventory

| Key / secret | Generated where | Stored where | Sent to server? |
|---|---|---|---|
| Device X25519 private key | Client, `cryptoeng.GenerateDeviceKeys` (`interface-contract.md:44-46`) | Local vault `keys.json` (`0600`) in `$CIPHY_HOME` or `~/.ciphy` (`interface-contract.md:102-103`) | **Never.** Only the public key is registered (`interface-contract.md:65-66`) |
| Device Ed25519 private key | Client, same call | Same vault/`0600` | Never; public key registered. No protocol use yet — see `cryptographic-design.md §5` |
| Per-message AES-256 key | Client, per message, random 256-bit (ADR-0003) | Memory only; wrapped copies per recipient device in `Message.WrappedKeys[deviceID]` (`core.go:158-159`) | Only wrapped (encrypted) form |
| Password hash (Argon2id, salted) | Server at register | Server store; `json:"-"` (`core.go:75`) | Raw password over the wire at register/login only (TLS assumed when deployed) |
| Bearer token (32-byte random) | Server at register/login | Server stores SHA-256 hash only (`interface-contract.md:56`); raw value in client config (`config.json` `0600`, `interface-contract.md:102`) | Presented per request (`Authorization: Bearer`), or WS `?token=` |
| Hook token (per-user) | Server, raw exposed once via `POST /hooks/token` (`interface-contract.md:77`) | Server stores hash; **raw token only ever held by the user** | In URL path `POST /hooks/{token}` (log-leakage risk, audit F-12) |
| Webhook HMAC secret (optional) | User-supplied at webhook creation | Server store, `json:"-"` (`core.go:240`) | Never returned after creation |
| Federation secret | Operator, env `CIPHY_FEDERATION_SECRET` (`interface-contract.md:79`, ADR-0002) | Server env only | Used as HMAC-SHA256 key over raw federation bodies |

## 2. Generation

- All client randomness from `crypto/rand`; failure must abort, following
  the `core.NewID` fail-closed precedent (`core.go:26-32`). **Verify:** no
  `math/rand`, no time-seeded PRNG anywhere in `cryptoeng`/messaging.
- IDs are 128-bit random hex (`core.go:15-32`) — unguessable, but they are
  identifiers, not secrets; do not use them as tokens.
- Password salts: per-password random salt required (contract:
  "salted", `interface-contract.md:55`); length/Argon2id cost parameters
  are **not locked** — record shipped values post-integration
  (`cryptographic-design.md §4.1`, audit F-04).
- Token entropy is fixed by contract at 32 random bytes
  (`interface-contract.md:56`) — verify the encoder (raw vs hex/base64)
  cannot truncate it.

## 3. Storage

- `config.json` and `keys.json` are `0600` (`interface-contract.md:102-103`;
  `client-architecture.md:49-50` from the parallel client design).
  **0600 is an OS permission, not encryption at rest.** The Go contract
  specifies no passphrase-derived vault encryption and no OS-keystore use
  for `keys.json` (contrast legacy Android `HardwareKeyVault`,
  `README.md:19`). Honest consequence: anyone who can read the file as the
  user (stolen unlocked device, malware as user, synced home directory,
  unencrypted backup) has the device identity. Mitigations available to
  users today: full-disk encryption, OS account separation, never sync
  `~/.ciphy` to cloud plaintext. Adding vault encryption is a contract
  change — flag for ADR rather than implying it exists.
- Create files `0600` atomically (open with mode, not create-then-chmod
  window) and refuse to proceed on a pre-existing world-readable vault —
  **verify post-integration**.
- Server side: prefer hashes everywhere a verifier suffices (passwords
  Argon2id, bearer/hook tokens SHA-256). Federation and webhook secrets
  must remain usable as HMAC keys, so they are stored recoverably —
  protect the DB/env accordingly; an env leak = federation forgery until
  rotation (§5).
- Android legacy (separate): release signing passwords come from env
  (`KEYSTORE_PATH`, `STORE_PASSWORD`, `KEY_PASSWORD`;
  `app/build.gradle.kts:29-33`), keystores git-ignored
  (`.gitignore:53-54`). Note the fallback default path
  `${rootDir}/my-upload-key.jks` when the env var is absent (audit F-21).

## 4. Rotation

What the contract actually provides — and what it does not:

| Event | Mechanism in contract | Honest limits |
|---|---|---|
| Add a device | `POST /devices` registers an additional device with its own keypair (`interface-contract.md:68`) | New device receives wraps only for messages sent after registration; no history re-wrap is specified |
| Register/login with new keys | Register/login payloads carry `x25519_public_key`/`ed25519_public_key` (`interface-contract.md:65-66`) | **Verify** login cannot overwrite an existing device's keys or another user's device; ambiguous overwrite semantics are an escalation risk |
| Revoke a device | `DELETE /devices/{id}`; `Device.RevokedAt` (`core.go:102`, `interface-contract.md:68`) | Stops future server sync/wraps *if* server enforces; cannot claw back already-synced plaintext or the private key. Revoked device's old wraps still decrypt offline |
| Token rotation | Logout route exists (`interface-contract.md:66`); hook raw token re-issuable via `POST /hooks/token` (`:77`) | Token expiry/rotation cadence **unspecified** — verify logout revokes server-side and WS sessions die |
| Password change | **No route in the contract** | Post-integration: must exist with old-password proof + revoke other tokens, or document its absence as a gap |
| Federation secret rotation | Operator rotates env on both peers (ADR-0002 design) | No overlap/grace window specified; a rotation gap = federation outage or forgery window if done sloppily |
| Per-message keys | Fresh per message by design (ADR-0003) | No rotation concept needed; the *device* keys are the long-lived risk |

There is **no Ed25519-signed key-rotation proof** in the Go contract
(`cryptographic-design.md §5`), so key changes are server-asserted. Users
have no in-protocol way to detect a silent key change — document, don't hide.

## 5. Revocation

- Device revoke (`RevokedAt`, `core.go:102`) must, post-integration, be
  checked on: bearer-token validity, WS connect, message send/fetch, and
  wrap-target selection (never wrap to a revoked device).
- User disable (server admin, `User.DisabledAt`, `core.go:77`;
  `POST /admin/users/{id}/disable`, `interface-contract.md:78`) must
  invalidate all of that user's tokens/devices — **verify**.
- Conversation ban (`Member.Banned`, `core.go:110,142`; `POST
  /conversations/{id}/ban`) removes read/post rights for that conversation
  but not the member's copies of already-delivered messages (§6, `threat-model.md`).
- Legacy Android analogue (for contrast, preserved system):
  `REVOKED` device status is terminal in `firestore.rules:265-275` and
  revoked/expired packages cannot be reactivated (`firestore.rules:375`).
  The Go contract has no equivalent terminal-state rule stated for
  `RevokedAt` — verify a revoked device cannot be un-revoked into trust.

## 6. Recovery — the honest reality

**There is no key escrow, no server-side backup of private keys, and no
account-recovery path for E2EE history in the contract.** Concretely:

- Lose/corrupt the device vault (or the device) ⇒ the X25519 private key
  is gone ⇒ all past wrapped keys addressed to that device are
  undecryptable, even though ciphertext sits on the server. **E2EE history
  for that device is permanently lost unless the user exported material
  while the keys still existed** — and the contract defines no export
  format, so "export" today means backing up `keys.json` itself (§7).
- Re-registering a device (new keypair via register/`POST /devices`)
  restores *account access* (with the account password) and future
  messaging, **not** old E2EE plaintext. Non-E2EE history remains
  server-readable and syncs normally — another reason UI must label which
  conversations are E2EE.
- Password reset (if implemented) must never be presented as E2EE
  recovery: the server cannot unwrap what it never held plaintext for.

Anyone documenting recovery for Ciphy must use those sentences or
equivalent; "recover your chats" claims would be false for E2EE.

## 7. Operator/user guidance (within contract limits)

1. Back up `~/.ciphy` (`keys.json`, `config.json`) only to encrypted media;
   treat backups with the same care as the keys themselves; test restore
   on a scratch home before relying on it.
2. Keep file permissions at `0600`; check after any manual copy/rsync
   (which happily widen modes).
3. Rotate hook tokens after any suspected leak; rotate the federation
   secret on both peers together; revoke lost devices immediately
   (`DELETE /devices/{id}`) and re-issue tokens (logout + login).
4. Server operators: env-only secrets, DB backups encrypted at rest
   (backups contain password/token hashes + all metadata + non-E2EE
   plaintext), and Argon2id parameters recorded alongside the backup policy.

## 8. Re-verification checklist (post-integration)

Vault file modes from creation; no private key/token in logs, URLs (except
the contract's WS/hook paths), or error strings; login-key-overwrite
behaviour; revoked/disabled token rejection everywhere incl. WS; logout
revocation; password-change/token-revocation story; tsar-secret rotation
drill. Until checked, findings F-08/F-19 stay OPEN-VERIFY.
