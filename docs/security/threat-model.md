# Ciphy Threat Model

| Field | Value |
|---|---|
| Status | **PRELIMINARY — design-only.** Written 2026-12-12 against the interface contract and ADR-0003 before the Go implementation lands. Nothing in this document claims the implemented crypto is audited or proven. |
| Sources (only) | `docs/architecture/interface-contract.md`, `docs/architecture/adr/0003-e2ee.md` (and 0002/0004 for federation/transports), `internal/core/core.go`, `SECURITY.md`, `firestore.rules` (Android legacy, preserved surface), `README.md` limitations. Line cites refer to those files at 2026-12-12. |
| Companion docs | `cryptographic-design.md`, `key-management.md`, `authentication.md`, `authorization.md`, `privacy-model.md`, `security-response.md`; preliminary findings in `reports/security_audit.md`. |
| Re-verify | Every "OPEN-VERIFY" item after integration (see §9). |

## 1. System in scope

Ciphy (Go) is a client/server messenger: Cobra CLI + Bubble Tea TUI clients,
a hub server (`/api/v1` JSON + WebSocket), SQLite-backed store (per contract
stack), and pluggable transports. The pre-existing Android app
(Kotlin/Compose/Firebase, package `com.example`) is **preserved untouched**
alongside it (`interface-contract.md:13-16`, ADR-0001) and is a separate,
legacy trust surface — noted where relevant, not re-audited here.

Components and trust boundaries:

```mermaid
flowchart LR
  subgraph Client["Client device (untrusted to server)"]
    UI[CLI / TUI] --> MSG[Messaging layer]
    MSG --> CRY[cryptoeng: device keys, wrap/unwrap]
    CRY --> VAULT[Local vault: keys.json 0600]
    MSG --> TR[Transport: https/ws/lan/ssh/tor/offline]
  end
  TR -->|network boundary: TLS ≠ E2EE| SRV
  subgraph Server["Server (must not be trusted with E2EE plaintext)"]
    SRV[HTTP API /api/v1 + WS] --> AUTH[Authn: bearer token hash lookup]
    SRV --> AZ[Authz: membership + roles]
    SRV --> DB[(Store: users, devices, conversations,<br/>messages, wrapped keys, files, tokens)]
    SRV --> WH[Outbound webhooks]
    SRV --> FED[Federation endpoint]
  end
  FED -->|HMAC-SHA256, shared secret| PEER[Remote Ciphy server]
  HOOK[External caller] -->|POST /hooks/{token}| SRV
```

Trust boundaries: (a) client ↔ network ↔ server; (b) server ↔ store
(plaintext non-E2EE bodies, metadata, token hashes, wrapped keys all live
here); (c) server ↔ webhook targets / federation peers / hook callers
(anyone holding a hook token); (d) OS filesystem ↔ vault files.

## 2. Assets

| # | Asset | Security property needed | Where it lives (contract) |
|---|---|---|---|
| A1 | Device private keys (X25519 + Ed25519) | Confidentiality; never leave device | Local vault `keys.json` `0600`, never sent to server (`interface-contract.md:44-47,102-104`) |
| A2 | Per-message AES-256 keys | Confidentiality, freshness per message/file | Memory only; wrapped copies in `Message.WrappedKeys[deviceID]` (`core.go:158-159`) |
| A3 | E2EE message/file plaintext | Confidentiality from server & network; authenticity in practice limited (§6) | Client only; server stores ciphertext (`interface-contract.md:52`) |
| A4 | Passwords | Server stores Argon2id salted hash only; `User.PasswordHash` is `json:"-"` (`core.go:68-76`) | Server DB |
| A5 | Bearer tokens, hook tokens | Raw value secret; server stores SHA-256 hash only (`interface-contract.md:56,77`) | Client config; server DB (hash) |
| A6 | Webhook secrets, federation secret | Confidentiality; `Webhook.Secret` is `json:"-"` (`core.go:240`); federation secret from env only (`interface-contract.md:79`) | Server DB / env |
| A7 | Conversation integrity & membership | Only authorised members read/post; roles honoured | Server-enforced (contract) |
| A8 | Availability of sync/history | Offline recipients eventually receive; no exactly-once claim (`interface-contract.md:118-121`) | Server + client outbox |
| A9 | Metadata (who/when/what-size/conversation graph) | **Not protected by design** — see `privacy-model.md`. Listed as an asset users may care about, with residual exposure accepted in v1. | Server-visible by design |
| A10 | Server admin/audit capability | Only server admins; audit trail append-only in intent (`core.go:206-214`) | Server |

## 3. Attackers

| Attacker | Capabilities assumed | Explicitly *not* assumed |
|---|---|---|
| **Network attacker** (passive/active MITM between client and server) | Observe, drop, delay, reorder, inject TCP/WS/HTTP traffic; try downgrade to plaintext LAN HTTP | Cannot break TLS (when deployed) or AEAD |
| **Malicious / compromised server** (incl. curious operator, seized server, malicious DB dump) | Reads everything server-side: metadata, non-E2EE plaintext, wrapped keys, ciphertext, device public keys; can serve substituted public keys, drop/reorder/duplicate messages, lie about membership. **Cannot** read E2EE plaintext *if* client crypto is correct and the client fetched the genuine recipient keys | Cannot forge an E2EE wrap to a key it does not hold (but see key-substitution, §6/T-1) |
| **Malicious member** (authenticated, in-group) | Send misleading/spam content to the group, leak/decrypt anything addressed to their own devices, social-engineer, upload hostile files, abuse reactions/pins/reports within their role | Cannot exceed role rank *if* server authz is correct (to verify) |
| **Stolen device** (attacker gains unlocked or filesystem access to one client) | Read vault `keys.json` (0600 is a permission, not encryption-at-rest — §6/T-5), unwrap all messages addressed to that device that they can obtain (sync from server with a stolen token, or archived ciphertext + wrapped keys) | Attacker without the device and its token does not get private keys |
| **LAN observer** (same Wi-Fi/hostile hotspot, shared LAN) | Observe endpoint, timing, sizes; if `lan` transport uses plain HTTP, observe tokens and non-E2EE plaintext directly. Even over HTTPS: server identity, connection timing/size | Cannot decrypt E2EE payloads; cannot impersonate server without its TLS credentials |
| **Unauthenticated remote attacker** | Probe `/healthz`, register/login guessing, invite-code guessing, hook-token guessing, federation forgery attempts | No valid account/token |
| **Hook-token holder / webhook target** | Anyone who learns a per-user hook token can inject system messages; a webhook URL owner receives event payloads and can probe the server (SSRF via user-supplied URL, §7) | — |
| **Malicious federation peer** | Holds (or guesses) the shared HMAC secret; can replay captured valid requests (§7) | — |

Out of scope for v1: compromised client OS/kernel, malware running as the
user on an unlocked device, physical coercion, state-level traffic
confirmation against Tor/SSH, and legal compulsion of a server operator.
These are mitigated at most partially (0600 vault, tokens hashed at rest)
and are **not** claimed solved.

## 4. Security goals (contract-level, to be verified in code)

- **G1** Server stores only ciphertext for E2EE conversations; private keys never transmitted (`interface-contract.md:46-47,52`).
- **G2** Unauthenticated callers get nothing except register/login/health (`interface-contract.md:62`); `ErrUnauthorized`→401, `ErrForbidden`/`ErrBlocked`→403 (`core.go:271-293`).
- **G3** Membership + ban state gates read/post (`IsMember` = member ∧ ¬banned, `core.go:139-143`).
- **G4** Idempotent insertion at-least-once: `(sender, client_msg_id)` unique per conversation (`core.go:145-152`); ordering by server `Seq`.
- **G5** Honest capability reporting: unsupported transports return `ErrUnsupported` (501), never fake success (ADR-0004, `transport.go:46-49`).

## 5. STRIDE per component

Severity here is *design risk if implemented naïvely*, i.e. what post-
integration verification must actively disprove. Full finding IDs in
`reports/security_audit.md`.

### 5.1 Client vault & device keys (`cryptoeng`, `keys.json`)
- **Spoofing:** Another local user/process reads `keys.json` if perms slip
  from 0600, or a second app instance registers its own device under a
  stolen account token. *Mitigation (contract):* 0600, keys generated
  client-side. *Verify:* file created with 0600 from birth (no window),
  parent dir perms, refuse world-readable existing file.
- **Tampering:** Ed25519 signing key exists but **no signed operation is
  defined in the Go contract** (`core.Message` has no signature field,
  `core.go:149-170`) — sender authenticity therefore rests on the server's
  word + AEAD integrity of the wrap, not on device signatures. Planned use
  only; see `cryptographic-design.md §5`.
- **Repudiation:** Denial is trivially possible against server asserts
  (server could forge non-E2EE messages outright). Accepted; document it.
- **Info disclosure:** `keys.json` is plaintext at rest behind 0600 — no
  passphrase/OS-keystore wrapping is specified for the Go vault. Stolen-
  device + filesystem access = all wrapped history for that device (§6).
- **DoS:** Corrupt/truncated vault must fail closed, not silently generate
  a fresh identity (which would orphan E2EE history and confuse peers).
- **Elevation:** CLI/TUI must never print private keys/tokens to logs.

### 5.2 Messaging / E2EE wrap (`cryptoeng` + `messaging`)
- **Spoofing/Info disclosure (key substitution):** Recipient X25519 public
  keys come from the server directory (`GET /users/{id}` exposes device
  pubkeys, `interface-contract.md:67`). A malicious server can substitute
  its own key for a victim device and wrap the per-message key to itself —
  E2EE then protects against everyone *except* the server. **No key
  transparency, fingerprint verification, or TOFU-pinning is defined in the
  Go contract** (`core.Device` has no fingerprint field, `core.go:95-103`;
  contrast legacy Android identities which carry fingerprints). This is the
  largest honest limitation of the design: **E2EE here is server-directory-
  trusting, not server-distrusting.**
- **Tampering:** AES-256-GCM AEAD on payload and wrap should detect flips —
  *verify* tag verification failure = hard fail, no plaintext released, and
  whether any AAD binds conversation/message/device (contract specifies
  none → cross-message transplant risk to test).
- **DoS:** Group wrap is O(member devices) per message (ADR-0003) — a huge
  group makes every send expensive; an attacker-controlled member list
  could amplify. Accept for v1, document scaling limit.
- **Info disclosure:** Ciphertext length leaks plaintext length (no padding
  specified); `WrappedKeys` reveals the exact recipient device set.

### 5.3 Server HTTP API + authn
- **Spoofing:** Bearer token = 32 random bytes, SHA-256 at rest
  (`interface-contract.md:56`). Risks to verify: token lookup must be
  constant-time-ish/hash-indexed, revoked/disabled/device-revoked tokens
  rejected, logout actually revokes, WS `?token=` leakage into logs
  (`interface-contract.md:81` allows query token — prefer header).
- **Tampering/Elevation:** Every handler must re-check membership from the
  *token's* user, never trust client-supplied `user_id`/`sender_id`/
  `role` fields (§authorization matrix). The login/register payloads carry
  public keys — verify a login cannot silently overwrite another device's
  keys or escalate role.
- **Info disclosure:** Username enumeration via register/login/search
  error differences; `PasswordHash`/`Webhook.Secret` must stay `json:"-"`
  (`core.go:75,240`).
- **DoS:** No rate-limit thresholds exist in the contract beyond
  `ErrRateLimited`→429 (`core.go:265,284-285`). Register/login/search/
  invite-join/hook/federation endpoints need explicit limits post-integration.

### 5.4 Store (SQLite)
- **Info disclosure:** DB file contains non-E2EE plaintext, metadata,
  wrapped keys, token hashes, password hashes. DB theft ≠ E2EE plaintext
  theft (needs a device private key too) but = full metadata + all
  non-E2EE content + offline password brute-force target (Argon2id cost
  parameters therefore matter — currently **unspecified**, §audit F-04).
- **Tampering:** `Seq` and `(sender, client_msg_id)` uniqueness are the
  integrity backbone; must be DB constraints, not app checks (retry races).
- **DoS:** WAL/locking, unbounded message/file bodies → require size caps
  (contract caps file chunks at `chunk_size` and preview at 64 KiB,
  `interface-contract.md:75`; message body caps unspecified → verify).

### 5.5 WebSocket & presence/typing
- **Info disclosure:** Typing/presence events leak activity timing to
  conversation members (by design); presence (`LastSeen`, `core.go:228-232`)
  visible scope unspecified → verify it is not global-user-enumerable.
- **Spoofing:** WS events must be emitted only server-side for
  `message.created` etc.; client→server surface is only
  typing/presence/ping (`interface-contract.md:81`).

### 5.6 Files (chunked upload/download)
- **Tampering:** Server verifies SHA-256 + chunk count at complete
  (`interface-contract.md:75`); SHA-256 is over the *stored* (possibly
  encrypted) stream (`core.go:172-174`) — integrity vs server tampering of
  ciphertext holds, but chunk reorder/duplication/overwrite during resume
  (`ReceivedChunks`) and truncation must be tested, including the E2EE
  chunk-stream construction (nonce uniqueness per chunk **unspecified**).
- **Elevation:** Download permission = owner or conversation member;
  preview (text, ≤64 KiB) must apply the same check. Expired files
  (`ExpiresAt`, `core.go:190`) must stop serving.
- **Info disclosure:** File `Name/MIME/SHA256/size` are server-visible
  metadata even for encrypted files.

### 5.7 Webhooks (outbound) & hooks (inbound)
- **SSRF (outbound):** `POST /webhooks {url,...}` makes the *server* fetch
  a user-supplied URL on events. Without private-IP/loopback/link-local
  blocking and redirect limits, any user can probe server-internal
  services/cloud metadata. Contract specifies no allowlist → **verify or
  add blocking before launch**.
- **Spoofing (inbound):** `POST /hooks/{token}` — token in URL path lands
  in access logs; per-user token is a broad capability (post system
  message, optional `conversation_id`) with no expiry/rotation/scope in
  the contract. Stored hashed (`interface-contract.md:77`) — good — but
  scoping (own conversations only?), rate limit, and `source` spoofing
  must be verified.
- **Info disclosure:** Webhook payloads carry message events to third
  parties; E2EE bodies must never be included decrypted (server only has
  ciphertext — verify payloads carry ciphertext/ids, not plaintext for
  non-E2EE beyond what the owner configured; owners must understand the leak).

### 5.8 Federation
- **Spoofing:** HMAC-SHA256 over raw body with a *shared symmetric secret*
  (`interface-contract.md:79`, ADR-0002). Anyone with the secret forges;
  no per-server identity, no timestamp/nonce in the contract → **replay**
  of a captured valid request is the key risk to test (does the receiver
  rely on `client_msg_id` idempotency to absorb replays?).
- **Elevation:** Receiver must enforce target user is member of
  `to_conversation_id`, else 403 (contract states this) — verify it is
  checked against the *claimed* sender mapping, not caller assertion.
- **Info disclosure:** `/.well-known/ciphy` advertises federation
  capability/version to anyone (intended discovery, minimal).

### 5.9 Transports
- **https/websocket:** TLS protects against network attackers *in transit*
  only; contract is explicit: "TLS … is **not** E2EE" (`interface-contract.md:57-58`).
  Verify clients fail closed on TLS errors, no plaintext fallback.
- **lan:** "plain HTTP(S)" to a LAN address (`interface-contract.md:86-87`).
  If HTTP is permitted, a LAN observer reads tokens + non-E2EE plaintext.
  Server remains authoritative either way. **Recommendation: HTTPS-only
  for lan unless explicitly user-opted-in with a warning.**
- **ssh:** Relies on system `ssh` binary port-forward; honest error if
  absent. Privacy gain = hides traffic from LAN observers between client
  and SSH host; SSH host still sees destination/timing metadata.
- **tor:** SOCKS5 to local Tor (default `127.0.0.1:9050`). Hides client IP
  from the server; the Tor network/guard still observes destination and
  timing/size. No claim beyond that.
- **offline:** Local outbox queue file. Privacy = local filesystem
  protection of `outbox.json`; queued E2EE ciphertext is safe from server
  but plaintext queue contents (if any) are at-rest exposure.
- **experimental (quic/bluetooth/wifi-direct/vpn):** Unsupported →
  `ErrUnsupported`; must never silently downgrade to a weaker transport
  without surfacing it (anti-flap manager, `interface-contract.md:95-97`).

### 5.10 Admin & audit
- **Elevation:** `GET /admin/audit`, report resolution, user disable are
  server-admin-only. Contract wording "role admin or OWNER"
  (`interface-contract.md:78`) is ambiguous (server role vs conversation
  owner?) → must be pinned down in code review; conversation owners must
  **not** gain server-admin powers by ambiguity.
- **Repudiation:** Audit events are server-written; a malicious server can
  rewrite them. Audit is for operator accountability, not user proof.

### 5.11 Android legacy surface (preserved, not in Go trust chain)
`firestore.rules` default-denies everything (`allow read, write: if false`,
lines 6-8) then applies strict schema/owner/action rules per collection —
a reasonable posture on paper, **not audited in this preliminary pass**.
Legacy crypto (XChaCha20-Poly1305, sealed envelopes, Ed25519-signed
manifests, Argon2id passcode wrapping — `README.md:19-23`) is a *different*
system from Go ADR-0003 and must not be conflated. Legacy secrets hygiene:
`app/google-services.json` git-ignored (`.gitignore:51`, `README.md:47`);
release signing via env vars (`app/build.gradle.kts:29-33`) with a default
keystore path fallback — see audit findings F-21/F-22. The Go server must
never accept legacy Android identity material as authority.

## 6. Headline design limitations (accepted in ADR-0003, must stay visible)

1. **No forward secrecy, no post-compromise security.** Per-message keys
   are wrapped via *static* X25519 ECDH to long-term device keys
   (ADR-0003: "Forward secrecy for interactive DM ratcheting is NOT
   claimed"). Anyone who obtains a device private key **and** archived
   server ciphertext + `WrappedKeys` can decrypt every past message
   addressed to that device. There is no ratchet to heal.
2. **No sealed sender / metadata protection.** Server necessarily learns
   sender, conversation, membership, timing, sizes, recipient device set.
3. **Server-directory key trust.** No fingerprint verification or key
   transparency in the Go contract → malicious-server key substitution
   defeats E2EE confidentiality against that server (§5.2).
4. **Group wrap is O(devices)** and membership churn has sharp edges:
   a removed member keeps keys for messages already addressed to them;
   a new member gets no wraps for history (good), but the server must
   never re-wrap old keys to new devices.
5. **Vault is permission-protected, not encrypted** (0600 only). OS
   keystore/passphrase wrapping for Go `keys.json` is unspecified.
6. **Non-E2EE conversations are plaintext to the server** — a feature
   (search, federation) with a privacy price that UI/docs must state.

## 7. Abuse cases to test post-integration (summary)

Key substitution by server; wrap transplant across conversations;
nonce reuse in payload/file-chunk encryption; token reuse after
logout/disable/device-revoke; role escalation via member-add/ban/pin;
hook-token posting into others' conversations; federation replay;
webhook SSRF to `169.254.169.254`/loopback; chunk overwrite/reorder;
invite guessing/reuse after expiry; presence/search enumeration;
WS `?token=` in logs; LAN-HTTP credential exposure.

## 8. Assumptions

- `crypto/rand` is the sole randomness source and never fails silently
  (`core.NewID` panics on failure, `core.go:26-32` — acceptable fail-closed
  pattern to mirror in crypto code).
- Server TLS certificates are correctly validated when TLS is deployed.
- Single-server v1: federation is one shared-secret endpoint, not a PKI.

## 9. Re-verification checklist (post-integration)

Re-run against landed code, updating `reports/security_audit.md` statuses:
crypto test vectors & negative tests (§5.2); Argon2id parameters actually
used; HKDF salt/info/AAD and nonce sizes; authz matrix cell-by-cell
(`authorization.md`); token/device-revocation semantics; rate limits;
idempotency under concurrent retries; federation replay; hook scoping;
webhook SSRF controls; scanner runs (semgrep/gitleaks/govulncheck/gosec —
none were available at writing; see audit §"Method"). **Until then every
finding stays OPEN-VERIFY and no "audited/proven" language is permitted.**
