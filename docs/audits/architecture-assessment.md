# Ciphy Architecture Assessment — Legacy Android vs New Go System

Date: 2026-12-12 · Role: refactor-specialist · Scope: audit only, no code changed.
Sources read: `docs/architecture/interface-contract.md`, `docs/architecture/adr/0001`–`0005`,
`internal/core/core.go`, `internal/transport/transport.go`, `internal/store/store.go`,
`README.md` (Architecture, lines 11–34), plus skim of
`app/src/main/java/com/example/data/FirestoreModels.kt`,
`.../data/CipherRelayFirestoreRepository.kt`,
`.../ui/viewmodel/CipherRelayViewModel.kt`, `.../crypto/CipherRelayCryptoEngine.kt`,
and targeted greps of the Go packages actually present on disk.

**Headline verdict:** The Go design is well-bounded *on paper and mostly in import
graph*, and the Android app has genuinely strong crypto separation — but they are
**two independent systems sharing a repository, a brand lineage, and some primitive
names. They are not interoperable, and the Go tree did not compile at audit time.**
Any statement stronger than that would be overclaiming.

---

## 1. Existing Android architecture — strengths and limits

Measured sizes: `CipherRelayViewModel.kt` 1,558 lines (~50 `fun`),
`CipherRelayFirestoreRepository.kt` 782 lines, `CipherRelayCryptoEngine.kt` 1,265
lines, `FirestoreModels.kt` 142 lines.

### 1.1 Strengths (verified in source)

| Strength | Evidence |
|---|---|
| Crypto is a separate, dependency-light unit. `CipherRelayCryptoEngine` is a single `object` whose imports are BouncyCastle + JDK only (no Firebase, no Android UI, no repositories) — it can be reasoned about and tested without the app. | `CipherRelayCryptoEngine.kt:188`; imports `:3-18` |
| Layered crypto concerns exist as separate files: hardware vault, security-profile catalog, EXIF stripper, context policy, media engine are distinct files, not inline in the ViewModel. | `app/.../crypto/` (7 files); `README.md:19-28` |
| Recipient sealing is *ephemeral*: fresh X25519 ephemeral pair per recipient, KEK = BLAKE2b-256("CIPHERRELAY-SEAL-V1"‖shared‖ephPub‖recipPub), 24-byte nonce = BLAKE2b-192(ephPub‖recipPub), AAD = `ENVELOPE-V1\|objectId\|recipientId`. | `CipherRelayCryptoEngine.kt:742-764` |
| Integrity before trust: Ed25519 manifest signature is verified *before* the manifest contents are trusted and before decryption. | `CipherRelayCryptoEngine.kt:1038-1046,1101-1103` |
| Chunked secretstream for large media (per-chunk key evolution from a 24-byte header), not one-shot AEAD over unbounded buffers. | `CipherRelayCryptoEngine.kt:502-580` |
| Secret hygiene is habitual: `wipe()` of DEKs/KEKs/plaintexts on preview close, dismiss, and reset paths. | e.g. `CipherRelayViewModel.kt:358-359,496,508-509` |
| Honest documented limits: no Double-Ratchet forward secrecy for offline file encryption; transport providers still see metadata. | `README.md:73`; `SecurityProfileCatalog.kt` (cited there) |
| Local-first degradation: the ViewModel works with a null repository via local `MutableStateFlow` mirrors. | `CipherRelayViewModel.kt:112,134-194` |

### 1.2 Limits

**It is a monolith ViewModel with a concrete repository, not a layered
architecture with seams.**

- `CipherRelayViewModel` (`:110-119`) takes 8 constructor dependencies including a
  raw `Context`, the *concrete* `CipherRelayFirestoreRepository?`, `OutboxDao`,
  `HardwareKeyVault`, and a `CapturePipelineCoordinator`; it also *constructs its
  own* `InstantTransferEngine` (`:127-132`) and `IncomingSettingsStore` (`:222`)
  internally, so even its declared dependencies are not the whole dependency set.
- Its own KDoc advertises the breadth: capture encryption, Room outbox, Firestore
  directory/packages, profiles 1–10, key rotation/backup, pairing (QR + password),
  recipient trust, channel adapters, decryption preview (`:105-108`). Pairing
  (`:601-793`), capture (`:829-947`), identity rotation/backup (`:1178-1255`), and
  decrypt paths (`:1321-1492`) all live in this one class. This is the classic
  god-object failure: any change touches the same 1,558-line file, and unit
  testing any one concern requires constructing all of them.
- **There is no repository interface.** `CipherRelayFirestoreRepository` is a
  concrete class (`:37-45`) hard-wired to `FirebaseFirestore` + `Firebase.auth`
  (default parameter, `:39`), with a secondary `Context` constructor
  (`:41-45`) that pulls the database ID from Android resources. The ViewModel
  depends on the concrete type (`CipherRelayViewModel.kt:112`) and even calls its
  companion/object members directly (`CipherRelayFirestoreRepository.defaultSecurityConfig`,
  `:142,178,183`). Swapping Firebase for anything else means rewriting both
  classes, not substituting an implementation.
- The cloud/local duality is paid for *per property*: `recipientsState`,
  `devicesState`, `channelConfigsState`, `securityConfigState`,
  `inboxPackagesState` each repeat an `if (isCloudAuthenticated && firestoreRepo != null)`
  branch selecting between Flow-backed and local-mirror state
  (`:145-194`). Five copies of one policy decision is five places to drift.
- Identity is Firebase's: `requireUserId()` throws unless a Google-signed-in
  Firebase user exists (`CipherRelayFirestoreRepository.kt:47-50`). The
  repository cannot serve an unauthenticated or differently-authenticated client
  at all — it is a Firebase gateway wearing a repository's name. That is fine
  internally, but it is *not* an abstraction other backends can hide behind.
- Persistence shapes leak upward as domain/UI models: `EncryptedPackageDoc`
  (`FirestoreModels.kt:106-131`) carries Firestore `@ServerTimestamp`s, a
  `cipherSuite` string, inline base64 ciphertext, and JSON-string blobs
  (`manifestJson`, `envelopesJson`) — schema, wire format, and domain object in
  one type, with sentinel defaults (`expiresAtMs = 0`, `Long` counters) instead
  of nullability. The ViewModel's `StateFlow`s expose these DTOs directly
  (`CipherRelayViewModel.kt:145-202`).
- Crypto coupling is static: `CipherRelayCryptoEngine.*` is called directly at
  50+ sites in the ViewModel alone (pairing, fingerprinting, `openPackage`,
  backup export/restore, `wipe`). There is no interface seam to fake the engine
  in tests or to offer an alternate suite. The engine itself mixes six concerns
  (canonical-manifest JSON, pairing verifiers, identity generation, secretstream,
  sealed envelopes, passcode wrapping, backups — section banners `:263-1249` in
  one object), and contains a hand-written HChaCha20 (`:395-441`) and
  BLAKE2b-derived deterministic nonces (`:753,798`). Hand-rolled primitives that
  happen to be correct are still an audit liability: correctness rests on this
  codebase's tests, which per `README.md:70` were **not run in the publishing
  environment (no Android SDK)**. Treat Android crypto correctness as
  *author-asserted*, not gate-verified (see ADR-0005's precedent, `:68-72` there).

**Verdict (legacy):** strong crypto *substance*, weak architectural *seams*.
Preserve it (ADR-0001 already rejected rewriting it); do not build on it as if
its ViewModel/repository boundaries were reusable interfaces — they are not.

---

## 2. New Go architecture vs spec Part 2 — fitness

Part 2 requirements as contracted: client/server/transport independence,
enforced import boundaries, and a server-authoritative model (transport changes
the endpoint, never the authority). Measured against the locked contract
(`interface-contract.md`) and the packages on disk:

### 2.1 Independence — FIT (by measured import graph)

| Package | Internal imports (measured) | Assessment |
|---|---|---|
| `internal/core` | none (stdlib only, `core.go:7-13`) | Clean kernel. Types + domain errors + HTTP mapping. Caveat: "do not add business logic here" (`core.go:4`) is already gently bent by helpers (`RoleRank`, `MemberByID`, `ToPublic`, `HTTPStatus`) — acceptable domain predicates, but the boundary is convention, not mechanism. `NewID` panics on `crypto/rand` failure (`core.go:28-30`) — defensible, but panics in a shared kernel deserve a documented policy. |
| `internal/cryptoeng` | none | Clean; stdlib `crypto/*` + `x/crypto` only. AES-GCM/HKDF/X25519 construction at `e2ee.go:21-23`. |
| `internal/messaging` | `core` only | Pure helpers over `core.Message`; header explicitly forbids I/O and transport dependence. This is the Part-2 transport-independence proof in miniature. |
| `internal/client` | `core` only | REST client + local cache; notably does **not** import `internal/transport` — the client talks HTTP directly, so "transport independence" for the client is currently *de facto* (only one real client transport) rather than demonstrated by a second implementation. |
| `internal/transport` | `core` only (in capability/error paths) | `transport.go:13-20` `Transport` + `:31-36` `Connection` are small, role-sized interfaces; package doc states messaging must never depend on a concrete transport (`:1-4`). |
| `internal/store` | `core` only | `Store` interface is the persistence boundary (`store.go:18-104`); SQLite and in-memory implementations sit behind it (`store.go:1-4`). |
| `internal/server` | `core`, `store`, `cryptoeng` | Correct direction: server depends on the `Store` *interface*, never on SQLite concretely. The one `cryptoeng` use is server-side password hashing (`auth.go:291,346`) — legitimate, not E2EE leakage. |
| `internal/cli` | `client`, `core`, `cryptoeng`, `transport`, + leaves | Composition layer — correctly the place allowed to know everything. |

### 2.2 Server-authoritative model — FIT (in contract and in server code)

- Contract states it plainly: LAN transport "just changes endpoint; the server
  is authoritative whether reached via LAN or internet"
  (`interface-contract.md:86-87`); ADR-0004 repeats "Server remains
  authoritative for authz/sync regardless of transport" (`0004-transports.md:2`).
- Enforcement points exist in code: bearer auth middleware with disabled-account
  and revoked-device checks (`internal/server/auth.go:90-129`); membership/role
  gates on read and mutation (`internal/server/handlers.go:214-228,256-407`);
  the WebSocket/transport-frame hub *forces* `SenderID` from auth and zeroes
  client-supplied `Seq` before `store.CreateMessage`
  (`internal/server/hub.go:475-495`, comment: "Server-authoritative fields:
  never trust the client's…").
- Ordering/idempotency are store-owned: SQLite assigns per-conversation `Seq`
  in one transaction and dedups on `(conversation, sender_id, client_msg_id)`
  (`internal/store/sqlite_store.go:926-1000`), matching the contract's
  effectively-once claim (`interface-contract.md:118-121`) — honestly worded,
  no exactly-once network claim.
- E2EE boundary is correctly placed: server stores ciphertext only for E2EE
  conversations and cannot read them (`interface-contract.md:52-53`;
  `core.go:114-116,156-159`); search over E2EE is client-local. TLS ≠ E2EE is
  stated (`interface-contract.md:57-58`) — a distinction the legacy README also
  keeps (`README.md:73`).

### 2.3 Where fitness is partial or unproven

1. **The tree did not compile at audit time.** `go vet` on core/transport/store/
   cryptoeng/messaging/server/client reported: a syntax error in
   `cryptoeng_test.go:140`; a conformance-test type mismatch
   (`transport/conformance_test.go:450`); and server package failures
   (undefined `hookTokenStore`/`loadHookTokenStore` `server.go:85,123`,
   undefined `handleWellKnown`/`handleFederation*`/`handleInboundHook`/
   `handleSendMessage`, a `http.Handler` conversion at `server.go:222`). In
   parallel, `internal/tui/` was empty while `cmd/ciphy/main.go:12-15` assigns
   `cli.TUIRunnerFunc = tui.Run`, and there was **no `cmd/ciphy-server`**
   (only `cmd/ciphy` existed). These may be sibling lanes mid-flight — but per
   ADR-0005 (`0005-quality-gates.md:143-152`), unwritten/unrun verification
   means the architecture's fitness is **NOT VERIFIED**, whatever the design
   merits. This assessment therefore grades the *contract and import graph*,
   not a runnable system.
2. **The `Store` interface is fat** — ~60 methods in one interface
   (`store.go:19-104`). Every implementation must satisfy all of it, and drift
   between `sqlite_store.go` and `memory_store.go` is the predictable failure
   mode. The hub's narrower local `TransportStore` (`hub.go:399`) is the right
   pattern; it should be the norm (consumer-side interfaces), with the fat
   interface kept only as the composition root.
3. **Import boundaries are intended to be mechanical but are not yet proven
   gates.** A `go list -deps` architecture gate is defined
   (`quality/architecture/README.md:3-4`, `quality/quality-gates.yaml:59`),
   yet no PASS evidence for it was found at audit time, and there is no
   `.golangci`/depguard config on disk. Until that gate runs green in CI,
   Part-2 independence rests on review discipline — exactly what ADR-0005
   exists to replace.
4. **Transport independence is broader in the matrix than in code.** Production
   transports (https/websocket/lan/ssh/tor/relay/offline,
   `interface-contract.md:85-94`) exist as files; QUIC/Bluetooth/BLE/WiFi-Direct/
   VPN are honest placeholders returning `core.ErrUnsupported`
   (`internal/transport/experimental.go:65,74`; capability matrix `ADR-0004`).
   That honesty is correct per spec — but the manager's anti-flap selection
   (`interface-contract.md:95-97`) must never route to a placeholder, and the
   compile-broken conformance suite (`:450`) is precisely the mechanism meant
   to prove that. Fix the suite before trusting the matrix.
5. **Federation is a shared-secret stub by design** (ADR-0002): one env secret
   `CIPHY_FEDERATION_SECRET`, HMAC over raw body, `/.well-known/ciphy`
   discovery. No per-server identity, no replay window/nonce in the contract
   route (`interface-contract.md:79`). Acceptable as declared-minimal v1;
   unacceptable if read as a trust architecture.

---

## 3. Conflicts between legacy and new — coexistence & crypto interop

### 3.1 The two-backends coexistence statement (recommended canonical wording)

> **Ciphy currently operates two independent systems that share a repository
> and a name lineage, and nothing else.**
>
> (a) The **legacy CipherRelay Android app** (`app/`, package `com.example`,
> Kotlin/Compose) uses **Firebase** (Auth + Firestore, custom database ID,
> `CipherRelayFirestoreRepository.kt:41-45`) as its anonymous-relay backend.
> Firebase is its system of record for identities, enrolled devices, recipient
> profiles, and encrypted packages (`FirestoreModels.kt:11-142`), and Firebase
> Auth UIDs are its user identities (`requireUserId`, repository `:47-50`).
>
> (b) The **new Ciphy Go system** (`internal/`, `cmd/`) uses a **self-hosted
> Ciphy server** (REST/WS API, SQLite store) as its system of record for
> users, devices, conversations, messages, and files
> (`interface-contract.md:60-81`). Ciphy usernames, Argon2id password hashes,
> bearer tokens, and device registrations are **separate accounts** from
> Firebase accounts; no identifier, credential, device enrollment, or message
> is shared or synchronized between the two systems.
>
> (c) ADR-0001 freezes this arrangement: the Android app is "preserved
> untouched" and Go lives alongside it (`0001-stack.md:2`;
> `interface-contract.md:13-16`). Coexistence is the *deliberate* posture, not
> a migration halfway-house. Any future bridge requires its own ADR.

Consequences that must stay explicit wherever users or docs touch identity:
a Firebase UID is not a Ciphy `UserID`; an Android `EnrolledDeviceDoc` is not
a Go `core.Device`; "signed in" means different things in the two apps; and
support/runbook procedures for one backend say nothing about the other.

### 3.2 Crypto interop: explicitly NOT claimed

The two systems use the same *primitive names* (X25519, Ed25519, Argon2id) and
different *cryptosystems*. This is not a quibble — every layer differs:

| Layer | Android (legacy) | Go (ADR-0003) |
|---|---|---|
| Payload AEAD | Chunked XChaCha20-Poly1305 secretstream, 24-byte header, per-chunk key evolution (`CipherRelayCryptoEngine.kt:502-522`) | AES-256-GCM, random 12-byte nonce, `base64(nonce‖ct)` (`cryptoeng/e2ee.go:17-19`) |
| Key wrap | Fresh *ephemeral* X25519 per recipient; KEK = BLAKE2b-256(`"CIPHERRELAY-SEAL-V1"‖shared‖ephPub‖recipPub`); nonce = BLAKE2b-192(ephPub‖recipPub); AAD binds `objectId`+`recipientId` (`:742-764`) | *Static* sender X25519: shared = X25519(senderPriv, recipPub); wrapKey = HKDF-SHA256(info=`"ciphy-wrap-v1"`); AES-GCM wrap, no AAD (`e2ee.go:21-23`) |
| Wrapped-key encoding | JSON envelope `{ephemeralPubKeyB64, wrappedDekB64, recipientFingerprint}` (`:765-770`) | `base64(senderPub‖wrapNonce‖ct)` concatenated bytes (`e2ee.go:25,38`) |
| Sender authentication | Ed25519-signed canonical `ObjectManifest`, verified before decryption (`:899-915,1038-1046`) | `EncryptMessage` binds **no** AAD/manifest/signature (`e2ee.go:48`); `SignMessage`/`VerifyMessage` exist (`keys.go:163-174` per grep) with no non-test caller at audit time |
| Message model | `EncryptedPackageDoc{manifestJson, envelopesJson, cipherSuite, ciphertextInlineB64/chunks}` (`FirestoreModels.kt:106-142`) | `core.Message{body, encrypted, wrapped_keys[deviceID]}` (`core.go:149-170`) |
| Forward secrecy | Ephemeral seal per package (sender-ephemeral compromise ≠ past-package compromise for the wrap) | **Explicitly none** for static ECDH (ADR-0003: "document limitation"); sender-key compromise + retained ciphertext ⇒ past wrapped keys recoverable |

**Honest summary:** an Android ciphertext cannot be decrypted by the Go client
and vice versa; attempting it fails AEAD verification (fail-closed — the one
good news). Docs, release notes, and any UI must never describe the systems as
interoperating, "compatible", or as one encrypting anywhere/decrypting
everywhere. Shared primitives (X25519/Ed25519/Argon2id are both standard) do
not imply shared wire formats, KDFs, nonces, AAD, or trust models.

Note an asymmetry worth an ADR before the Go wire format freezes: the legacy
ephemeral seal is *stronger* than the Go static wrap (forward secrecy + AAD
binding + fingerprint). ADR-0003 knowingly accepted static ECDH for v1
simplicity and O(members) wraps — but "v1 simplicity now, ratchet later" tends
to become permanent once ciphertexts exist in the wild. Decide deliberately.

### 3.3 Authority-model conflict (subtle, must be documented)

Both servers "cannot read content", but they are trusted for different things:

- **Firebase (legacy)** is trusted for *availability and access rules* over
  opaque packages; sender authenticity comes from the client-verified Ed25519
  manifest, not from Firebase.
- **Ciphy server (Go)** is *authoritative for authorization itself* — roster,
  roles, bans, `Seq`, read state (`handlers.go`, `hub.go:487-495`). A malicious
  or compromised Ciphy server cannot decrypt E2EE bodies, but it **can**
  rewrite membership, misroute `WrappedKeys`, fork history via `Seq`, and
  impersonate roster state. Clients therefore need out-of-band device-key
  verification (the legacy app has fingerprint/trust status,
  `FirestoreModels.kt:17,50`; no equivalent pinning/TOFU contract is visible
  in the Go contract beyond publishing device pubkeys at
  `GET /users/{id}`). Flagged as a gap in §5, not a defect in the separation.

---

## 4. Migration / adapter options — and recommendation

| # | Option | What it involves | Verdict |
|---|---|---|---|
| A | **Freeze & coexist** (ADR-0001 as-is) | Publish the §3.1 statement in README/docs; distinct names, ports, credentials, onboarding copy; no bridge code. | **Recommended now.** Zero risk to the working Android app; ADR-0001 already rejected rewriting it (`0001-stack.md:2`). |
| B | **Opt-in, on-device, one-way import** | A migration wizard (Android or Go-side tool *holding user keys*) that decrypts a legacy package with the user's Android keys and re-encrypts under fresh Go device keys for a Ciphy account the user creates. Maps Firebase UID → new Ciphy username explicitly; recipient list → new device wraps. | Recommended *later, if user demand exists*. Only acceptable shape: keys never leave the device, server never transcodes. Requires Android crypto execution — i.e., option D's seam work or a standalone importer using the same engine. |
| C | **New versioned interop envelope (v2)** | Define e.g. `ciphy-wrap-v2`: ephemeral X25519, HKDF, one AEAD (choose XChaCha20-Poly1305 *or* AES-GCM, not both), AAD binding conversation+recipient+message IDs, sender signature. Implement both sides; cross-language test vectors. | Correct long-term interop path, but it *supersedes ADR-0003* and touches the frozen app — new ADR required, vector suite is the gate. Do not retrofit silently onto legacy formats. |
| D | **Extract a Kotlin repository/crypto interface, then adapt** | Refactor `CipherRelayViewModel` to depend on `CipherRelayRepository` + `CryptoEngine` interfaces (collapse the five cloud/local branches behind one policy), then implement `CiphyApiRepository` (REST/WS) beside the Firestore one. | The only path to a real backend swap on Android — but it modifies the "preserved untouched" app, so it needs its own ADR and, per the golden rule, a green Android test suite *first*. `README.md:70` says tests could not be run (no SDK): **currently NOT VERIFIED**, so D is blocked on test infrastructure, not on design. |
| E | **Server-side gateway/transcoder** | Ciphy server translates between Firestore packages and Go messages (or proxies). | **Rejected.** Either server would need plaintext or DEKs, breaking the zero-knowledge property both systems advertise (§3.3). A gateway can route *ciphertext*; it cannot honestly "convert" it. |
| F | **Big-bang replacement** (rewrite Android in Go / retire Firebase immediately) | Discard the Compose app and its feature set (stego, audio, profiles 1–10, delivery adapters — `README.md:19-34`). | **Rejected** — already rejected in ADR-0001 for exactly this reason. Revisit only on a product decision, never as an architecture tidy-up. |

**Recommendation: A now; B as an opt-in follow-up if demanded; C/D only behind
new ADRs with test-vector gates; E/F rejected.** Concretely, in order:
(1) land the §3.1/§3.2 statements in README + user-facing copy;
(2) get the Go tree compiling and ADR-0005 gates green so Part-2 fitness is
measured, not asserted (§2.3.1);
(3) decide the ephemeral-wrap question (§3.2) *before* Go ciphertexts
accumulate in the wild;
(4) only then scope B, and scope D's Kotlin seam extraction as a standalone,
tests-first refactor slice.

---

## 5. Top architectural risks + mitigations

| # | Risk | Severity | Mitigation (owner lane) |
|---|---|---|---|
| R1 | **Dual-backend confusion**: two accounts, two "signed in" meanings, two device registries (§3.1) presented as one product. Users lose data by deleting the "wrong" account. | High | Publish coexistence statement; distinct onboarding/branding; never auto-sync or cross-link identities (docs-writer / frontend-specialist). |
| R2 | **Phantom interop**: same primitive names (X25519/Ed25519/Argon2id) invite the false claim that Android and Go ciphertexts are compatible (§3.2). | High | Keep §3.2 table in docs; label suites explicitly (`XCHACHA20_POLY1305_SECRETSTREAM` legacy vs `ciphy-wrap-v1` Go); any interop claim requires option-C vectors (security-hardener). |
| R3 | **Go tree doesn't compile** (server handlers missing, conformance suite broken, `tui` empty, no `cmd/ciphy-server`) while ADRs describe a working system (§2.3.1). Parallel lanes may also be mid-edit — unknowable from disk alone. | High | ADR-0005 fail-closed gates: no PASS claims until `make verify`/`release-check` run green with evidence (`0005-quality-gates.md:39-60`); evals-engineer owns. |
| R4 | **Static-ECDH wrap has no forward secrecy** and no AAD/signature binding in the Go message path; sender-key compromise exposes all retained ciphertext wrapped to that sender (`e2ee.go:21-31`, ADR-0003). The legacy ephemeral seal does not have this weakness. | High | Decide ephemeral-wrap + AAD (option C elements) for v2 *before* wire freeze; document the v1 limitation wherever E2EE is marketed (security-hardener / architecture-designer, new ADR). |
| R5 | **Import boundaries are convention until the architecture gate passes.** `core` already accretes helpers despite its own "no business logic" note (`core.go:4`); `cli` may legitimately know all, everything else must not drift. | Medium | Wire `go list -deps` rules (`quality/architecture/README.md:3`) into CI as a *required* gate; add depguard-equivalent check; review any new core helper as an ADR-level boundary change. |
| R6 | **Fat `Store` interface** (~60 methods, `store.go:19-104`) forces dual implementations to drift (SQLite vs memory) and blocks partial fakes in tests. | Medium | Consumer-side narrow interfaces (precedent: `hub.go:399` `TransportStore`); shared store conformance suite run against *both* implementations (database-expert / migration-specialist). |
| R7 | **Server-authoritative trust gap**: Go clients have no contracted device-key pinning/verification ceremony, while the authoritative server controls roster and key distribution (§3.3). | Medium | Specify TOFU/pinning or fingerprint verification client-side (legacy precedent: `FirestoreModels.kt:17,50`); surface unknown-device changes in UI (api-integrator / frontend-specialist). |
| R8 | **Federation shared-secret** (single env HMAC secret, no replay protection specified, `interface-contract.md:79`, ADR-0002). Secret leak ⇒ spoofed messages from that peer; replay ⇒ duplicate injection (mitigated only partly by client_msg_id dedup). | Medium | Timestamp+nonce in the signed material, per-peer secrets, rate limits; keep ADR-0002's "minimal/PLANNED" labelling until then (backend-specialist). |
| R9 | **SQLite single-writer ceiling**: per-conversation `Seq` counter serialized through one transactional counter (`sqlite_store.go:976-988`) caps write throughput and horizontal scale; fine for self-hosted v1, a wall thereafter. | Medium | Document single-node v1 scope; keep `Store` seam honest so a Postgres implementation is possible without touching handlers (database-expert). |
| R10 | **Android refactor unverifiability**: any option-D/B work modifies a 1,558-line ViewModel whose test suite was not runnable in the publishing environment (`README.md:70`). Refactoring without green tests is how silent regressions ship. | Medium | Tests-first precondition (test-engineer): restore SDK-backed `./gradlew testDebugUnitTest` in CI (`.github/workflows/android.yml` exists — verify it actually runs the suite), characterize ViewModel behavior, *then* extract seams in thin slices. |
| R11 | **Experimental transports selected by mistake**: placeholders correctly return `ErrUnsupported` (`experimental.go:65,74`) but the conformance suite that should prove manager behavior doesn't compile (§2.3.4). | Medium | Fix conformance suite; add a manager test asserting experimental transports are never auto-selected without explicit user opt-in (backend-specialist / test-engineer). |
| R12 | **Server-side search over E2EE**: `Store.SearchMessages` (`store.go:62`) exists server-side while the contract says E2EE search is client-local (`interface-contract.md:53`). A server search hit over ciphertext is either useless or implies plaintext retention nobody admitted to. | Low | Clarify: server search applies to non-E2EE only, or remove it; never index decrypted bodies server-side (database-expert / security-hardener). |

---

## 6. Method & limits of this assessment

- Read-only audit. No files modified besides this document; no Android build
  attempted (no SDK assumption — see `README.md:70`); Go assessed by reading
  contracts/ADRs/source and one `go vet` pass whose failures are reported
  verbatim in §2.3.1 rather than summarized away.
- Line citations were taken from disk at audit time; the Go tree is under
  active parallel development (file-disjoint lanes per
  `interface-contract.md:18-40`), so §2.3 items may already be mid-fix by
  sibling agents. Re-run `go vet ./...` and the ADR-0005 gates before citing
  this document's build-status claims.
- Spec "Part 2" was taken as defined in the task contract (independence,
  import boundaries, server-authoritative) and as locked in
  `interface-contract.md` + ADRs 0001–0005; no separate Part-2 document exists
  in the repo.
- Hand-offs: R3/R5 → evals-engineer (quality gates); R4/R2 → security-hardener
  + architecture-designer (ADR for wrap v2); R6/R9/R12 → database-expert /
  migration-specialist; R10 → test-engineer before any Kotlin seam work
  (option D); R7/R8 → api-integrator / backend-specialist.
