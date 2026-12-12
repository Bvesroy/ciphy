# Ciphy Cryptographic Design

| Field | Value |
|---|---|
| Status | **PRELIMINARY — design-only, 2026-12-12.** Describes the *contracted* design (ADR-0003 + interface contract). The Go implementation is landing in parallel; **no implemented crypto is claimed audited, proven, or correct by this document.** |
| Authority | `docs/architecture/adr/0003-e2ee.md` is binding for the E2EE scheme; `docs/architecture/interface-contract.md:42-58` restates it. Where this doc says "unspecified", the locked sources genuinely do not pin the parameter — inventing one would violate the interface lock. |

## 1. Principles (contract-stated)

- **No custom algorithms.** Stdlib crypto + `golang.org/x/crypto` only
  (`interface-contract.md:10-14,55-58`; ADR-0003).
- **TLS is not E2EE.** Transport TLS (when deployed) protects the wire;
  E2EE protects content from the server. Docs/UI must never conflate them
  (`interface-contract.md:57-58`).
- **Private keys never leave the client** (`interface-contract.md:46`).
- Fail closed on randomness failure: `core.NewID` panics if `crypto/rand`
  fails (`core.go:26-32`); crypto code must be at least as strict.

## 2. Device identity keys

Per device, generated client-side by `cryptoeng.GenerateDeviceKeys`
(`interface-contract.md:44-47`):

| Keypair | Algorithm (contract) | Public key form | Private key storage |
|---|---|---|---|
| Encryption | X25519 (via stdlib `crypto/ecdh`) | base64 raw 32-byte (`core.go:93-94`) | Local vault, `0600`, never sent to server |
| Signing | Ed25519 (stdlib) | base64 raw 32-byte (`core.go:94,100`) | Local vault, `0600`, never sent to server |

Public keys are registered at register/login and exposed via
`GET /users/{id}` ("public + device pubkeys", `interface-contract.md:65-67`)
so senders can wrap to recipients. **No fingerprint, key-transparency log,
safety-number verification, or TOFU pinning is defined for the Go system**
— the server directory is trusted for key authenticity. This is a known,
documented limitation (see §6, non-claim N3), not an oversight to paper over.

## 3. Per-message E2EE (ADR-0003, exact)

For each E2EE message (DM, group, file — `interface-contract.md:48-54`):

1. **Message key:** fresh random 256-bit AES key per message. (Randomness
   source must be `crypto/rand`; verify no reuse across messages/devices.)
2. **Payload encryption:** AES-256-GCM over the payload with a random
   nonce prepended; output base64 in `Message.Body`
   (`interface-contract.md:49`; `core.go:156-157` — when `Encrypted`,
   Body is base64 ciphertext).
3. **Key wrap per recipient device:** the message key is wrapped to *each*
   recipient device's X25519 public key:
   `wrapKey = AES-GCM-seal(HKDF-SHA256(ECDH(senderPriv, recipientPub), info="ciphy-wrap-v1"), messageKey)`
   (`interface-contract.md:50-51`; ADR-0003). Result stored as
   `Message.WrappedKeys[deviceID] = base64(wrappedKey)` (`core.go:158-159`).
4. **Unwrap:** recipient device computes ECDH with its private key,
   derives the same HKDF output, AES-GCM-opens the wrap (tag failure =
   reject, release no plaintext), then AES-GCM-opens the payload.
5. **Server view:** ciphertext + wrapped keys only for E2EE conversations;
   search over E2EE happens locally on clients (`interface-contract.md:52-53`).

### 3.1 Parameters the contract does *not* pin — must be verified/ pinned in code review

These are **OPEN-VERIFY** items (audit F-05/F-06), not design choices this
document may silently make:

| Parameter | Contract says | Risk if implemented carelessly |
|---|---|---|
| HKDF salt | Not stated. `HKDF-SHA256(ecdh-shared, info="ciphy-wrap-v1")` (`interface-contract.md:50-51`) — salt argument unspecified | Weak/non-standard derivation if salt is e.g. the key itself or empty unexpectedly; interop divergence between client versions |
| HKDF output length | "→ AES-GCM wrap" implies a 32-byte AES-256 key; length not stated numerically | Truncated-key risk if derived short |
| Wrap nonce | AES-GCM requires a unique nonce per seal; size/uniqueness for wraps not stated | Nonce reuse under same derived key leaks XOR of message keys + auth-key recovery |
| Payload nonce size | "random nonce prepended" (`interface-contract.md:49`); size not stated (12 bytes is the Go stdlib GCM standard) | Short nonces → birthday collisions; wrong slicing → silent decrypt failures |
| AAD / context binding | **None specified** — no binding of ciphertext/wrap to conversation ID, message ID, sender, or recipient device | Cross-conversation transplant: a valid ciphertext+wrap pair copied into another conversation/message may decrypt there. Must be tested; adding AAD is a contract change requiring ADR |
| ECDH shared-secret encoding | Raw shared secret assumed; contributory-behaviour / all-zero check not stated | Small-subgroup/invalid-curve inputs are limited for X25519, but all-zero shared output rejection should be verified |
| File streaming | "same scheme streamed in 64 KiB chunks" (`interface-contract.md:54`) — chunk nonce derivation, per-chunk tagging, truncation/reorder detection **not specified** | Chunk reorder/truncation attacks; nonce reuse across chunks of one file |

**Rule:** the implementing code must pin each row in one place, add test
vectors, and any change to the pinned values is a wire-format break
(hence "v1" in the HKDF info string — a future format must bump it, never
reuse `ciphy-wrap-v1` for different semantics).

## 4. Passwords and tokens

| Secret | Contract design | Notes / verify |
|---|---|---|
| Password | Argon2id (x/crypto/argon2), salted, server-side hash only (`interface-contract.md:55`); `User.PasswordHash` never serialized (`core.go:75`) | **Parameters (time, memory, parallelism, salt length) are NOT locked in ADR-0003 or the interface contract.** See §4.1 — this is an OPEN-VERIFY gap, not a value this doc may assert. |
| Bearer token | 32-byte random; server stores **SHA-256(token)** only (`interface-contract.md:56`); presented as `Authorization: Bearer …` (`interface-contract.md:62`), or `?token=` on WS (`:81`) | Fast hash is correct here (token is high-entropy random, unlike a password). Verify: constant-time/indexed lookup, revocation on logout/disable/device-revoke, expiry semantics (none specified in contract), WS query-token log leakage |
| Hook token | Separate server-generated per-user token, stored hashed, raw exposed once via `POST /hooks/token` (`interface-contract.md:77`) | Token-in-path logging and capability scope are the risks (`reports/security_audit.md` F-12) |
| Webhook secret | Optional per-webhook HMAC secret; `json:"-"`, never returned after creation (`core.go:240`) | Verify event signing uses HMAC over a canonical payload with timestamp (replay), or document absence |
| Federation secret | Shared symmetric secret from env `CIPHY_FEDERATION_SECRET`; `X-Ciphy-Signature: hex(hmac(secret, rawbody))` with **HMAC-SHA256** (`interface-contract.md:79`, ADR-0002) | This is a MAC, not a signature: no non-repudiation, secret holders are interchangeable, and no nonce/timestamp is specified → replay must be absorbed by idempotency or fixed by ADR |

### 4.1 Argon2id parameters — honest status

The locked sources name the algorithm and require salting + server-only
storage, and nothing more. **This document therefore does not claim any
specific time/memory/parallelism values are implemented.** Post-integration
verification must record the shipped values in this table and confirm they
are at least as strong as the current OWASP Password Storage Cheat Sheet
recommendation (first choice: `m=46 MiB? ` — verify against the live cheat
sheet at check time; do not copy numbers from memory into code without
checking). Minimum bar to assert in review: per-password random salt
≥128-bit, memory-hard settings benchmarked on the server host, and a
documented rehash-on-login path for future increases. Until the code lands,
treat parameter choice as audit finding **F-04 (MAJOR, OPEN-VERIFY)**.

## 5. Ed25519 — planned/future uses (not current protocol)

The Ed25519 device keypair is generated and its public key registered
(`interface-contract.md:44-47,65-66`; `core.go:100`), but **the Go contract
defines no operation that uses it**: `core.Message` carries no signature
field (`core.go:149-170`), no route specifies signing or verification, and
sender authenticity for E2EE therefore rests on (a) the server's assertion
of `sender_id` and (b) AEAD integrity — not on device signatures. A
malicious server can forge *non-E2EE* messages outright and can misattribute
E2EE messages it relays (it cannot create valid wraps to recipient devices,
but it can replay/relabel captured ones subject to AAD absence, §3.1).

Planned uses for a future ADR (explicitly **not** claimed now):
sender-signing message metadata (conversation, client_msg_id, ciphertext
hash), signed device-key registration/rotation proofs, and replacing or
augmenting the federation HMAC with per-server Ed25519 identity
(ADR-0002 already classifies full multi-server identity as PLANNED).
Until such an ADR lands, never describe Ed25519 as providing message
authenticity in Ciphy Go.

## 6. Explicit non-claims (must appear wherever E2EE is described)

- **N1 — No ratchet forward secrecy.** Static ECDH wraps to long-term
  device keys (ADR-0003). Compromise of a device private key + archived
  ciphertext/wraps decrypts **all** past messages to that device. No
  post-compromise healing.
- **N2 — No metadata protection / no sealed sender.** Server sees
  participants, timing, sizes, conversation graph, recipient device set
  (`WrappedKeys` keys), file metadata. See `privacy-model.md`.
- **N3 — No protection against a malicious server performing key
  substitution.** Without fingerprint verification/transparency, the
  server can wrap-attack by substituting its own X25519 key for a
  recipient device (§2). E2EE protects content from network observers and
  from server *storage*, not from an actively malicious directory.
- **N4 — No deniability.** AEAD wraps + server records are transferable
  evidence-shaped artifacts; Ed25519 non-use (§5) means no cryptographic
  deniability either way — do not claim either property.
- **N5 — Group wrap does not scale silently.** O(recipient devices) wraps
  per message (ADR-0003 "acceptable v1"). Large groups need a sender-key
  design (future ADR), not documented-as-fine hand-waving.
- **N6 — Removed members keep what they already unwrapped.** Revocation
  stops future wraps; it cannot claw back synced plaintext/keys.
- **N7 — Integrity ≠ server honesty.** AEAD detects tampering with
  ciphertext, but the server can still drop, delay, reorder, or duplicate
  (subject to Seq/idempotency semantics) and can lie about membership,
  presence, and read state.
- **N8 — TLS ≠ E2EE; LAN HTTP (if allowed) is neither.** See `privacy-model.md` transport table.

## 7. Legacy Android crypto (separate system, preserved)

The untouched Android app uses XChaCha20-Poly1305 chunked AEAD, X25519
sealed envelopes, Ed25519-signed manifests, and optional Argon2id passcode
wrapping (`README.md:19-23`), and its own `README.md:73` limitation already
states offline file encryption provides no Double Ratchet forward secrecy.
**Do not transfer any property between the legacy system and Go ADR-0003**
(different AEAD, different wrap, different identity store in `firestore.rules`).
Any future interop claim needs its own ADR and vectors.

## 8. Verification obligations (post-integration)

Known-answer vectors for HKDF/wrap/payload; negative tests (flipped tag,
wrong device, transplanted wrap across conversations, reused nonce
detection by construction review, truncated/reordered file chunks);
`crypto/rand` failure behaviour; Argon2id parameter record (§4.1);
token-hash lookup timing; and a grep that payload nonces/keys are never
logged. Fuzz targets for unwrap/decrypt parsers belong with the
fuzz-tester lane; until they exist, status remains OPEN-VERIFY.
