# Ciphy Authentication

| Field | Value |
|---|---|
| Status | **PRELIMINARY — design-only, 2026-12-12.** Grounded in `interface-contract.md:60-82`, ADR-0002/0003, `internal/core/core.go`. Implementation is landing in parallel; every mechanism below needs post-integration verification (see §7). Nothing here claims deployed crypto/auth is proven. |

## 1. Mechanisms at a glance

| Mechanism | Contract design | Raw secret held by | Server stores |
|---|---|---|---|
| Password (register/login) | Argon2id, salted, hash-only server-side (`interface-contract.md:55`); `PasswordHash` `json:"-"` (`core.go:75`) | User (entered at login) | Argon2id hash + salt. **Cost parameters not locked — audit F-04** |
| Bearer token | 32-byte random; `Authorization: Bearer <token>` on all `/api/v1` except register/login/health (`interface-contract.md:62,56`) | Client (`config.json` 0600) | SHA-256 hash only |
| WS auth | Bearer **or** `?token=` on `GET /ws` (`interface-contract.md:81`) | Client | Same SHA-256 lookup (verify) |
| Hook token | Per-user token in path `POST /hooks/{token}`, raw once via `POST /hooks/token` (`interface-contract.md:77`) | External integrator | Hash only |
| Federation | HMAC-SHA256 over raw body, `X-Ciphy-Signature: hex(hmac(secret, rawbody))`, secret = env `CIPHY_FEDERATION_SECRET` (`interface-contract.md:79`, ADR-0002) | Peer server operator | Env secret (recoverable by design) |
| Webhook signing | Optional per-webhook `secret`, HMAC key, `json:"-"` (`core.go:240`) | Webhook owner | Stored secret (used to sign outbound events) |
| Device keys | X25519 + Ed25519 keypairs generated client-side; **public** keys presented at register/login (`interface-contract.md:44-47,65-66`) | Private keys never leave client | Public keys on `Device` (`core.go:99-100`) |

There is **no MFA, passkey/WebAuthn, OAuth, or passwordless flow** in the
Go contract, and no session-cookie design. The Android app's Google
identity flow is legacy-only and must not be conflated with Go authn.
Saying "accounts are protected by MFA" for Ciphy Go would be false.

## 2. Register / login flow (contract)

```
POST /auth/register {username, display_name, password, device_name,
                     x25519_public_key, ed25519_public_key} -> {token, user, device}
POST /auth/login    {username, password, device_name,
                     x25519_public_key, ed25519_public_key} -> {token, user, device}
```
(`interface-contract.md:65-66`.)

- Username: normalized lowercase, unique per server (`core.go:72`;
  `NormalizeUsername`, `core.go:256`). **Verify** normalization is applied
  identically at register, login, search, and mention handling, and that
  Unicode/case confusables cannot create shadow accounts.
- Login carries fresh device public keys — **verify** the semantics:
  same device re-login vs new device creation vs key overwrite of an
  existing device record. A login that silently replaces a device's
  X25519 key is both a security event (history becomes unreadable — see
  `key-management.md §6`) and an impersonation aid if account password
  alone gates it. This ambiguity is audit finding F-08b.
- Password policy (minimum length, breached-password screening, trimming
  rules): **not specified anywhere in the locked sources.** OPEN-VERIFY
  (F-09). Until pinned, do not document a policy that does not exist.
- Errors: contract mandates `{"error":"..."}` + `core.HTTPStatus` mapping
  (`interface-contract.md:63`; `core.go:271-293`: 401 unauthorized, 403
  forbidden/blocked, 404, 409 conflict, 429 rate-limited, 501 unsupported,
  410 expired). **Verify** login/register failures are enumeration-safe
  (same status/message and similar timing for "no such user" vs "wrong
  password" vs "disabled account"), and that Argon2id verification cost
  is paid on the unknown-user path too.

## 3. Bearer tokens

- Entropy: 32 random bytes (`interface-contract.md:56`). Server stores
  SHA-256(token) — appropriate for a high-entropy token (fast hash is fine;
  passwords are the Argon2id case).
- **Unspecified in contract — must be verified/pinned:**
  - Expiry/TTL (core types shown expose no token expiry field);
  - Revocation semantics of `POST /auth/logout` (route exists,
    `interface-contract.md:66`) — server-side invalidation, WS drop;
  - Rejection when the owning user is disabled (`User.DisabledAt`,
    `core.go:77`) or the device is revoked (`Device.RevokedAt`, `core.go:102`);
  - Whether one login mints tokens for all devices or per-device tokens
    (per-device is required for sane revocation; contract is silent);
  - Lookup implementation (indexed by hash; generic 500s must never leak
    "token exists but user disabled" style oracles).
- WS `?token=` (`interface-contract.md:81`): query strings land in server
  access logs, proxy logs, and sometimes browser history. Acceptable only
  if logs redact it; **recommend** header/first-frame auth where clients
  allow, and treat query-token support as a documented risk, not a secret
  channel. (Audit F-08.)

## 4. Device authentication

`GET /devices`, `POST /devices` (register additional), `DELETE
/devices/{id}` (revoke) (`interface-contract.md:68`). A device is bound to
its bearer token and its X25519/Ed25519 public keys. Contract gaps to verify:

- Adding a device (`POST /devices`) must require a fully authenticated
  session of the same user (not just a password at a fresh login that an
  attacker with phished credentials could use to silently enroll).
- Revocation must kill live WS sessions and future wraps (§5 of
  `key-management.md`).
- Ed25519 private key currently authenticates **nothing** (no signed
  challenge/operation defined — `cryptographic-design.md §5`). Device
  "proof of possession" at registration is therefore absent in v1 design;
  anyone who learns an account password + token flow can register a device
  key. Documented limitation, future ADR candidate.

## 5. Machine authentication: hooks & federation

- **Hooks:** `POST /hooks/{token}` accepts `{text, conversation_id?,
  source}` → system message (`interface-contract.md:77`). The token *is*
  the credential: per-user, hashed at rest, raw once. Risks (audit F-12):
  token in URL path (logs), no expiry/rotation cadence specified, scope
  question — may a hook post into *any* conversation the user belongs to,
  or only ones it created? Must be pinned to own-conversations and
  rate-limited; `source` is caller-claimed text, spoofable by design —
  never render it as trusted attribution.
- **Federation:** HMAC-SHA256 hex over the raw body with shared env secret
  (`interface-contract.md:79`). No nonce/timestamp/version is specified,
  so a captured valid request replays until the underlying message
  idempotency absorbs it (see `authorization.md §5` on replay). Hamming
  the comparison must use `hmac.Equal`/subtle compare; signature mismatch
  must be a uniform 401 without body-dependent oracles. ADR-0002 already
  classifies fuller per-server identity as PLANNED.

## 6. Failure behaviour expected of the implementation

| Condition | Expected (contract) | Verify |
|---|---|---|
| Missing/bad token | 401 (`ErrUnauthorized`, `core.go:261,276-277`) | No resource data in body; no distinction between unknown/revoked token |
| Disabled user / revoked device token | 401 or 403 — pin one behaviour | Uniform; WS disconnected |
| Wrong password / unknown user | Identical response + timing | Argon2id dummy verify on unknown-user path |
| Rate limited | 429 (`ErrRateLimited`, `core.go:265,284-285`) | Thresholds per endpoint (register/login/search/hooks/federation) recorded in audit; currently **unspecified** (F-10) |
| Blocked counterpart | 403 (`ErrBlocked`, `core.go:267,278-279`) | Enforcement points per `authorization.md §4` |

## 7. Re-verification checklist (post-integration)

Token lifecycle tests (issue/expire/logout/revoke/disable, WS included);
login device-key semantics; enumeration/timing tests; dummy-Argon2id path;
`?token=` log-redaction check; hook scope + rate-limit tests; federation
constant-time compare + replay test; password-policy decision recorded.
Until then: OPEN-VERIFY (F-08/F-09/F-10/F-12).
