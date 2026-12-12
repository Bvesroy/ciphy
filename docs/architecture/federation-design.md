# Ciphy Federation Design (v1 — deliberately minimal)

Status: ADR-0002 ("Minimal signed federation… Deliberately minimal v1; full
multi-server identity is classified PLANNED beyond this endpoint") +
`interface-contract.md:79`. This document describes **only** what is locked.
Everywhere the contract is silent it says so — federation is the area where
over-claiming is easiest and most damaging, so the limits (§4) are part of
the design, not footnotes.

## 1. What exists in v1

```mermaid
sequenceDiagram
  participant A as Server A (sending)
  participant B as Server B (receiving, authoritative for its users)
  Note over A,B: Discovery
  A->>B: GET /.well-known/ciphy
  B-->>A: {server, version, federation: true}
  Note over A,B: Signed message ingress
  A->>B: POST /federation/v1/messages<br/>X-Ciphy-Signature: hex(HMAC-SHA256(secret, rawbody))<br/>body names to_conversation_id (+ sender/content per API spec)
  B->>B: verify HMAC over RAW body (before JSON parse)<br/>secret = CIPHY_FEDERATION_SECRET (B's env)
  alt signature invalid
    B-->>A: 401/403 (fail closed, nothing stored)
  else valid
    B->>B: named user is member of to_conversation_id?
    alt not a member
      B-->>A: 403 (contract-locked)
    else member
      B->>B: store via normal path (Seq assigned by B) + broadcast locally
      B-->>A: success (stored message)
    end
  end
  A->>B: GET /federation/v1/health
  B-->>A: health status
```

Locked facts (`interface-contract.md:79`):

- `GET /.well-known/ciphy` → `{server, version, federation:true}` — discovery
  only. It does not negotiate capabilities, versions beyond the string,
  or trust.
- `POST /federation/v1/messages` — header
  `X-Ciphy-Signature: hex(hmac(secret, rawbody))`; secret is *the target
  server's* federation secret from its environment variable
  `CIPHY_FEDERATION_SECRET`. Verification is over the exact raw bytes:
  any re-serialisation (key order, whitespace) before verify breaks it.
- On valid signature: *"stores message into DM/group named by
  `to_conversation_id` if user is member, else 403"*.
- `GET /federation/v1/health` — a health surface; its exact payload is not
  locked here beyond existing as a route.

## 2. Trust model — what the signature does and does not prove

| Claim | True in v1? |
|---|---|
| "The sender possessed the shared secret when sending" | ✅ HMAC-SHA256 over raw body proves this to the receiver. |
| "A specific server identity sent this" | ❌ One symmetric secret per receiving server; every sender sharing it is indistinguishable. No per-server keys, no certificates, no identity federation. |
| "An end user authored/sent this" | ❌ The HMAC authenticates the *sending server/process*, not a user. Who gets to assert `sender` in the payload, and how Server B should regard that assertion, is **not specified in the locked contract** (§5.1). |
| "This message cannot be forged by a third party without the secret" | ✅ (assuming secret hygiene — §4). |
| "This message was never sent before / cannot be replayed" | ❌ **No nonce, timestamp, or replay window is specified.** A captured valid body+signature pair can be re-POSTed. Idempotency may absorb exact re-delivery *if* the payload carries a stable id and B dedups on it — but that is not locked either (§5.2). Do not claim replay protection. |
| "Server A cannot repudiate sending" | ❌ Symmetric HMAC gives no non-repudiation (B could have produced the signature itself). |

## 3. Failure behaviour

- **Bad/missing signature → reject, store nothing, fail closed.** Signature
  comparison must be constant-time (`hmac.Equal` / `subtle.ConstantTimeCompare`
  on the decoded bytes).
- **Valid signature, non-member target → 403** (locked). The conversation
  existence must not be leaked beyond what 403-vs-404 already implies
  (§5.3) — and the API owner must pin that choice.
- **Secret unset on the receiver → federation ingress disabled**
  (fail closed), not "accept unsigned". A server with no
  `CIPHY_FEDERATION_SECRET` has no federation posting surface.
- Federation storage goes through the *same* store path as local messages:
  Server B assigns `Seq`, dedup rules apply, local broadcast happens.
  Federation does not create a parallel message log.

## 4. v1 limits (non-negotiable honesty)

1. **Shared-secret, per-receiver.** Rotating a secret means coordinating
   every sender that targets this server; there is no rotation protocol,
   no dual-secret grace window, and no per-peer revocation short of
   rotating. Compromise of one sender's copy compromises that receiver
   from all senders using it.
2. **No end-user identity federation.** No cross-server user directory,
   no remote-user resolution, no presence/typing federation, no device-key
   federation. A "federated user" in v1 is, at most, a sender string in a
   payload that B's membership check resolves against B-local users —
   and even that resolution rule is unspecified (§5.1).
3. **No E2EE federation claim.** Nothing in ADR-0002 or the contract says
   federated messages carry wrapped keys, nor how a receiving server/client
   would obtain recipient device keys across servers. Until an ADR exists:
   federation ingress into an `e2ee:true` conversation is **unspecified** —
   implementers must not silently store ciphertext they cannot route, nor
   plaintext-tainted content, without an explicit decision recorded here.
4. **No media/files federation.** No file chunk protocol across servers,
   no `file_ids` resolution remotely. Text-scope only, by omission.
5. **No moderation/sync federation.** Bans, blocks, reports, edits,
   deletes, reactions, read cursors, invites, conversation creation —
   none are in the v1 ingress. A message accepted from a peer creates no
   obligation to honour the peer's edit/delete later.
6. **Discovery is unauthenticated advertisement.** `/.well-known/ciphy`
   says a server claims federation:true; it proves nothing about trust.
   Trust = knowing the secret (out-of-band provisioning). This is
   pairing-by-shared-secret, not a web of trust.
7. **Single-knob rollout.** Federation is on/off via env secret presence.
   There is no per-conversation or per-peer opt-out in v1.

## 5. Gaps the implementers must close by decision (not by assumption)

### 5.1 Sender/membership semantics — OPEN, blocking for a correct impl
"if user is member" (`interface-contract.md:79`) — which user, asserted how?
Options (pick one, record in the OpenAPI spec + an ADR note here):
(a) payload carries `sender_id` of a B-local user; B trusts A's assertion
because A holds the secret — simple, but A's assertion is only as honest
as A; (b) payload carries a *foreign* user id and B maps it via a
provisioned allowlist — more machinery, less magic. Either way: B must
never create membership from a federation payload, and must apply the same
`IsMember` + banned checks (`core.go:139-143`) as local sends.

### 5.2 Replay / idempotency — OPEN
Minimum viable v1 hardening to decide *before* production federation:
include a payload `id` and dedup on it at B (using the same triple-style
unique constraint shape as local messages, database-design.md §3.1), and/or
a timestamp window. Until decided, docs and UI must describe federation
delivery as **at-least-once with possible duplicates**, same posture as
protocol-design.md §4.3.

### 5.3 Error-shape consistency — OPEN
Pin 401-vs-403 for bad signature, and 403-vs-404 for unknown/non-member
conversation, in the OpenAPI spec; keep them from becoming an existence
oracle beyond the locked 403.

### 5.4 Secret provisioning — OPEN (operational)
Generation (≥32 random bytes, hex/base64 encoding in env), distribution
channel, rotation procedure, and storage (env only for v1 —
`CIPHY_FEDERATION_SECRET`; never committed, never logged, never echoed in
error messages or health payloads). Health/discovery responses must not
include secret-derived material.

## 6. What "PLANNED beyond v1" would need (ADR-0002's own words)

Per-server identity (signing keys + discovery-published public keys),
end-user identity federation with device-key resolution, replay window +
nonce, E2EE-across-servers key wrapping, file/media transfer, presence and
typing relay, moderation-event sync, and capability negotiation beyond
`federation:true`. Each is its own ADR; none is implied by this document.
Servers are single-writer authorities for their own users
(server-architecture.md §7) — federation v1 does not change that, it only
lets a peer *deliver into* B's conversations under B's rules.
