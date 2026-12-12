# Ciphy Protocol Design

Status: the route table and WS surface in `interface-contract.md:60-81` are
**binding**; the OpenAPI document is derived from it by the api-designer and
must not invent routes. Domain types are locked in `internal/core/core.go`.
Where this document states a *required behaviour* of not-yet-written code
(e.g. dedup-hit handling), it is labelled normative-for-implementers; where
the contract is silent it says so and names the ADR/amendment needed —
this protocol doc does not silently extend the lock.

## 1. Wire surfaces

```mermaid
flowchart LR
  subgraph client [Go client]
    RESTC[REST client<br/>internal/client]
    WSC[WS session]
    OFF[outbox / offline transport]
  end
  subgraph server [Ciphy server — authoritative]
    API[/api/v1 REST<br/>JSON + chunked file bytes/]
    WS[/ws<br/>core.Event frames/]
    FED[/federation/v1 + /.well-known/ciphy/]
  end
  RESTC -->|Authorization: Bearer| API
  WSC <-->|core.Event JSON text frames| WS
  OFF -.->|flush via https/websocket| RESTC
  FED -.->|HMAC-signed POST| server
```

- Base path `/api/v1`, JSON bodies, `Authorization: Bearer <token>` on
  everything **except** register/login/health (`interface-contract.md:62`).
- Errors are always `{"error":"..."}` with the status derived from the
  domain error via `core.HTTPStatus` (`interface-contract.md:63`;
  `core.go:271-293`):

  | Domain error | HTTP | Meaning |
  |---|---|---|
  | `ErrValidation` | 400 | malformed/invalid request |
  | `ErrUnauthorized` | 401 | missing/invalid/revoked token |
  | `ErrForbidden`, `ErrBlocked` | 403 | authenticated but not allowed (non-member, banned, blocked) |
  | `ErrNotFound` | 404 | no such resource (also: existence-hiding is *not* specified — see §7) |
  | `ErrExpired` | 410 | expired/exhausted (invites, tokens) |
  | `ErrConflict` | 409 | uniqueness/conflict |
  | `ErrRateLimited` | 429 | rate limited |
  | `ErrUnsupported` | 501 | unsupported (transport/interop surface) |
  | *(anything else)* | 500 | internal error |

- IDs are opaque 128-bit random hex strings (`core.go:15-32`); usernames are
  normalised lowercase+trimmed, unique per server (`core.go:70-72,255-256`).

## 2. REST collections (locked routes, grouped)

The full binding list is `interface-contract.md:65-80`. Grouped by resource
for implementers (this table adds nothing):

- **Auth/devices:** `POST /auth/register|login|logout`, `GET /me`,
  `GET /users/{id}`, `GET /users/search?q=`, `GET|POST /devices`,
  `DELETE /devices/{id}`. Register/login bodies carry
  `{username,display_name,password,device_name,x25519_public_key,ed25519_public_key}`
  (login omits `display_name`) and return `{token,user,device}`.
  Public keys are base64 raw 32-byte keys (`core.go:93-103`).
- **Conversations:** create/list/get/patch(name), members add/remove,
  ban, find-or-create DM (`POST /conversations/dm`), invites
  (`POST /conversations/{id}/invites`, `POST /invites/{code}/join`).
- **Messages:** create (idempotent, §4), list with `before_seq`+`limit`,
  search, edit `PATCH`, soft-delete `DELETE`, pin, reactions add/remove,
  per-conversation read cursor `POST /conversations/{id}/read {seq}`,
  save/bookmark + `GET /saved|/bookmarks`.
- **Files:** resumable chunked protocol (§5).
- **Social/moderation:** blocks, reports; admin audit/reports/disable.
- **Presence/webhooks/hooks:** `PUT /presence`, `GET /presence/{user_id}`;
  webhook CRUD + inbound `POST /hooks/{token}`.
- **Federation/health:** §6 and `GET /healthz`, `GET /readyz`.

## 3. WebSocket envelope: `core.Event`

Locked shape (`core.go:245-253`):

```go
type Event struct {
    Type           string            // "message.created", "message.updated", "typing", "presence", "ping", "pong", ...
    ConversationID ConversationID    // omitempty
    Message        *Message          // omitempty
    UserID         UserID            // omitempty
    Data           map[string]any    // omitempty
    Timestamp      time.Time
}
```

Rules:

1. `Event` is the WS **and federation** envelope (`core.go:245`). Server→client
   frames carry committed state only: a frame is sent after the store
   transaction commits, never for a queued/failed write.
2. Client→server frames are exactly the three locked kinds
   (`interface-contract.md:81`): `{type:"typing",conversation_id}`,
   `{type:"presence",data:{status}}`, `{type:"ping"}`. Clients must not
   invent client→server message *creation* over WS — creation is the REST
   `POST …/messages` (idempotency + authz in one audited path). Ping expects
   pong behaviour via the same envelope (`"pong"` is named in the type comment).
3. `Type` is an **open string set**, not a closed enum in code. Clients must
   ignore unknown types (forward compatibility) and must not fail on unknown
   `Data` keys. New types that change client obligations need a contract
   amendment, not just a new string.
4. `Timestamp` is informational (server send time). Ordering is by
   `Message.Seq`, never by `Timestamp` (§4.1) — clocks skew, Seq does not.
5. Auth: `Authorization: Bearer` header, or `?token=` for clients that cannot
   set headers (`interface-contract.md:81`). The query form is a compatibility
   concession with a known leak risk in access logs; prefer the header and
   say so in client docs.
6. Typing/presence frames are ephemeral: not stored, not replayed, no
   delivery guarantee. Presence *state* is available over REST (§2).

## 4. Ordering, idempotency, delivery semantics (the core of the protocol)

### 4.1 Sequence ordering

- `Message.Seq` is a **server-assigned, per-conversation, monotonically
  increasing** sequence number, assigned by the store inside `CreateMessage`
  (`core.go:145-146`; `store.go:56`). It is unique per `(conversation_id, seq)`
  (database-design.md §3).
- Seq is the *only* ordering authority for message display and history
  paging. `CreatedAt` may be equal for adjacent messages and must never be
  used to order. Clients apply WS events in Seq order per conversation and
  reconcile gaps by fetching history (§4.3).
- History paging is backwards: `GET /conversations/{id}/messages?before_seq=&limit=`
  (`interface-contract.md:71`). `ListMessages(conv, beforeSeq, limit)`
  (`store.go:58`) returns the newest-first window below `before_seq`
  (implementer: pin the exact order direction in the OpenAPI spec and test it).

### 4.2 Idempotency

- The client generates `client_msg_id` **once per logical message** and
  reuses it on every retry (timeout, transport switch, offline flush).
  `(sender_id, client_msg_id)` is unique per conversation, so retries never
  duplicate (`core.go:147-148`).
- ⚠️ Contract tension to resolve in the store implementation: `core.go:147`
  says unique *per conversation*, while the package comment in `store.go:6-8`
  says deduplicates on `(sender_id, client_msg_id)`. The normative design
  here is the **triple** `(conversation_id, sender_id, client_msg_id)`
  (database-design.md §3) — a global pair would wrongly collide when a
  client reuses an id counter across conversations. The sqlite/memory
  implementers must confirm the triple and add a cross-conversation reuse
  test; if they choose the pair, that needs an ADR correcting `core.go`.
- Normative-for-implementers: a dedup hit returns the **existing** message
  (original `Seq`, original `CreatedAt`), burns no new Seq, and triggers
  **no** second broadcast/webhook. The HTTP response for a retry is
  indistinguishable in shape from the first success.
- Other naturally-idempotent operations: reaction add/remove by
  `(message, user, emoji)`, save/bookmark/un-save, block/unblock, presence
  PUT, read-cursor POST (monotonic — a lower `seq` than stored is a no-op
  success, never rewinding), file chunk PUT by index (§5), invite join is
  *not* idempotent beyond the uses counter (409/410 on exhaustion).

### 4.3 Delivery guarantees — at-least-once, honestly

Locked statement (`interface-contract.md:118-121`, `store.go:6-8`):

> At-least-once transport + `(sender, client_msg_id)` idempotent store =
> effectively-once insertion; ordering by per-conversation Seq; offline
> recipients get messages on next sync. **No exactly-once network claim.**

Concretely:

```mermaid
sequenceDiagram
  participant A as Sender client
  participant T as Transport (any, may retry)
  participant S as Server store
  participant B as Recipient client
  A->>T: POST message {client_msg_id: m7}
  T->>S: attempt 1 (times out after commit — response lost)
  S-->>T: stored Seq=42 (lost in flight)
  T->>S: attempt 2, same client_msg_id
  S-->>T: dedup hit → existing message Seq=42
  S->>B: WS message.created Seq=42 (once)
  Note over A,B: B offline instead? → on reconnect B resyncs by Seq<br/>(WS replay and/or history paging) and applies Seq>last-seen only.
```

- Transports **may** deliver a frame/request more than once; clients **may**
  send more than once. The store is the dedup point. Duplicates are absorbed,
  not an error.
- Offline recipients converge on next sync: online → WS replay; offline →
  fetch on reconnect. **Open gap:** the locked list endpoint pages
  *backwards* (`before_seq`). Forward catch-up ("everything after Seq N")
  is not a locked parameter. Until an amendment lands, clients catch up by
  paging backwards from the head until they reach an already-applied Seq —
  workable but chatty for long absences. Adding `after_seq` is a
  protocol amendment + ADR; do not smuggle it in.
- Broadcast is best-effort fan-out to *currently connected* members; the
  store is the durable record. A missed WS frame is healed by Seq resync,
  never by transport-level replay promises.

### 4.4 Read cursors, edits, deletes

- `POST /conversations/{id}/read {seq}` advances the caller's cursor
  (`store.go:64-65`); server stores max-seen. Cursor regression is a no-op.
- Edit sets `EditedAt`, delete sets `DeletedAt` (soft delete,
  `core.go:167-168`): rows remain for integrity/reaction history; history
  responses present deleted bodies as absent/placeholder per the API owner's
  spec — the protocol facts are: `PATCH` is sender-only, `DELETE` is sender
  or moderator+ (`interface-contract.md:72`).

## 5. File transfer sub-protocol

Locked flow (`interface-contract.md:75`): `POST /files/init` →
`{file, chunk_size, received_chunks}`; `PUT /files/{id}/chunks/{n}` raw bytes
with `Content-Length ≤ chunk_size`; `POST /files/{id}/complete` verifies
SHA-256 **and chunk count**; `GET …/chunks/{n}`, `…/download` (stream;
owner-or-member), `…/preview` (text, ≤64 KiB bound).

- Chunk PUT is idempotent by index (re-PUT of chunk *n* replaces/is a no-op —
  implementer pins which, with a test); `received_chunks` is the resume
  vector (`core.go:186`), so a resumed upload sends only missing indices.
- `complete` is the integrity gate: SHA-256 is over the *stored* (possibly
  encrypted) byte stream (`core.go:172-174`), so an E2EE file verifies
  end-to-end without the server decrypting anything.
- Messages reference files by id (`Message.FileIDs`, `core.go:162`); a
  message may become visible before its file completes — clients show
  pending state, never a broken download link as "done".

## 6. Federation wire surface (summary)

Full treatment: federation-design.md. On the wire: discovery
`GET /.well-known/ciphy`, signed ingress `POST /federation/v1/messages`,
`GET /federation/v1/health` (`interface-contract.md:79`). The signature is
`X-Ciphy-Signature: hex(HMAC-SHA256(secret, rawbody))`. Federation payloads
are **not** `core.Event` REST creations — they are a separate minimal
ingress (ADR-0002). Do not extend them by analogy without an ADR.

## 7. Explicit non-features of this protocol (v1)

Not specified by the locked contract, therefore not to be claimed:

- No `after_seq` forward-sync parameter (§4.3 gap); no server-sent history
  snapshots; no message *recall* beyond soft-delete semantics above.
- No push-notification provider protocol (APNs/FCM) — offline delivery is
  pull-on-next-connection only.
- No CRDT/OT collaborative editing, no read-receipt-per-recipient delivery
  matrix beyond the stored cursor, no delivery receipts per device.
- No existence-hiding semantics for 404-vs-403: the contract does not say
  non-members get 404 instead of 403. The API designer must pick and
  document one behaviour consistently; until then, implementers follow the
  plain reading (403 for known-but-forbidden, 404 for absent).
- Webhook *payload* formats beyond the event names in `core.Webhook.Events`
  (`message.created`, `file.uploaded`, … — `core.go:239`) are the backend
  owner's spec to publish; signing uses the per-webhook secret
  (`core.go:240`, never returned after creation).

## 8. Versioning posture

`/api/v1` + `/.well-known/ciphy → {server, version, federation:true}`
(`interface-contract.md:79`) is the whole versioning story in v1: additive
fields are safe (clients ignore unknowns, §3 rule 3), removing/renaming a
locked field or route is an ADR. There is no v2-negotiation, no content-type
versioning, and no capability negotiation handshake — do not invent one.
