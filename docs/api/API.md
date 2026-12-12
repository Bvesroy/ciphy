# Ciphy HTTP API

Binding authority: `docs/architecture/interface-contract.md` (HTTP API contract,
lines 60–81) and `internal/core/core.go` (domain types, errors, `HTTPStatus`).
This document is the human-readable companion: auth flow, per-endpoint
`curl` examples, error/pagination/idempotency semantics, WebSocket events,
federation signing, and the file-chunk walkthrough.

**Canonical machine-readable spec:** [`specs/openapi.yaml`](../../specs/openapi.yaml)
(owned by the tool-schema agent). This file deliberately does not duplicate
full JSON Schemas — if a field shape here disagrees with `openapi.yaml` +
`internal/core/core.go`, `core.go` wins and both docs need an ADR-level fix.

> Status legend used below: **LOCKED** = stated in the interface contract or
> `core.go`. **UNSPECIFIED** = not fixed by either source; do not rely on a
> guessed value. **NOTE (drift)** = contract text and on-disk `core.go`
> disagree; flagged, not silently reconciled.

## 1. Conventions

| Topic | Rule |
|---|---|
| Base URL | `/api/v1` (LOCKED). Examples use `$BASE=https://ciphy.example.com/api/v1`. |
| Absolute paths outside `/api/v1` | `GET /.well-known/ciphy`, `POST /federation/v1/messages`, `GET /federation/v1/health`, `GET /healthz`, `GET /readyz`, `GET /ws`, `POST /hooks/{token}`, `POST /hooks/token` are written without the prefix in the contract (lines 77–81) — treat them as absolute. **UNSPECIFIED:** whether a given deployment also mounts them under `/api/v1`; clients must use the absolute form. |
| Format | JSON request/response bodies unless stated (file chunks are raw bytes). |
| Auth | `Authorization: Bearer <token>` on every endpoint except register, login, and health (LOCKED). WS also accepts `?token=` (see §7). |
| Errors | `{"error":"..."}` with HTTP status from `core.HTTPStatus` (see §4). |
| IDs | Opaque 32-char lowercase hex strings (128-bit random, `core.go:15-32`): `id`, `user_id`, `conversation_id`, `message_id`/`file_id`, `device_id`. |
| Timestamps | RFC 3339 JSON strings (`time.Time` in `core.go`), e.g. `2026-12-12T10:00:00Z`. |
| Passwords / tokens | Passwords: Argon2id hash server-side only, never returned (`core.go:75`, `json:"-"`). Tokens: 32-byte random bearer tokens; server stores only SHA-256 hashes (contract line 56). |
| E2EE vs TLS | TLS (when deployed) is transport security, **not** E2EE (contract line 57). For E2EE conversations the server stores only ciphertext; `Message.Body` is base64 ciphertext and `Message.WrappedKeys[deviceID]` carries the wrapped per-message key (`core.go:156-159`). Never conflate the two in client UI copy. |

## 2. Auth flow

```text
1. Client generates device keys locally (X25519 + Ed25519, cryptoeng.GenerateDeviceKeys).
   Private keys stay in the local vault (0600), NEVER sent to the server.
2. POST /auth/register  {username, display_name, password, device_name,
                         x25519_public_key, ed25519_public_key}
   → 200 {token, user, device}          (keys are base64 raw 32-byte, core.go:94)
3. Client stores token + device keys locally ($CIPHY_HOME, 0600).
4. Every later call:  Authorization: Bearer <token>
5. POST /auth/logout  → token invalidated server-side.
   Re-login (step 6) issues a fresh token.
6. POST /auth/login {username, password, device_name, x25519_public_key,
                     ed25519_public_key} → {token, user, device}
   (login also (re)registers the calling device's public keys)
7. Additional devices: POST /devices (Bearer) registers another device;
   DELETE /devices/{id} revokes one. Revoked devices must stop being used
   as wrap recipients (client responsibility; server marks RevokedAt, core.go:102).
```

Example — register, then call `/me`:

```bash
BASE=https://ciphy.example.com/api/v1

curl -s -X POST "$BASE/auth/register" \
  -H 'Content-Type: application/json' \
  -d '{"username":"alice","display_name":"Alice","password":"<secret>",
       "device_name":"alice-laptop",
       "x25519_public_key":"<base64 32-byte X25519 pubkey>",
       "ed25519_public_key":"<base64 32-byte Ed25519 pubkey>"}'
# → {"token":"<32-byte random, base64/hex per server>","user":{...},"device":{...}}

TOKEN='<token from above>'
curl -s "$BASE/me" -H "Authorization: Bearer $TOKEN"
# → user object (password_hash is json:"-", never serialized — core.go:75)

curl -s -X POST "$BASE/auth/logout" -H "Authorization: Bearer $TOKEN"   # → 200, token dead
curl -s -X POST "$BASE/auth/login" -H 'Content-Type: application/json' \
  -d '{"username":"alice","password":"<secret>","device_name":"alice-laptop",
       "x25519_public_key":"<...>","ed25519_public_key":"<...>"}'        # → new {token,user,device}
curl -s "$BASE/me" -H 'Authorization: Bearer <bad-token>'               # → 401 {"error":"unauthorized"}
```

Notes:

- `username` is normalized lowercase/trimmed server-side (`core.go:255-256`);
  it is unique per server.
- Wrong password and unknown user both surface as `401` (`ErrUnauthorized`,
  §4) — clients must not branch on any finer distinction (none is specified).
- There is no refresh-token or expiry field in the contract
  (**UNSPECIFIED**: token lifetime). Treat `401` as "log in again".
- **NOTE (drift):** the contract (line 77) says `GET /me` exposes a per-user
  `hook_token`; the on-disk `core.User` struct (`core.go:70-78`) has no such
  field. Until reconciled, obtain the inbound-hook token via
  `POST /hooks/token` (§3.12), which the contract defines as the raw-once
  exposure point.

## 3. Endpoints (per-endpoint examples)

Role vocabulary (LOCKED): conversation roles `owner` (rank 4) > `admin` (3)
> `moderator` (2) > `member` (1) (`core.go:44-66`); account role is
`user | admin` (`core.go:74`). Conversation kinds (LOCKED, `core.go:35-42`):
`dm`, `group`, `community`, `channel`, `room_public`, `room_private`.

Conventions for the snippets: `$TOKEN` is a valid bearer token, IDs are the
hex placeholders shown. Response bodies are abbreviated to the locked fields;
see `specs/openapi.yaml` for full schemas.

### 3.1 Auth & identity

```bash
# POST /auth/register                      → 200 {token,user,device}   (see §2)
# POST /auth/login                         → 200 {token,user,device}   (see §2)
curl -s -X POST "$BASE/auth/logout" -H "Authorization: Bearer $TOKEN"   # → 200

curl -s "$BASE/me" -H "Authorization: Bearer $TOKEN"
# → {"id":"<uid>","username":"alice","display_name":"Alice","role":"user","created_at":"..."}

curl -s "$BASE/users/<uid>" -H "Authorization: Bearer $TOKEN"
# → public profile + that user's device public keys (needed to wrap E2EE keys)

curl -s "$BASE/users/search?q=ali" -H "Authorization: Bearer $TOKEN"
# → [PublicUser, ...]  (id, username, display_name, role — core.go:80-86)
```

### 3.2 Devices

```bash
curl -s "$BASE/devices" -H "Authorization: Bearer $TOKEN"
# → [Device, ...]  (id, user_id, name, x25519_public_key, ed25519_public_key, revoked_at?)

curl -s -X POST "$BASE/devices" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"device_name":"alice-phone","x25519_public_key":"<...>","ed25519_public_key":"<...>"}'
# → 200 Device (the newly registered additional device)

curl -s -X DELETE "$BASE/devices/<device_id>" -H "Authorization: Bearer $TOKEN"  # revoke → 200
```

### 3.3 Conversations, members, invites

```bash
curl -s -X POST "$BASE/conversations" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"kind":"group","name":"Release crew","member_user_ids":["<uid2>","<uid3>"],
       "e2ee":true,"public":false}'
# → 200 Conversation {id,kind,name,owner_id,members[],public,e2ee,created_at,updated_at}

curl -s "$BASE/conversations" -H "Authorization: Bearer $TOKEN"          # → [Conversation, ...] (mine)
curl -s "$BASE/conversations/<conv_id>" -H "Authorization: Bearer $TOKEN" # → Conversation (404 if not member)

curl -s -X PATCH "$BASE/conversations/<conv_id>" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"name":"Release crew (2026)"}'  # → updated Conversation

curl -s -X POST "$BASE/conversations/<conv_id>/members" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user_id":"<uid4>","role":"member"}'   # → 200

curl -s -X DELETE "$BASE/conversations/<conv_id>/members/<uid4>" -H "Authorization: Bearer $TOKEN"

curl -s -X POST "$BASE/conversations/<conv_id>/ban" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user_id":"<uid4>","banned":true}'     # banned:false lifts it

curl -s -X POST "$BASE/conversations/dm" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user_id":"<uid2>"}'
# → find-or-create DM with that user (same call twice → same Conversation, no duplicate DM)

curl -s -X POST "$BASE/conversations/<conv_id>/invites" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"max_uses":5,"expires_in_hours":48}'
# → 200 Invite {code,conversation_id,created_by,max_uses,uses,expires_at?,created_at}  (core.go:196-204; max_uses 0 = unlimited)

curl -s -X POST "$BASE/invites/<code>/join" -H "Authorization: Bearer $TOKEN"
# → 200 Conversation; 410 {"error":"expired or exhausted"} when expired/uses exhausted (ErrExpired → 410)
```

### 3.4 Messages

```bash
# Send (idempotent — see §5). Plaintext example:
curl -s -X POST "$BASE/conversations/<conv_id>/messages" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"client_msg_id":"<uuid-or-random>","body":"hello crew","kind":"text"}'
# → 200 Message {id,conversation_id,sender_id,client_msg_id,seq,kind,body,created_at,...}

# E2EE example (conversation created with e2ee:true): body is base64 AES-256-GCM
# ciphertext (nonce prepended); wrapped_keys maps each recipient deviceID → base64 wrapped key.
curl -s -X POST "$BASE/conversations/<conv_id>/messages" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"client_msg_id":"<uuid>","body":"<base64 ciphertext>","kind":"text",
       "encrypted":true,"wrapped_keys":{"<device_id>":"<base64 wrapped key>"},
       "reply_to":"<message_id>","file_ids":["<file_id>"]}'
```

| Field | Meaning (LOCKED) |
|---|---|
| `client_msg_id` | Client-generated idempotency key; `(sender_id, client_msg_id)` unique per conversation (`core.go:147-149`). |
| `kind` | `text` \| `file` \| `system` (`core.go:155`). |
| `encrypted` / `wrapped_keys` | E2EE ciphertext flag + per-device wrapped keys (contract lines 48–52). |
| `reply_to`, `forwarded_from` | `MessageID`s to thread/forward (`core.go:160-161`). |
| `file_ids[]` | Attach completed files (`core.go:162`). |
| `scheduled_for` | RFC 3339 future time to deliver later (`core.go:166`). **UNSPECIFIED:** exact scheduling tick semantics. |
| `mentions[]`, `reactions{}` | Server-extracted usernames; emoji→`[user_id]` map (`core.go:163-164`). Do not send them as authority on create. |

```bash
curl -s "$BASE/conversations/<conv_id>/messages?before_seq=101&limit=50" -H "Authorization: Bearer $TOKEN"
# → page of Messages with seq < 101 (see §6 for paging semantics)

curl -s "$BASE/conversations/<conv_id>/messages/search?q=release" -H "Authorization: Bearer $TOKEN"
# → matching Messages. NOTE: for E2EE conversations search is local-client-only
#   (server holds only ciphertext, contract line 53) — expect empty/none server-side.

curl -s -X PATCH "$BASE/messages/<msg_id>" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"body":"edited text"}'        # sender only → 403 otherwise

curl -s -X DELETE "$BASE/messages/<msg_id>" -H "Authorization: Bearer $TOKEN"
# → soft-delete (sender, or moderator+ removing others' messages)

curl -s -X POST "$BASE/messages/<msg_id>/pin" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"pinned":true}'

curl -s -X POST "$BASE/messages/<msg_id>/reactions" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"emoji":"🚀"}'
curl -s -X DELETE "$BASE/messages/<msg_id>/reactions?emoji=%F0%9F%9A%80" -H "Authorization: Bearer $TOKEN"

curl -s -X POST "$BASE/conversations/<conv_id>/read" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"seq":101}'   # mark read up to seq (per-conversation, contract line 72)
```

### 3.5 Saved & bookmarks

```bash
curl -s -X POST   "$BASE/messages/<msg_id>/save"     -H "Authorization: Bearer $TOKEN"
curl -s -X DELETE "$BASE/messages/<msg_id>/save"     -H "Authorization: Bearer $TOKEN"
curl -s "$BASE/saved"                               -H "Authorization: Bearer $TOKEN"   # → my saved messages

curl -s -X POST "$BASE/messages/<msg_id>/bookmark"  -H "Authorization: Bearer $TOKEN"
curl -s "$BASE/bookmarks"                           -H "Authorization: Bearer $TOKEN"   # → my bookmarked messages
```

### 3.6 Blocks & reports

```bash
curl -s -X POST   "$BASE/blocks" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"user_id":"<uid9>"}'                 # → 403-class ErrBlocked paths use 403 (§4)
curl -s -X DELETE "$BASE/blocks/<uid9>" -H "Authorization: Bearer $TOKEN"
curl -s "$BASE/blocks" -H "Authorization: Bearer $TOKEN"                        # → users I blocked

curl -s -X POST "$BASE/reports" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"target_type":"message","target_id":"<msg_id>","reason":"spam"}'
# target_type ∈ user|message|conversation (core.go:220); → 200 Report {status:"open",...}
```

### 3.7 Files (summary — full protocol in §9)

```bash
curl -s -X POST "$BASE/files/init" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"name":"report.pdf","size":<stored_bytes>,"original_size":<plain_bytes>,
       "sha256":"<hex of stored stream>","mime":"application/pdf",
       "conversation_id":"<conv_id>","encrypted":true,"expires_in_hours":0}'
# → {"file":{...FileMeta},"chunk_size":<bytes>,"received_chunks":[...]}   (see §9)

curl -s -X PUT "$BASE/files/<file_id>/chunks/0" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/octet-stream' --data-binary @chunk0.bin    # Content-Length ≤ chunk_size

curl -s -X POST "$BASE/files/<file_id>/complete" -H "Authorization: Bearer $TOKEN"
# → 200 FileMeta{complete:true}; 400 if sha256/chunk-count verification fails

curl -s "$BASE/files/<file_id>/chunks/0" -H "Authorization: Bearer $TOKEN" -o chunk0.bin  # raw bytes
curl -s "$BASE/files" -H "Authorization: Bearer $TOKEN"                                  # → [FileMeta,...]
curl -s "$BASE/files/<file_id>/download" -H "Authorization: Bearer $TOKEN" -o report.pdf # stream; owner or conversation member only
curl -s "$BASE/files/<file_id>/preview" -H "Authorization: Bearer $TOKEN"                # text files, bounded 64 KiB
curl -s -X DELETE "$BASE/files/<file_id>" -H "Authorization: Bearer $TOKEN"
```

### 3.8 Presence

```bash
curl -s -X PUT "$BASE/presence" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"away"}'    # online|away|dnd|offline (core.go:230)
curl -s "$BASE/presence/<uid>" -H "Authorization: Bearer $TOKEN"
# → {"user_id":"<uid>","status":"away","last_seen":"..."}  (stored last-known, core.go:227-232)
```

Typing indicators are **not** this endpoint — they go over WS (§7).

### 3.9 Webhooks (outbound) & inbound hook

```bash
curl -s -X POST "$BASE/webhooks" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"url":"https://hooks.example.com/ciphy","events":["message.created","file.uploaded"],"secret":"<optional-hmac-secret>"}'
# → 200 Webhook {id,owner_id,url,events,active,created_at}; secret is NEVER returned after creation (core.go:240)

curl -s "$BASE/webhooks" -H "Authorization: Bearer $TOKEN"                  # → [Webhook,...] (no secret field)
curl -s -X DELETE "$BASE/webhooks/<webhook_id>" -H "Authorization: Bearer $TOKEN"

# Inbound hook token (raw value shown ONCE — server stores only its hash):
curl -s -X POST "$BASE/hooks/token" -H "Authorization: Bearer $TOKEN"
# → {"token":"<raw per-user hook token>"}   (store it; you cannot read it back)

# Anyone holding the token posts into a conversation the token owner belongs to:
curl -s -X POST "https://ciphy.example.com/hooks/<hook_token>" \
  -H 'Content-Type: application/json' \
  -d '{"text":"deploy finished","conversation_id":"<conv_id>","source":"ci"}'
# → system message in that conversation (contract line 77); bad token → 401/403
```

### 3.10 Admin (account role `admin`, or conversation OWNER-rank paths)

```bash
curl -s "$BASE/admin/audit?limit=100" -H "Authorization: Bearer $TOKEN"  # → [AuditEvent,...] append-only (core.go:207-214)
curl -s "$BASE/admin/reports" -H "Authorization: Bearer $TOKEN"          # → [Report,...]
curl -s -X POST "$BASE/admin/reports/<report_id>/resolve" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"status":"resolved"}'        # resolved|dismissed (core.go:223)
curl -s -X POST "$BASE/admin/users/<uid>/disable" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -d '{"disabled":true}'            # sets DisabledAt (core.go:77)
```
Non-admin callers get `403` (`ErrForbidden`).

### 3.11 Federation (server-to-server)

```bash
curl -s "https://ciphy.example.com/.well-known/ciphy"
# → {"server":"<name-or-url>","version":"<version>","federation":true}   (no auth)

curl -s "https://ciphy.example.com/federation/v1/health"                # → health object (no auth)

# POST /federation/v1/messages — HMAC-SHA256 signed; full walkthrough in §8.
# secret = target server's CIPHY_FEDERATION_SECRET (shared env secret).
```

### 3.12 Health

```bash
curl -s "https://ciphy.example.com/healthz"   # → {"status":"ok","version":"<version>"}  (no auth)
curl -s "https://ciphy.example.com/readyz"    # → readiness object (no auth)
```

## 4. Error mapping — `core.HTTPStatus`

Every domain error is returned as `{"error":"<message>"}` with the status
from `core.HTTPStatus` (`core.go:258-293`, LOCKED). Branch on the **status
code**, not the message text (text is human-readable and may change).

| Domain error (`core.go`) | HTTP | Client meaning / typical trigger |
|---|---|---|
| `ErrValidation` | **400** | Malformed JSON, missing/invalid field, bad chunk size, file `complete` hash mismatch. Fix the request; do not retry unchanged. |
| `ErrUnauthorized` | **401** | Missing/expired/revoked bearer token, bad login, bad inbound hook token. Re-login (§2). |
| `ErrForbidden` | **403** | Authenticated but not allowed: non-member, non-sender edit, non-moderator delete/ban, non-admin `/admin/*`, federation post for a conversation the named user is not a member of. |
| `ErrBlocked` | **403** | Block relationship forbids the action (blocks are enforced server-side; contact before assuming delivery). |
| `ErrNotFound` | **404** | Unknown ID, or resource invisible to caller (e.g. conversation you are not a member of). Treat 404 and "no access" conversations identically. |
| `ErrExpired` | **410** | Invite expired/exhausted (`max_uses` reached or `expires_at` passed); likewise any expired-token-class resource. Ask for a fresh invite. |
| `ErrConflict` | **409** | Uniqueness/state conflict (e.g. username taken at register). |
| `ErrUnsupported` | **501** | Feature/transport unavailable on this server/build (e.g. experimental transports, §10). Show an honest "unsupported" state — never fake success. |
| `ErrRateLimited` | **429** | Rate limit hit (§11). Back off with jitter; do not hammer. |
| *(default)* | **500** | Unexpected server error. Safe to retry idempotent calls (§5) after backoff. |

Worked examples:

```bash
curl -i "$BASE/conversations/nope/messages" -H "Authorization: Bearer $TOKEN"
# HTTP/1.1 404 ...  {"error":"not found"}

curl -i -X POST "$BASE/invites/<exhausted-code>/join" -H "Authorization: Bearer $TOKEN"
# HTTP/1.1 410 ...  {"error":"expired or exhausted"}
```

## 5. Idempotency & delivery guarantees

Delivery claim (**LOCKED**, contract lines 118–121): *at-least-once transport
+ `(sender, client_msg_id)` idempotent store = effectively-once insertion;
ordering by per-conversation `Seq`; offline recipients receive messages on
next sync. **No exactly-once network claim.***

Rules for clients:

1. **Always set `client_msg_id`** on `POST /conversations/{id}/messages` —
   a fresh random ID per *intent* (per logical message), reused verbatim on
   every retry of that same send. `(sender_id, client_msg_id)` is unique per
   conversation (`core.go:147-149`).
2. On timeout/5xx/429, **retry the identical body** (same `client_msg_id`).
   The server returns the already-stored message instead of inserting a
   duplicate. A *new* `client_msg_id` = a *new* message.
3. File chunks are naturally resumable/idempotent: `PUT .../chunks/{n}` with
   the same `n` and bytes writes the same chunk; `received_chunks` (§9) tells
   you which `n` are still missing after a crash.
4. Find-or-create DM (`POST /conversations/dm`) is idempotent by construction:
   repeat calls return the same DM.
5. There is **no** generic `Idempotency-Key` header in the contract — message
   idempotency is the `client_msg_id` body field only. Do not invent the header.

## 6. Pagination — `before_seq`

Message history is ordered by the server-assigned, per-conversation,
monotonically increasing `Seq` (`core.go:145-146`). History is paged
backwards with a seq cursor (LOCKED param names, contract line 71):

```bash
# Latest page (omit before_seq):
curl -s "$BASE/conversations/<conv_id>/messages?limit=50" -H "Authorization: Bearer $TOKEN"

# Next older page: pass the smallest seq you already have as before_seq.
curl -s "$BASE/conversations/<conv_id>/messages?before_seq=<oldest_seq_seen>&limit=50" \
  -H "Authorization: Bearer $TOKEN"
```

Semantics:

- `before_seq` is **exclusive**: returns messages with `seq < before_seq`.
- Walk backwards until a page returns fewer than `limit` items (or empty) —
  that is the start of history. There is no `next_cursor`/`offset` in the
  contract; `seq` is the only cursor.
- Ordering within a page and the default/max `limit` when omitted are
  **UNSPECIFIED** by the contract — always send `limit`, and sort client-side
  by `seq` rather than trusting array order.
- Offline catch-up uses the same mechanism in reverse (poll/`GET` with the
  newest page, or WS replay, contract line 120) — merge by `seq`, dedupe by
  message `id`/`client_msg_id` (§5).
- The `?limit=` param is also locked for `GET /admin/audit?limit=`
  (contract line 78). Other list endpoints (`/conversations`, `/files`,
  `/saved`, `/bookmarks`, `/blocks`, `/webhooks`, `/devices`) have **no
  locked pagination params** — treat them as full lists until
  `specs/openapi.yaml` says otherwise; do not send `before_seq` to them.

## 7. WebSocket — `GET /ws`

Connect (Bearer header preferred; `?token=` accepted LOCKED, contract line 81):

```bash
# curl cannot hold a WS open usefully; shown for shape only:
curl -i "https://ciphy.example.com/ws" -H "Authorization: Bearer $TOKEN" -H "Connection: Upgrade" -H "Upgrade: websocket"
# equivalent: wss://ciphy.example.com/ws?token=<TOKEN>
```

Envelope (`core.Event`, `core.go:245-253`):

```json
{"type":"message.created","conversation_id":"<conv_id>",
 "message":{ "...Message..." },"user_id":"<uid>",
 "data":{ }, "timestamp":"2026-12-12T10:00:00Z"}
```

Event types:

| Direction | `type` | Payload | Notes |
|---|---|---|---|
| server → client | `message.created` | `message` = full `Message` | Also the source of outbound-webhook `message.created` events (§3.9). |
| server → client | `message.updated` | `message` (edit/pin/reaction-driven change) | Re-render by message `id`. |
| server → client | `typing` | `conversation_id`, `user_id` | Ephemeral; never persist as history. |
| server → client | `presence` | `user_id`, `data.status` (`online\|away\|dnd\|offline`) | Mirrors `GET /presence/{user_id}` last-known state. |
| server → client | `pong` | — | Reply to client `ping`. |
| server → client | *(other `…` types, core.go:247)* | `data` free-form | Contract writes the type list as open-ended (`message.created, message.updated, typing, presence, ping, pong...`). Clients must **ignore unknown types**, not disconnect. |
| client → server | `typing` | `{"type":"typing","conversation_id":"<conv_id>"}` | Send while composing; throttle client-side (UNSPECIFIED). |
| client → server | `presence` | `{"type":"presence","data":{"status":"away"}}` | Equivalent to `PUT /presence`. |
| client → server | `ping` | `{"type":"ping"}` | Keepalive; expect `pong`. |

Reconnect guidance: on socket drop, reconnect and catch up via
`GET .../messages?before_seq=` / latest-page poll (§6) — WS replay is
best-effort, history is authoritative. Invalid token on upgrade → `401`
(§4). There is no locked channel-subscribe message (**UNSPECIFIED**: assume
the server streams events for your conversations by default).

## 8. Federation signing example

Discovery + inbound messages (LOCKED, contract line 79). Both peers share a
secret configured as env `CIPHY_FEDERATION_SECRET` on the **target** server.
The signature is `hex(HMAC-SHA256(secret, raw_request_body))` sent in
`X-Ciphy-Signature`. **Sign the exact bytes you send** — re-serializing JSON
after signing (key order/whitespace) will break verification.

```bash
# 1) Discover the target server:
curl -s "https://peer.example.com/.well-known/ciphy"
# → {"server":"peer.example.com","version":"1.0.0","federation":true}

# 2) Build the raw body ONCE, sign those exact bytes:
BODY='{"to_conversation_id":"<conv_id>","sender_id":"<uid>","sender_server":"ciphy.example.com","body":"hello from federation","kind":"text","client_msg_id":"<uuid>"}'
# NOTE: inner field names beyond to_conversation_id are the federation
# payload convention (UNSPECIFIED in detail by the contract beyond the
# stored-message rule below) — match specs/openapi.yaml / the peer server.

SIG=$(printf '%s' "$BODY" | openssl dgst -sha256 -hmac "$CIPHY_FEDERATION_SECRET" -hex | sed 's/^.*= //')

# 3) POST it:
curl -s -X POST "https://peer.example.com/federation/v1/messages" \
  -H 'Content-Type: application/json' \
  -H "X-Ciphy-Signature: $SIG" \
  --data-raw "$BODY"
# → 200: stored into the DM/group named by to_conversation_id IF the named
#   user is a member there; otherwise 403 {"error":"forbidden"}.
# → 401/403 on bad/missing signature; 400 on malformed body.
```

Rules: secret never appears in the request (only the hex HMAC); compare in
constant time server-side (server's job); a 403 means "not a member there",
not "bad signature" — retrying with the same signature won't help. Federation
v1 is deliberately minimal (ADR-0002): no multi-server identity beyond this
shared-secret endpoint — full identity is PLANNED, do not claim more.

## 9. File chunk protocol walkthrough

Transfer is chunked; integrity is SHA-256 over the **stored** (possibly
encrypted) byte stream (`core.go:172-174`). The server returns `chunk_size`
at init — **use that value**, do not hardcode one (the 64 KiB figure in the
crypto contract, line 54, is the *encryption* streaming chunk, which is not
necessarily the transfer chunk size). `size` = stored bytes;
`original_size` = plaintext bytes (differ when `encrypted:true`).

```bash
BASE=https://ciphy.example.com/api/v1; TOKEN='<token>'

# ── 1. Init (30-byte example file → pretend chunk_size comes back 16) ──
printf '0123456789ABCDEFGHIJ0123456789' > demo.bin          # 30 bytes
SHA=$(shasum -a 256 demo.bin | awk '{print $1}')

curl -s -X POST "$BASE/files/init" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"name\":\"demo.bin\",\"size\":30,\"original_size\":30,\"sha256\":\"$SHA\",
       \"mime\":\"application/octet-stream\",\"conversation_id\":\"<conv_id>\",
       \"encrypted\":false,\"expires_in_hours\":0}"
# → {"file":{"id":"<file_id>","owner_id":"<me>","name":"demo.bin","size":30,
#     "sha256":"<...>","chunk_size":16,"chunks":2,"received_chunks":[],
#     "complete":false,...},"chunk_size":16,"received_chunks":[]}
#    (expires_in_hours:0/absent = no expiry — UNSPECIFIED default; see FileMeta.ExpiresAt, core.go:190)

FILE=<file_id>; CS=16
# ── 2. Upload chunks 0..n-1 (raw bytes, Content-Length ≤ chunk_size) ──
dd if=demo.bin bs=$CS skip=0 count=1 2>/dev/null | \
  curl -s -X PUT "$BASE/files/$FILE/chunks/0" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/octet-stream' --data-binary @-
dd if=demo.bin bs=$CS skip=1 count=1 2>/dev/null | \
  curl -s -X PUT "$BASE/files/$FILE/chunks/1" -H "Authorization: Bearer $TOKEN" \
    -H 'Content-Type: application/octet-stream' --data-binary @-
# (last chunk may be short: chunk 1 here is 14 bytes)

# ── 3. Resume after a crash: re-check received_chunks, send only the gaps ──
curl -s "$BASE/files" -H "Authorization: Bearer $TOKEN"
# → FileMeta.received_chunks lists chunk numbers present (core.go:186) — PUT the missing ones only.

# ── 4. Complete — server verifies sha256 + chunk count ──
curl -s -X POST "$BASE/files/$FILE/complete" -H "Authorization: Bearer $TOKEN"
# → 200 {"id":"<file_id>",...,"complete":true,...}
# → 400 {"error":"..."} if bytes/hash/count disagree — fix chunks, do NOT re-init.

# ── 5. Attach to a message, download, preview ──
curl -s -X POST "$BASE/conversations/<conv_id>/messages" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d "{\"client_msg_id\":\"<uuid>\",\"body\":\"demo attached\",\"kind\":\"file\",\"file_ids\":[\"$FILE\"]}"

curl -s "$BASE/files/$FILE/download" -H "Authorization: Bearer $TOKEN" -o demo.bin
# permission = owner OR conversation member; others → 403/404 (§4). Streamed response.

curl -s "$BASE/files/$FILE/preview" -H "Authorization: Bearer $TOKEN"
# text files only, bounded to 64 KiB of content (contract line 75)

curl -s -X DELETE "$BASE/files/$FILE" -H "Authorization: Bearer $TOKEN"
```

Download-side chunking mirrors upload: `GET /files/{id}/chunks/{n}` returns
raw chunk bytes (use it if you need resumable/ranged retrieval instead of the
streaming `/download`).

## 10. Experimental transports (honest-unsupported rule)

The HTTP API above is transport-agnostic, but clients may reach the server
via `transport.Transport` implementations. **Experimental/unsupported —
capability-gated, honestly unsupported where unavailable** (contract
lines 92–94): `quic`, `bluetooth`, `bluetooth-le`, `wifi-direct`, `vpn`.
(Production: `https`, `websocket`, `lan`, `ssh`, `tor`, `relay`, `offline`.)
There is no HTTP endpoint change for these; the symptom is at connect time:
expect `ErrUnsupported` → **501** (§4) or a local honest error from
`ciphy connections`/`doctor` (see `cli-reference.md`). Never present an
experimental transport as connected when it is not. VPN note: it's
detection of a tun/tap interface + direct endpoint, with honest fallback —
not a tunnel guarantee.

## 11. Rate limits (note)

`ErrRateLimited` → **429** exists in the locked error map (`core.go:265,284-285`).
**No numeric limits (requests/window, per-IP vs per-user, auth-endpoint
lockouts) are fixed by the contract or `core.go` — they are UNSPECIFIED
here and must come from `specs/openapi.yaml`/server config, not be invented.**
Client obligations regardless of the numbers:

- On `429`: back off with exponential delay + full jitter, honour a
  `Retry-After` header *if* the server sends one (its presence is not
  guaranteed by the contract).
- Idempotent calls (§5: same `client_msg_id`, same chunk `PUT`s, DM
  find-or-create) are safe to retry after backoff; non-idempotent creates
  (register, conversation create) must check state (e.g. `GET /me`,
  `GET /conversations`) before blind retry.
- Typing WS events and presence flips are the easiest self-inflicted 429s —
  throttle them client-side.

## 12. Coverage checklist

Endpoints documented above: auth (register/login/logout/me), users
(get/search), devices (list/add/revoke), conversations (create/list/get/
patch, members add/remove, ban, DM find-or-create, invites create/join),
messages (send/list/search, edit, soft-delete, pin, reactions add/remove,
read marker), saved/bookmarks (save/unsave/list, bookmark/list), blocks +
reports, files (init/chunk PUT/complete/chunk GET/list/download/preview/
delete), presence (PUT/GET), webhooks (CRUD) + inbound hooks
(`POST /hooks/token`, `POST /hooks/{token}`), admin (audit/reports/resolve/
disable), federation (well-known, messages POST, health), health
(`/healthz`, `/readyz`), WS (`GET /ws` + all locked event types) — i.e.
every route in contract lines 65–81. Open items for the tool-schema agent /
coordinator: `specs/openapi.yaml` field-level schemas; `hook_token` drift
(§2); limit defaults (§6, §11); federation inner payload field names (§8).
