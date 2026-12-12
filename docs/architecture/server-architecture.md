# Ciphy Server Architecture

Status: bound by `interface-contract.md` and ADR-0001/0002/0004. The server
packages (`internal/server/*`, `cmd/ciphy-server`) were assigned to the
backend-specialist (hub to async-concurrency-specialist) and were **not on
disk** when this was written; the locked surface is the `store.Store`
interface (`internal/store/store.go`), the domain types (`internal/core/core.go`),
and the HTTP route table (`interface-contract.md:60-81`). Everything below
either cites those locked artefacts or is marked normative-for-implementers /
PLANNED.

## 1. Role of the server

The server is the **single authoritative writer** for a Ciphy instance:
accounts, devices, tokens, conversation membership/roles/bans, message
sequence assignment, read cursors, file chunk assembly, presence last-known
state, webhooks, audit log, and federation ingress. Clients and transports
are untrusted projections: a client may reach the server via internet HTTPS,
LAN address, SSH tunnel, Tor SOCKS5, or relay flag — *"the server is
authoritative whether reached via LAN or internet; LAN transport just changes
endpoint"* (`interface-contract.md:86-87`, ADR-0004). Authorisation logic
therefore lives server-side only and is identical on every transport.

The Go server is an **additional self-hostable backend alongside** the
preserved Android/Firebase app (`app/`), not a replacement for it
(`docs/architecture/system-overview.md`, ADR-0001).

## 2. Component diagram

```mermaid
flowchart TB
  subgraph srv [cmd/ciphy-server — composition root]
    HTTP[HTTP handlers<br/>internal/server]
    HUB[WS hub<br/>fan-out to live connections]
    FED[federation ingress<br/>HMAC verify on raw body]
    SCHED[scheduler<br/>DueScheduled messages]
    HOOKS[outbound webhooks]
  end
  subgraph authz [Authoritative checks — server only]
    AUTHN[Bearer → SHA-256 hash → token row<br/>revoked? expired? device revoked?]
    AUTHZ[membership + RoleRank + banned<br/>core.go:52-66,139-143]
  end
  subgraph store [internal/store — persistence boundary]
    SI{{Store interface<br/>store.go:19-104 LOCKED}}
    SQLITE[(SQLite impl<br/>schema.go + migrations.go<br/>PLANNED — database-expert /<br/>migration-specialist)]
    MEM[(in-memory impl<br/>tests/dev only)]
    FILES[(file chunk storage<br/>abstraction behind FileMeta)]
  end
  subgraph ext [External]
    CLIENTS[Go clients via any transport]
    PEER[Federation peer servers]
    HOOKTGT[Webhook receivers]
  end

  CLIENTS -->|REST /api/v1 + WS /ws| HTTP
  CLIENTS <-->|core.Event frames| HUB
  PEER -->|POST /federation/v1/messages| FED
  HTTP --> AUTHN --> AUTHZ
  AUTHZ --> SI
  HUB --> SI
  FED --> AUTHZ
  SCHED --> SI
  SI --> SQLITE & MEM
  HTTP --> FILES
  HOOKS -->|signed POSTs| HOOKTGT
  SI -.->|message.created etc events| HOOKS
  classDef planned fill:#fff3cd,stroke:#999,stroke-dasharray:5 5
  class SQLITE planned
```

## 3. Dependency rules (normative)

| # | Rule | Evidence |
|---|---|---|
| S1 | Server code depends on `store.Store` only — never on the SQLite or in-memory concrete type. Concrete selection happens in `cmd/ciphy-server`. | `store.go:1-4` ("The server depends only on this interface"). |
| S2 | `internal/store` depends on `core` + stdlib only (`store.go:11-16`). No store code imports server, transport, client, or TUI packages. | Locked imports. |
| S3 | Handlers map domain errors through `core.HTTPStatus` and emit `{"error":"..."}` — no handler invents its own status codes. | `interface-contract.md:63`; `core.go:271-293`. |
| S4 | Password verification material and token material never cross the wire back: `User.PasswordHash` is `json:"-"` (`core.go:68-76`), `Webhook.Secret` is `json:"-"` (`core.go:240`), tokens are stored as SHA-256 hashes only (`store.go:36`). | Locked types. |
| S5 | The WS hub depends on the store (membership lookup) but membership is re-checked at fan-out time, not cached trustingly at connect time — a user banned after connecting must stop receiving. | Normative; hub owner is async-concurrency-specialist. |
| S6 | Federation verification happens on the **raw request body before JSON parsing** (HMAC is over raw bytes, §6). | `interface-contract.md:79`. |
| S7 | Business/handler logic never imports TUI/CLI packages. The server binary has no presentation layer. | Same layering rule as client C2, mirrored. |

## 4. Request lifecycle (REST mutation)

```mermaid
sequenceDiagram
  participant C as Client
  participant H as HTTP handler
  participant A as Authn/Authz
  participant S as store.Store
  participant Hub as WS hub
  C->>H: POST /conversations/{id}/messages {client_msg_id,...}
  H->>A: token hash lookup, member? banned? role?
  alt not authorised
    A-->>C: 401/403 {"error":...} (core.HTTPStatus)
  else authorised
    H->>S: CreateMessage (assigns ID, Seq, CreatedAt; dedups)
    S-->>H: stored Message (or existing row on dedup hit)
    H-->>C: stored message JSON
    H->>Hub: broadcast core.Event{type:"message.created", message}
    Hub-->>C: WS frame to online members (offline: next sync)
  end
```

Key points: `CreateMessage` *"assigns ID if empty, Seq, CreatedAt; dedups"*
(`store.go:56`). The handler does not assign `Seq` itself. On a dedup hit the
handler returns the **existing** row and must not broadcast a second
`message.created` (protocol-design.md §4.2).

## 5. Subsystems

### 5.1 AuthN / accounts / devices
Register/login create/reuse the device row from the supplied public keys
(`interface-contract.md:65-66`); passwords are Argon2id-hashed server-side
(x/crypto/argon2), salted, hash only stored. Bearer tokens are 32 random
bytes; the server stores `SHA-256(token)` (`store.go:36-41`, database-design
§4). Logout/revoke-device/disable-user revoke tokens (`RevokeToken`,
`RevokeUserTokens`, `RevokeDeviceTokens`). `GET /me` exposes the per-user
hook token field (`hook_token`, raw only at creation via `POST /hooks/token`,
stored hashed — `interface-contract.md:77`). Rate limiting maps to
`ErrRateLimited` → 429 (`core.go:265,284-285`); the limiter algorithm itself
is the backend owner's choice and is **not** locked here.

### 5.2 Conversations & moderation
Kinds are `dm|group|community|channel|room_public|room_private`
(`core.go:35-42`); roles `owner>admin>moderator>member` via `RoleRank`
(`core.go:52-66`). `IsMember` excludes banned members (`core.go:139-143`) —
every handler must use that notion, not raw membership-row presence.
DMs are find-or-create (`POST /conversations/dm`, `FindDM` `store.go:53`).
Admin surface is role `admin`/owner-gated: audit list, report resolution,
user disable (`interface-contract.md:78`). Reports/blocks follow the locked
routes; block state is consulted before DM delivery (normative: a blocked
sender's message is rejected `ErrBlocked` → 403, `core.go:267,278`).

### 5.3 Messages, ordering, scheduling
Per-conversation monotonic `Seq` assigned by the store in the same
transaction as insertion (database-design.md §3). Edit is sender-only,
soft-delete is sender or moderator+ (`interface-contract.md:72`), pins and
reactions are store operations (`store.go:60-61`). Scheduled messages become
visible via `DueScheduled(now, limit)` (`store.go:63`) — the scheduler polls
and then broadcasts exactly like a fresh `message.created`; a scheduled
message has no client-visible existence before its `scheduled_for`.

### 5.4 Files
Chunked upload: init → `PUT /files/{id}/chunks/{n}` (raw bytes, bounded by
`chunk_size`) → complete verifies SHA-256 **and chunk count**
(`interface-contract.md:75`). `FileMeta.SHA256` is over the stored (possibly
encrypted) byte stream (`core.go:172-174`), so integrity is checkable without
decrypting. `ReceivedChunks` makes upload resumable. Download permission =
owner or conversation member; preview is text-only, bounded 64 KiB.

### 5.5 Presence, typing, webhooks, audit
Presence is *last-known stored* state (`online|away|dnd|offline`,
`core.go:227-232`), not a liveness guarantee — docs/UI must say "last seen".
Typing is WS-only and ephemeral (never stored, never replayed). Outbound
webhooks fire on events such as `message.created`/`file.uploaded`
(`core.go:234-243`); delivery failures must not fail the originating request
(fire-and-record). Audit is append-only (`store.go:94-95`); there is
deliberately no `UpdateAudit`/`DeleteAudit` in the locked interface.

### 5.6 Health/readiness
`GET /healthz` → `{status:"ok",version}`, no auth; `GET /readyz` present in
the contract (`interface-contract.md:80`). Readiness semantics (store opened?
migrations applied?) are the backend owner's to define — until then, do not
claim `/readyz` proves store readiness.

## 6. Federation ingress (summary — full limits in federation-design.md)

`POST /federation/v1/messages` authenticates the *peer server* by
HMAC-SHA256 over the raw body with the shared `CIPHY_FEDERATION_SECRET`
(`interface-contract.md:79`, ADR-0002). After signature verification the
message is stored only into a conversation the named user is a member of,
else 403. The HMAC proves server-to-server possession of the secret; it does
**not** authenticate an end user, prove non-repudiation, or provide replay
protection — v1 limits that must not be overstated.

## 7. Scaling posture (honest)

v1 is a **single-process, single-writer SQLite server**. Consequences that
must not be papered over:

- The WS hub is in-process: multiple server replicas cannot fan out to each
  other's clients. Horizontal scaling is **not claimed**.
- SQLite serialises writers; `Seq` assignment relies on that (see
  database-design.md). Write throughput ceiling is a known v1 limit, not a bug.
- Federation (ADR-0002) is the only inter-server path in v1, and it is
  deliberately minimal. Treat "federated deployment" as experimental beyond
  the single signed endpoint.

## 8. Open questions for the backend owner

1. `/readyz` readiness definition (§5.6).
2. Rate-limit algorithm and quotas (status mapping is locked; policy is not).
3. Webhook retry/dead-letter policy and at-rest protection of webhook secrets
   (server must sign outbound calls, so the secret's storage form needs an
   explicit decision — see database-design.md §3, `webhooks` row note).
4. Hook-token generation lifecycle (`interface-contract.md:77` leaves a
   "generate if absent?" question open — resolve it in the OpenAPI spec, then
   here by amendment).
