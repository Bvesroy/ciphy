# Ciphy Interface Contract (interface lock — binding for all swarm agents)

Date: 2026-12-12. Coordinator-written Stage-1 lock. **No agent may change these
signatures without an ADR.** Agents own only their assigned files (see task
prompts) and must NOT edit `go.mod`/`go.sum`, `internal/core/core.go`,
`internal/transport/transport.go`, or `internal/store/store.go`.

## Stack (ADR-0001)

Go 1.27 · Cobra (CLI) · Bubble Tea + Lip Gloss (TUI) · gorilla/websocket ·
modernc.org/sqlite (pure-Go SQLite, cross-compiles incl. Termux/Windows) ·
x/crypto (Argon2id) · stdlib crypto (X25519 via crypto/ecdh, Ed25519,
AES-256-GCM, HKDF, ChaCha20-Poly1305 via x/crypto). The existing Android app
(Kotlin/Compose/Firebase, package `com.example`) is **preserved untouched**;
Ciphy Go components live alongside it. QUIC/Bluetooth/WiFi-Direct are
experimental: capability-gated, honestly unsupported where unavailable.

## Packages & ownership

| Path | Owner (file-disjoint) |
|---|---|
| `internal/core/core.go` | orchestrator (locked) |
| `internal/transport/transport.go` | orchestrator (locked) |
| `internal/store/store.go` | orchestrator (locked) |
| `internal/store/sqlite_store.go`, `schema.go` | database-expert |
| `internal/store/migrations.go`, `memory_store.go` | migration-specialist |
| `internal/cryptoeng/*.go` | security-hardener |
| `internal/transport/{https,websocket,lan,ssh,tor,offline,experimental,registry,manager,capabilities}.go` | networking (backend-specialist prompts split by file) |
| `internal/server/*.go` + `cmd/ciphy-server/main.go` | backend-specialist (hub.go: async-concurrency-specialist) |
| `internal/client/*.go` | api-integrator |
| `internal/messaging/*.go` | algorithm-specialist |
| `internal/cli/*.go` + `cmd/ciphy/main.go` | frontend-specialist |
| `internal/tui/*.go` | frontend-specialist (single owner, both files) |
| `internal/quality/*.go` | evals-engineer |
| `internal/plugins/*.go` | agentic-workflow-architect |
| `internal/resilience/*.go` | error-recovery-specialist |
| `internal/observability/*.go` | observability-engineer |
| `internal/i18n/*.go`, `locales/` | localization-expert |
| `tests/e2e/*`, fuzz in pkg | test-engineer / fuzz-tester |
| `quality/`, scripts, Makefile, installers, workflows, docs | per-agent assigned paths |

## Crypto contract (ADR-0003)

- Device identity: X25519 encryption keypair + Ed25519 signing keypair,
  generated client-side (`cryptoeng.GenerateDeviceKeys`), private keys stored
  in the local vault (`0600`, never sent to server). Public keys registered at
  login/register.
- DM/group/file E2EE: per-message random 256-bit AES key; payload encrypted
  with AES-256-GCM (random nonce prepended, base64). Message key is wrapped
  to each recipient device's X25519 public key using HKDF-SHA256(ecdh-shared,
  info="ciphy-wrap-v1") → AES-GCM wrap. Output in `Message.WrappedKeys[deviceID]`.
  Server stores only ciphertext for E2EE conversations — it cannot read them.
  Search over E2EE messages happens locally on clients only.
- File encryption: same scheme streamed in 64 KiB chunks (`cryptoeng` file API).
- Passwords: Argon2id (x/crypto/argon2), salted, server-side hash only.
- Tokens: 32-byte random bearer tokens; server stores SHA-256 hashes.
- No custom crypto algorithms. TLS (when deployed) is transport security and
  is **not** E2EE; docs must never conflate them.

## HTTP API contract (binding routes; api-designer writes OpenAPI from this)

Base `/api/v1`, JSON, `Authorization: Bearer <token>` except register/login/health.
Errors: `{"error":"..."}` with status from `core.HTTPStatus`.

- `POST /auth/register {username,display_name,password,device_name,x25519_public_key,ed25519_public_key}` → `{token,user,device}`
- `POST /auth/login {username,password,device_name,x25519_public_key,ed25519_public_key}` → `{token,user,device}`
- `POST /auth/logout` · `GET /me` · `GET /users/{id}` (public + device pubkeys) · `GET /users/search?q=`
- `GET /devices` · `POST /devices` (register additional device) · `DELETE /devices/{id}` (revoke)
- `POST /conversations {kind,name,member_user_ids[],e2ee,public}` · `GET /conversations` · `GET /conversations/{id}` · `PATCH /conversations/{id} {name}` · `POST /conversations/{id}/members {user_id,role}` · `DELETE /conversations/{id}/members/{uid}` · `POST /conversations/{id}/ban {user_id,banned}` · `POST /conversations/dm {user_id}` (find-or-create DM)
- `POST /conversations/{id}/invites {max_uses,expires_in_hours}` · `POST /invites/{code}/join`
- `POST /conversations/{id}/messages {client_msg_id,body,kind,encrypted,wrapped_keys,reply_to,forwarded_from,file_ids[],scheduled_for}` (idempotent) · `GET /conversations/{id}/messages?before_seq=&limit=` · `GET /conversations/{id}/messages/search?q=` 
- `PATCH /messages/{id} {body}` (edit, sender only) · `DELETE /messages/{id}` (soft-delete, sender or moderator+) · `POST /messages/{id}/pin {pinned}` · `POST /messages/{id}/reactions {emoji}` · `DELETE /messages/{id}/reactions?emoji=` · `POST /messages/{id}/read` is per-conversation: `POST /conversations/{id}/read {seq}`
- `POST /messages/{id}/save` · `DELETE /messages/{id}/save` · `GET /saved` · `POST /messages/{id}/bookmark` · `GET /bookmarks`
- `POST /blocks {user_id}` · `DELETE /blocks/{user_id}` · `GET /blocks` · `POST /reports {target_type,target_id,reason}`
- Files: `POST /files/init {name,size,original_size,sha256,mime,conversation_id,encrypted,expires_in_hours}` → `{file,chunk_size,received_chunks}` · `PUT /files/{id}/chunks/{n}` (raw bytes, `Content-Length` ≤ chunk_size) · `POST /files/{id}/complete` (verifies sha256 + chunk count) · `GET /files/{id}/chunks/{n}` · `GET /files` · `GET /files/{id}/download` (stream; permission = owner or conversation member) · `DELETE /files/{id}` · `GET /files/{id}/preview` (text files, bounded 64 KiB)
- Presence: `PUT /presence {status}` · `GET /presence/{user_id}` · Typing via WS.
- Webhooks: `POST /webhooks {url,events[],secret?}` · `GET /webhooks` · `DELETE /webhooks/{id}` · inbound `POST /hooks/{token}` (JSON `{text,conversation_id?,source}` → system message; token per-user, from `GET /me` field `hook_token` — generate if absent? Keep simple: hook token = separate server-generated per-user token stored hashed; expose raw once at creation via `POST /hooks/token`).
- Admin (role admin or OWNER): `GET /admin/audit?limit=` · `GET /admin/reports` · `POST /admin/reports/{id}/resolve {status}` · `POST /admin/users/{id}/disable {disabled}` 
- Federation: `GET /.well-known/ciphy` → `{server,version,federation:true}` · `POST /federation/v1/messages` HMAC-SHA256 signed (`X-Ciphy-Signature: hex(hmac(secret, rawbody))`, secret = target server's federation secret from env `CIPHY_FEDERATION_SECRET`) → stores message into DM/group named by `to_conversation_id` if user is member, else 403. `GET /federation/v1/health`.
- `GET /healthz` → `{status:"ok",version}` (no auth) · `GET /readyz`
- WS: `GET /ws` (Bearer or `?token=`) — events per `core.Event`; client→server: `{type:"typing",conversation_id}`, `{type:"presence",data:{status}}`, `{type:"ping"}`.

## Transport contract

Implement `transport.Transport`. Production: `https` (REST client transport),
`websocket`, `lan` (plain HTTP(S) to LAN address — server is authoritative
whether reached via LAN or internet; LAN transport just changes endpoint),
`ssh` (port-forward via system `ssh` binary; honest error if absent),
`tor` (SOCKS5 dialer to local Tor proxy, default 127.0.0.1:9050),
`relay` (= server-routed, same endpoint as https but flagged), `offline`
(local queue transport: Send enqueues to outbox file, Recv returns queued
inbound; always-conforming). Experimental/unsupported: `quic`, `bluetooth`,
`bluetooth-le`, `wifi-direct`, `vpn` (VPN = detection of tun/tap interface +
direct endpoint; if no supported route, fall back/report honestly).
Connection manager: probes Health of candidates, scores by user priority
then latency, sticks to current unless it fails (anti-flap: hysteresis —
switch only if current unhealthy or candidate >2× better for 3 probes).

## CLI contract

`ciphy` (no args) → TUI. Cobra commands exactly as in spec Part 6/3 examples.
Config dir: `$CIPHY_HOME` or `~/.ciphy` (`config.json` 0600, `keys.json` 0600,
`outbox.json`). Server list persisted in config. Non-TTY stdin/stdout must
never hang in TUI: fall back to line mode.

## Quality contract

`internal/quality` runs gates from `quality/quality-gates.yaml` (self-contained
defaults if YAML missing — no YAML lib dependency required; a tiny subset
parser or embedded defaults are acceptable, document choice). Statuses:
PASS/FAIL/WARN/SKIPPED/NOT VERIFIED — never report skipped as pass. Reports to
`quality/reports/latest/` (summary.md/json + per-gate files) with timestamp,
commit hash, tool versions. `ciphy quality [--quick|--full|--security|--platforms]`
and `make verify|quality|test|security|release-check` must work.

## Delivery guarantees (document, do not overclaim)

At-least-once transport + `(sender, client_msg_id)` idempotent store =
effectively-once insertion; ordering by per-conversation Seq; offline
recipients get messages on next sync (`GET messages?before_seq` / WS replay).
No exactly-once network claim.

## Cycle B–E additions (2026-12-12)

- `GET /conversations/{id}/messages?pinned=1` — pinned-only filter (handler-side, fetch cap 500).
- `GET /messages/scheduled` — caller's own not-yet-due scheduled messages (soonest first).
- `DELETE /messages/{id}/schedule` — sender-only; clears `scheduled_for` (message becomes visible); non-scheduled → 409.
- Store: `ListScheduledByUser(ctx, userID, limit)`, `ListPresence(ctx)` added (both impls).
- `GET /presence` — presence list (any authenticated user).
- `POST /webhooks/{id}/test` — owner-only synthetic `webhook.test` delivery (202, HMAC-signed).
- `GET /conversations/{id}/read` — caller's read cursor `{conversation_id,user_id,seq}`.
- `GET /metrics` — Prometheus exposition (unauthenticated; deploy behind proxy auth).
- Client: `ListPinnedMessages`, `ListScheduled`, `CancelScheduled`, `SendTyping`,
  `ListPresence`, `GetReadSeq`, `TestWebhook`, `AdminListAudit/Reports/Resolve/SetUserDisabled`,
  `UploadFileWithExpiry`, `Cache.SearchAll`, download resume (unencrypted, chunk-aligned `.part`).
- CLI: `pins`, `scheduled list|cancel`, `paste`, `search-local`, `backup create|restore`,
  `who`, `admin audit|reports|resolve|disable`, `webhook-test`, `voice`, `read-all`,
  `msg/send --forward --e2ee --expire-hours`, `export --context`, TUI auto-presence + typing frames.

## Code rooms (password-code encrypted rooms, 2026-12-12)

`kind="code_room"` conversations: joining AND decrypting require the shared
room code. Client derives the room key with Argon2id(code, salt) (salt is
public, stored on the conversation); messages are AES-256-GCM ciphertext
under that key (`Message.Encrypted=true`, no per-device WrappedKeys). The
server stores only: ciphertext, the public salt, and
`hex(SHA256(saltBytes||code))` as a join verifier (never returned to clients,
never the code itself). A leaked verifier permits offline brute-force of weak
codes — passphrases of 12+ chars are required by CLI guidance; join attempts
are rate-limited server-side. Possession of the code after leaving still
decrypts captured ciphertext (documented limitation; rotate by recreating
the room). Endpoints:

- `POST /conversations {kind:"code_room", name, code_salt, code_verifier, member_user_ids?}`
- `GET /conversations/{id}/code-info` (any authenticated user; returns `{conversation_id,name,code_protected,code_salt}` — lets a joiner fetch the salt without membership; conversation IDs are 128-bit unguessable)
- `POST /conversations/{id}/join-code {code_verifier}` → 200 conversation (member added) / 401 invalid code (rate-limited) / 404 not a code room

## Identity, guests, public & connect-protected accounts (2026-12-12)

Account kinds (mutually documented, combinable where noted):
- **Password account** (default): Argon2id password login as before (register min length now 10).
- **Public no-password account**: `POST /auth/register` with `no_password:true` and empty
  password. Server stores a hash of random bytes (no usable password); the issued bearer
  token (stored by the client) is the only credential — losing it loses the account
  (by design, like a throwaway). Discoverable in search unless connect-protected.
- **Temporary guest**: `POST /auth/guest {device_name,x25519_public_key,ed25519_public_key}`
  → username `guest-xxxxxx`, `guest:true`, expires +24h. Auth middleware rejects expired
  guests (401); scheduler tombstones expired guests (disable + revoke tokens/devices +
  remove memberships; user row remains, excluded from search).
- **Connect password** (optional second secret, independent of login password):
  register accepts `connect_salt` (32 hex) + `connect_verifier` (64 hex =
  SHA256(salt||code), computed client-side via cryptoeng.RoomCodeVerifier).
  Users with a verifier are **hidden from search** and DM creation requires the proof:
  - `GET /users/search?q=&connect_verifier=` — protected users included only when the
    supplied verifier matches theirs (constant-time compare); unprotected always included.
  - `GET /users/by-username/{username}/connect-info` (auth required) →
    `{user_id,username,connect_salt,protected}` — lets a connector fetch the salt to
    compute the verifier locally. Leaks existence+salt only (salt is public by design).
  - `POST /conversations/dm {user_id, code_verifier?}` — if target is connect-protected
    and verifier missing/wrong → 403. Rate-limited like join-code.
- Disabled users are excluded from search and connect-info (404).
