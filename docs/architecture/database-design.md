# Ciphy Database Design

Status: design derived from the locked `store.Store` interface
(`internal/store/store.go:19-104`) and locked domain types
(`internal/core/core.go`). The SQLite implementation (`schema.go`,
`sqlite_store.go` — database-expert) and migration engine (`migrations.go`,
`memory_store.go` — migration-specialist) were **not on disk** at writing
time, so the schema below is the normative target those owners must
implement and test against — it is not a description of existing DDL. Any
deviation found during implementation goes back through an ADR or a
contract amendment, not a silent schema tweak.

Engine: SQLite via `modernc.org/sqlite` (pure Go, cgo-free — ADR-0001;
cross-compiles to Windows/Termux). Production/self-hosted = SQLite;
in-memory store = tests/dev only (`store.go:1-4`). There is no other
supported production engine in v1, and no ORM is in the locked stack:
`database/sql` + explicit DDL (normative).

## 1. ER summary

```mermaid
erDiagram
  users ||--o{ devices : owns
  users ||--o{ tokens : holds
  users ||--o{ members : joins
  users ||--o{ blocks : "blocks (a)"
  users ||--o{ saved_entries : saves
  users ||--|| presence : has
  users ||--o{ webhooks : owns
  users ||--o{ read_cursors : advances
  conversations ||--o{ members : contains
  conversations ||--o{ messages : contains
  conversations ||--o{ invites : issues
  conversations ||--o{ files : attaches
  messages ||--o{ reactions : receives
  messages }o--o{ files : "references via file_ids"
  messages ||--o{ saved_entries : "saved/bookmarked as"
  files ||--o{ file_chunks : composed_of
  users ||--o{ audit_events : "actor of"
  users ||--o{ reports : "reporter of"

  users {
    text id PK "128-bit hex (core.NewID)"
    text username UK "lowercase-normalised, unique"
    text display_name
    text role "user|admin"
    text password_hash "Argon2id, never serialised (json:\"-\")"
    text created_at
    text disabled_at "nullable"
  }
  devices {
    text id PK
    text user_id FK
    text name
    text x25519_public_key "base64 raw 32B"
    text ed25519_public_key "base64 raw 32B"
    text created_at
    text revoked_at "nullable"
  }
  tokens {
    text token_hash PK "hex(SHA-256(raw token)) — raw never stored"
    text user_id FK
    text device_id FK
    text expires_at
    text created_at
  }
  conversations {
    text id PK
    text kind "dm|group|community|channel|room_public|room_private"
    text name
    text owner_id FK
    int public_flag
    int e2ee_flag
    text created_at
    text updated_at
  }
  members {
    text conversation_id PK,FK
    text user_id PK,FK
    text role "owner|admin|moderator|member"
    text joined_at
    int banned_flag
    int muted_flag
  }
  messages {
    text id PK
    text conversation_id FK
    text sender_id FK
    text client_msg_id
    int seq "server-assigned, per-conversation monotonic"
    text kind "text|file|system"
    text body "plaintext OR base64 ciphertext when encrypted"
    int encrypted_flag
    text wrapped_keys_json "deviceID -> base64 wrapped key"
    text reply_to "nullable FK-ish"
    text forwarded_from "nullable"
    text file_ids_json
    text mentions_json "server-extracted usernames"
    int pinned_flag
    text scheduled_for "nullable"
    text edited_at "nullable"
    text deleted_at "nullable (soft delete)"
    text created_at
  }
  reactions {
    text message_id PK,FK
    text user_id PK,FK
    text emoji PK
    text created_at
  }
  files {
    text id PK
    text owner_id FK
    text conversation_id FK "nullable"
    text name
    int size "stored bytes"
    int original_size
    text sha256 "over stored (maybe encrypted) stream"
    text mime
    int chunk_size
    int chunks "expected count"
    int complete_flag
    int encrypted_flag
    int downloads
    text expires_at "nullable"
    text created_at
    text updated_at
  }
  file_chunks {
    text file_id PK,FK
    int n PK "0-based chunk index"
    text stored_ref "bytes live in file-storage abstraction"
  }
  invites {
    text code PK
    text conversation_id FK
    text created_by FK
    int max_uses "0 = unlimited"
    int uses
    text expires_at "nullable"
    text created_at
  }
  saved_entries {
    text user_id PK,FK
    text message_id PK,FK
    text kind "saved|bookmark"
    text created_at
  }
  read_cursors {
    text user_id PK,FK
    text conversation_id PK,FK
    int seq "max read seq applied"
  }
  blocks {
    text blocker_id PK,FK
    text blocked_id PK,FK
    text created_at
  }
  reports {
    text id PK
    text reporter_id FK
    text target_type "user|message|conversation"
    text target_id
    text reason
    text status "open|resolved|dismissed"
    text created_at
  }
  audit_events {
    text id PK
    text actor_id FK "nullable"
    text action
    text target
    text details
    text created_at
  }
  presence {
    text user_id PK,FK
    text status "online|away|dnd|offline"
    text last_seen
  }
  webhooks {
    text id PK
    text owner_id FK
    text url
    text events_json
    text secret "see §3 note — storage form is an OPEN decision"
    int active_flag
    text created_at
  }
```

Types follow `core.go`; JSON-blob columns (`wrapped_keys`, `file_ids`,
`mentions`, `events`) mirror the Go slice/map fields of the locked types
(`core.go:158-164,239`) — normalising them into child tables is *not*
required by the contract and would complicate `UpdateMessage`
(`store.go:59`, "edit/delete/pin fields replaced"). Reactions and saved
entries **are** normalised because the store exposes per-emoji/per-kind
operations on them (`store.go:60-61,68-70`).

## 2. Method → table coverage

Every `Store` method group (`store.go:22-103`) maps to the tables above:
users/devices/tokens (auth), conversations/members (incl. `FindDM` —
a `dm` row whose member set is exactly the pair; enforce via
`kind='dm'` + unique-pair lookup query + transaction, since SQLite has no
set-equality constraint), messages (+reactions, cursors, saved entries,
`DueScheduled` = `WHERE scheduled_for <= ? AND seq IS NULL`-style query —
see §3 seq note), files (+chunks), invites, blocks/reports, audit,
presence, webhooks. If a method cannot be served by this schema, that is a
schema-ownership escalation to database-expert + an ADR, not a new table
invented ad hoc.

## 3. Load-bearing constraints & decisions

1. **Idempotency triple.** `UNIQUE(conversation_id, sender_id, client_msg_id)`
   on `messages`. ⚠️ This deliberately resolves a contract tension in
   favour of `core.go:147-148` ("unique per conversation") over the looser
   `store.go:6-8` phrasing ("deduplicates on (sender_id, client_msg_id)").
   A sender+client pair alone would collide across conversations. The
   store implementer must add a test: same `client_msg_id`, two
   conversations, same sender → two rows, two Seqs.
2. **Seq assignment.** `UNIQUE(conversation_id, seq)`. Assignment must be
   atomic with insert: inside one `BEGIN IMMEDIATE` transaction compute
   `COALESCE(MAX(seq),0)+1` for the conversation (or maintain a counter
   row; MAX-in-immediate-txn is sufficient at SQLite's single-writer
   scale and simpler). Scheduled messages have `seq NULL` until due —
   SQLite `UNIQUE` allows multiple NULLs, which is exactly the semantics
   needed; on becoming due they receive a Seq through the same path.
   Dedup hits (§3.1) must not burn a Seq.
3. **Soft delete everywhere it matters.** Messages use `deleted_at`;
   devices use `revoked_at` (`core.go:102`); users use `disabled_at`
   (`core.go:77`). Hard deletes exist only where the contract says delete
   means gone (`DeleteFile`, member removal, token revocation).
4. **Audit is append-only.** No UPDATE/DELETE methods exist in the locked
   interface (`store.go:94-95`); the schema must not add a back door.
5. **E2EE opacity.** When `encrypted_flag=1`, `body` is base64 ciphertext and
   the server *cannot* interpret it (`core.go:114-116`). Search over E2EE
   content is client-local only (`interface-contract.md:53`). A schema or
   index that assumes plaintext (e.g. FTS on `body`) would silently return
   nothing for E2EE rows — do not build server-side body FTS without the
   encrypted distinction. Plaintext search (`SearchMessages`,
   `store.go:62`) must be scoped to the caller's conversations/users —
   the method signature takes `userID` for exactly this scoping.
6. **Webhooks secret — OPEN.** `Webhook.Secret` is `json:"-"`, "never
   returned after creation" (`core.go:240`), but the server must use it to
   sign outbound calls, so it cannot be one-way hashed like a token.
   Storage form (raw column reliance on DB-file permissions vs envelope
   encryption vs per-webhook derived secret) is an explicit open decision
   for database-expert + security-hardener. Until decided, docs must not
   claim webhook secrets are hashed. Same class of question, already
   decided the other way: **hook tokens are stored hashed** and exposed raw
   once at creation (`interface-contract.md:77`) — verification is
   lookup-by-hash, so hashing works there.
7. **Foreign keys on** (`PRAGMA foreign_keys=ON` per connection — SQLite
   default is off; the DSN/connector setup must set it, and a test must
   prove a dangling FK insert fails).

## 4. Token & password hashing

| Secret | Generated | Stored | Verified by |
|---|---|---|---|
| Bearer token | 32 bytes from `crypto/rand`, client receives raw once at register/login (`interface-contract.md:56,65-66`) | `hex(SHA-256(raw))` as `tokens.token_hash` PK (`store.go:36-37` — `CreateToken` receives only the hash) | Hash presented token, index lookup by hash, check `expires_at`, user not disabled, device not revoked |
| Password | user-chosen at register | Argon2id salted hash (x/crypto/argon2), `users.password_hash`, `json:"-"` (`core.go:75`, `interface-contract.md:55`) | Argon2id verify against stored hash; never log/compare plaintext |
| Hook token | server-generated per user | SHA-256 hash (contract: "stored hashed", `interface-contract.md:77`) | lookup-by-hash on `POST /hooks/{token}` |
| Webhook secret | user-supplied/ server-generated at creation | **OPEN (§3.6)** | server signs outbound with it; receivers verify HMAC |

Consequences implementers must honour: token lookup is by hash equality via
the PK index (not row-by-row compare); revocation is row deletion or
expiry marking covering token/user/device scopes (`store.go:39-41`);
a DB dump must not yield usable bearer tokens or passwords (that is the
whole point of hashing — state it, don't re-derive it); the raw-token wire
encoding (hex vs base64) is unspecified by the contract and must be pinned
in one place (client-architecture.md §8.1) — the hash is over the raw
32 bytes regardless.

## 5. Migrations: expand → migrate → contract

`migrations.go` (migration-specialist) owns the engine; `schema.go`
(database-expert) owns current-schema DDL. The two must agree on a single
schema-version source. Normative process (expand-contract):

```mermaid
flowchart LR
  A[1. EXPAND<br/>additive only:<br/>new nullable column / new table /<br/>new index; old binary keeps working] --> B[2. BACKFILL<br/>batched, resumable;<br/>dual-write if logic changed]
  B --> C[3. VERIFY<br/>row counts, checksums,<br/>constraint probes on a copy]
  C --> D[4. CONTRACT<br/>drop old column/table<br/>ONLY after old binary<br/>is retired everywhere]
  D --> E[(new schema version<br/>recorded in same txn as DDL)]
```

Rules:

1. **Expand is additive and backward-compatible:** no rename/drop/retype in
   the expand step; new columns nullable or with a safe default until
   backfilled. Old and new binaries must both run against an expanded DB
   (rolling deploy / rollback window).
2. **Version recorded atomically:** the schema-version row (a
   `schema_migrations` table: `version PK, applied_at, checksum`) updates
   in the **same transaction** as its DDL — SQLite DDL is transactional,
   so a crash mid-migration leaves neither half applied. `PRAGMA
   user_version` as the *sole* record is discouraged (nothing to checksum).
3. **Refuse downgrade & refuse unknown-future versions:** a binary older
   than the DB version, or seeing a version it doesn't know, exits with a
   clear error naming both versions — never "best effort" writes.
4. **Backup before migrate:** file-level copy of the DB (plus WAL
   checkpoint) taken by the operator/startup path before applying;
   migration tests run against copies of seeded DBs, never the live file
   (shared swarm rule: inspect/migrate copies, keep the active DB pristine
   until the real run).
5. **Contract step is a separate release** from expand. Dropping a column
   in the same release that stops writing it is the classic expand-contract
   violation; the old-binary-retirement condition must be checkable
   (version floor), not vibes.
6. **Memory store parity:** `memory_store.go` must accept the same
   migration *test fixtures* (seed at version N, run server at N+1) even
   though it doesn't persist — otherwise tests pass against a schema shape
   production never sees.

## 6. SQLite operational posture

- WAL mode for read concurrency (`journal_mode=WAL`), `busy_timeout` set,
  `synchronous` at least `NORMAL` (durability/performance tradeoff to be
  pinned by database-expert; message loss on power-cut is a data-loss
  event, and the protocol's at-least-once claim assumes committed rows
  survive — so do not set `synchronous=OFF`).
- Single server process is the only writer (server-architecture.md §7);
  no multi-process write sharing is supported in v1.
- `modernc.org/sqlite` is pure-Go: no cgo, cross-compiles incl.
  Windows/Termux (ADR-0001). DSN pragmas must be set in code, not assumed.
- File chunk bytes are **not** BLOBs in this schema by default: file bytes
  live behind the server's file-storage abstraction (`core.go:172-174`)
  with `file_chunks` tracking presence (`received_chunks`,
  `core.go:186`). If the implementer stores bytes as BLOBs instead, that is
  a schema deviation requiring justification (DB bloat vs backup story).

## 7. Verification obligations (database-expert / migration-specialist)

- Constraint tests: idempotency triple incl. cross-conversation reuse (§3.1),
  `(conversation_id, seq)` uniqueness under concurrent inserts, FK
  enforcement on, username uniqueness under normalised-case duplicates.
- Migration tests: fresh-install == migrated-install schema (dump compare),
  expand-step compatibility with the previous binary's queries,
  downgrade-refusal, crash-mid-migration rollback.
- Hash tests: raw token never appears in any column (grep the DB file in a
  test fixture), password hash verifies and is not reversible by lookup.
- `PRAGMA integrity_check` clean after migration fixtures.
