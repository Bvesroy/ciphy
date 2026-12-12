# Ciphy Client Architecture

Status: design bound by `interface-contract.md` (2026-12-12) and ADR-0001/0003.
Implementation status is stated per component below. At the time of writing,
the Go tree on disk contained only the three locked files
(`internal/core/core.go`, `internal/transport/transport.go`,
`internal/store/store.go`); `internal/cli`, `internal/tui`, `internal/client`,
`internal/messaging` and the `cmd/ciphy` entry point were assigned to parallel
owners and **not yet present** — treat those names as the locked target layout,
not as inspected code.

## 1. What "client" means here — and what it does not

There are two distinct client-shaped things in this repository. Conflating them
is the most likely documentation error, so it is called out first:

1. **Ciphy Go client (new, this architecture set).** Cobra CLI + Bubble Tea
   TUI in `cmd/ciphy` + `internal/{cli,tui,client,messaging}`, plus the
   transport engine in `internal/transport`. It speaks the HTTP/WS protocol
   in [protocol-design.md](protocol-design.md) to a Ciphy server.
2. **Preserved Android app `app/` (untouched, ADR-0001).** The existing
   Kotlin/Jetpack Compose/Firebase CipherRelay app (`com.example`, five tabs:
   Capture, Studio, Activity, Recipients, Security; see `README.md:33`). It
   lives alongside the Go components and is **not** rewritten, and there is no
   evidence in the locked contracts that it speaks `/api/v1`. Do not describe
   the Android app as a Go client, and do not describe Go E2EE (ADR-0003) as
   the Android app's crypto (chunked XChaCha20-Poly1305 DEKs, sealed
   envelopes — `README.md:19-23`). They are separate systems with separate
   key material until a future ADR bridges them.

## 2. Component diagram

```mermaid
flowchart TB
  subgraph entry [Composition root — only place concrete wiring happens]
    CMD[cmd/ciphy main.go]
  end
  subgraph ui [Presentation — leaves, import nothing upward]
    CLI[internal/cli<br/>Cobra commands]
    TUI[internal/tui<br/>Bubble Tea + Lip Gloss]
    LINE[line mode<br/>non-TTY fallback]
  end
  subgraph domain [Client domain logic]
    MSG[internal/messaging<br/>ordering, local search over E2EE,<br/>read cursors, reply/forward state]
    CRYPTO[internal/cryptoeng<br/>device keys, per-message wrap/unwrap,<br/>file chunk crypto]
    CLIENT[internal/client<br/>REST client + WS session]
  end
  subgraph local [Local state — $CIPHY_HOME or ~/.ciphy]
    CFG[config.json 0600<br/>server list, active server]
    KEYS[keys.json 0600<br/>X25519 + Ed25519 private keys]
    OUTBOX[outbox.json<br/>offline queue]
    VAULT[local vault<br/>private keys, never sent]
  end
  subgraph net [Network — via interfaces only]
    MGR[transport.Manager<br/>probe / score / anti-flap]
    REG[transport.Registry<br/>capabilities]
    TR[Transport impls<br/>https·websocket·lan·ssh·tor·relay·offline]
  end
  SRV[(Ciphy Server<br/>authoritative)]

  CMD --> CLI & TUI & LINE
  CLI --> MSG & CLIENT
  TUI --> MSG
  LINE --> MSG
  MSG --> CRYPTO & CLIENT
  CLIENT --> MGR
  MGR --> REG & TR
  TR -->|REST / WS frames| SRV
  CRYPTO --> KEYS & VAULT
  CLIENT --> CFG
  MSG --> OUTBOX
  classDef planned fill:#fff3cd,stroke:#999,stroke-dasharray:5 5
  class CLI,TUI,LINE,MSG,CRYPTO,CLIENT,CMD planned
```

Dashed (planned) = assigned in the interface contract's ownership table
(`interface-contract.md:31-33`), not on disk at writing time. `CFG/KEYS/OUTBOX`
are the locked on-disk names from the CLI contract (`interface-contract.md:101-104`).

## 3. Dependency rules (normative)

These are the rules reviewers must enforce with `go list -deps` / import greps:

| # | Rule | Rationale / evidence |
|---|---|---|
| C1 | `internal/core` imports only the standard library (`crypto/rand`, `encoding/hex`, `errors`, `strings`, `time` — `core.go:7-13`). No business logic lives there (`core.go:1-4`). | Locked file; changing it needs an ADR. |
| C2 | **Business logic never imports TUI or CLI.** `messaging`, `client`, `cryptoeng`, `core` must not import `internal/tui` or `internal/cli`. Presentation depends on domain, never the reverse. | Keeps ordering/crypto testable headlessly; the TUI is one of several front-ends (line mode is another). |
| C3 | **Transport never imports messaging** (and never `client`, `tui`, `cli`, `server`, `store`). `transport.go` imports only `context` and `time` (`transport.go:7-10`) and states the rule itself (`transport.go:1-4`). | The abstraction must stay domain-free so a transport can be reused/tested without message semantics. |
| C4 | Messaging/client code depends on the `transport.Transport` / `transport.Connection` **interfaces** (`transport.go:13-20,31-36`), never on a concrete transport (`https`, `tor`, …). Concrete selection happens only in the composition root (`cmd/ciphy`) via the registry/manager. | Locked package comment, `transport.go:2-4`. |
| C5 | The client never decides authoritative facts: membership, roles, bans, sequence numbers, token validity. Those are server/store decisions (see §6). A client-side cache is a projection, not a source of truth. | Server-authoritative rule, ADR-0004 + interface contract transport section. |
| C6 | Private keys never leave the device: generated client-side (`cryptoeng.GenerateDeviceKeys`), stored locally, only public keys are registered (`interface-contract.md:44-47`). No client code path may serialise a private key into a REST/WS payload. | Crypto contract, ADR-0003. |
| C7 | `internal/client` is the only package that knows HTTP routes and the `core.Event` envelope on the wire; `messaging` consumes decoded `core.Message`/`core.Event` values. | One place to change when the OpenAPI contract changes. |

## 4. Entry points and modes

- `ciphy` with no arguments starts the TUI; Cobra commands are exactly those
  in the spec referenced by the CLI contract (`interface-contract.md:101`).
- **Non-TTY stdin/stdout must never hang in TUI: fall back to line mode**
  (`interface-contract.md:103-104`). This is a hard requirement, not a nicety:
  scripts, CI, and pipes are first-class clients. Any code path that opens the
  Bubble Tea program must first check TTY-ness and divert.
- Config directory: `$CIPHY_HOME` if set, else `~/.ciphy`. Files:
  `config.json` (0600, server list persisted there), `keys.json` (0600),
  `outbox.json` (`interface-contract.md:102-103`). File-permission tests
  belong to the quality gates (ADR-0005).

## 5. Client responsibilities

| Responsibility | Owner package | Notes |
|---|---|---|
| Device identity: X25519 encryption + Ed25519 signing keypair generation, vault storage | `cryptoeng` | Public keys (base64 raw 32-byte, `core.go:93-94`) sent at register/login (`interface-contract.md:65-66`). |
| Per-message E2EE: fresh 256-bit AES key, AES-256-GCM payload, wrap key per recipient device via HKDF-SHA256(ECDH, `ciphy-wrap-v1`) | `cryptoeng` + `messaging` | ADR-0003. Unwrap on receipt; server only ever sees ciphertext for E2EE conversations. |
| Local search over E2EE messages | `messaging` | Server cannot search ciphertext (`interface-contract.md:53`); plaintext search index, if any, is client-local only. |
| Ordering display | `messaging` | Order by server-assigned per-conversation `Seq` (`core.go:145-146`), never by `CreatedAt` or arrival order. |
| Idempotent send: generate `client_msg_id` once per logical message, retry with the *same* id | `messaging`/`client` | Retries must not mint a new id — that is what makes at-least-once safe (protocol-design §4). |
| Offline queue: enqueue to `outbox.json` when no transport is healthy; flush on reconnect | `messaging` + offline transport | See transport-architecture.md. |
| Read cursors: report `POST /conversations/{id}/read {seq}` | `messaging` | Server stores the cursor (`store.go:64-65`); client sends its max applied Seq. |
| Presence/typing emission | `client` | `PUT /presence`, WS `{type:"typing"}` (`interface-contract.md:76,81`). |

## 6. Server is authoritative — what the client must not do

- Must not assign or predict `Seq`; must tolerate gaps/duplicates in WS replay
  and reconcile against `GET …/messages?before_seq=` history.
- Must not treat a locally-cached membership/role/ban state as permission to
  act; the server re-checks on every mutation and returns
  `403` via `core.HTTPStatus` mapping (`core.go:271-293`).
- Must not store plaintext of E2EE messages anywhere the server can read, and
  must not "helpfully" decrypt-and-reupload. TLS is transport security, not
  E2EE (`interface-contract.md:57-58`).
- Must not report a queued (offline) message as sent. UI states are at least:
  queued → sending → acknowledged (server returned the stored message with
  its `Seq`). There is no exactly-once network claim to display
  (`interface-contract.md:116-121`).

## 7. Failure behaviour expected of the client

| Failure | Required behaviour |
|---|---|
| Server unreachable on all transports | Queue to outbox; transports report `HealthStatus.Healthy=false` with Detail (`transport.go:38-44`); never fabricate delivery. |
| `core.ErrUnsupported` (501) from a transport | Surface the named reason, mark capability unsupported, try next candidate; never pretend the transport worked (`transport.go:46-49`). |
| WS drops mid-reconnect | Reconnect with jittered backoff, resync history by Seq, drop typing state (typing is ephemeral, not replayed). |
| Token revoked / device revoked | Stop retrying with that token; require re-login. Revocation is server-side (`store.go:39-41`). |
| Corrupt local config/keys | Fail loudly naming the file; do not silently regenerate keys (that would orphan wrapped keys). |

## 8. Open questions for the client owner

1. Exact wire encoding of the raw bearer token (hex vs base64) — the contract
   fixes 32 random bytes and server-side SHA-256 storage, not the encoding.
   Pick one, document it in the OpenAPI spec, use it everywhere.
2. Forward catch-up paging on reconnect: the locked query is
   `GET …/messages?before_seq=&limit=` (backwards paging). Whether an
   `after_seq` parameter is added needs an ADR/API amendment — clients must
   not assume it exists (see protocol-design.md §4.3).
3. Android interop: no ADR yet bridges the preserved app to this client. Out
   of scope until one exists.
