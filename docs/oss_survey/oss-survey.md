# Ciphy — open-source dependency survey

Date: 2026-12-12 · Scope: the seven direct dependencies named in the task
contract, as pinned in `go.mod` at survey time. Repo root:
`/Users/bves/Developer/Projects/projects/ciphy`.

## Method and evidence labels

- **[go.mod]** — version string read directly from `go.mod`. This survey makes
  **no version claim beyond `go.mod`** (no "latest release" claims).
- **[code]** — local `grep` over `internal/` + `docs/` for the import path.
- **[doc]** — Ciphy's own locked docs: `docs/architecture/adr/0001-stack.md`,
  `docs/architecture/adr/0003-e2ee.md`,
  `docs/architecture/interface-contract.md`,
  `docs/architecture/transport-architecture.md`.
- **[knowledge — UNVERIFIED]** — license names and maintenance signals are from
  surveyor knowledge, **not live-fetched this session**. Re-verify against each
  upstream `LICENSE` file and release page before any release / redistribution
  decision (hand-off: `dependency-manager` / `security-auditor`).

> **go.mod hygiene note [go.mod][code]:** every dependency below is marked
> `// indirect` in `go.mod`, yet `github.com/gorilla/websocket` is directly
> imported at `internal/transport/websocket_transport.go:16` and
> `golang.org/x/crypto/argon2` at `internal/cryptoeng/keys.go:20`. So the
> `// indirect` comments are stale (the file predates those swarm files landing)
> — trust the imports, not the comments, and expect a `go mod tidy` churn diff.
> Cobra, Bubble Tea, Lip Gloss, `modernc.org/sqlite`, and `golang.org/x/term`
> have **no Go import on disk yet**; their use is contract-planned
> (`interface-contract.md:10-13, 32-33`), not shipped code.

## Summary table

| Dependency | `go.mod` version [go.mod] | Purpose in Ciphy | License [knowledge — UNVERIFIED] | On-disk use [code] |
|---|---|---|---|---|
| `github.com/spf13/cobra` | v1.10.2 | CLI command tree for `ciphy` / `ciphy-server` | Apache-2.0 | Planned only (`internal/cli/*`, `cmd/ciphy*` not yet landed) |
| `github.com/charmbracelet/bubbletea` | v1.3.10 | TUI framework (Elm-style Model/Update/View) | MIT | Planned only (`internal/tui/*` not yet landed) |
| `github.com/charmbracelet/lipgloss` | v1.1.0 | TUI styling/layout on top of Bubble Tea | MIT | Planned only (same) |
| `github.com/gorilla/websocket` | v1.5.3 | `GET /ws` live-event transport (dialer shipped; server planned) | BSD-2-Clause | **Imported**: `internal/transport/websocket_transport.go:16` |
| `modernc.org/sqlite` | v1.64.0 | Pure-Go SQLite driver behind `internal/store` (production store) | BSD-3-Clause | Planned; contract expects `sql.Open("sqlite", …)` (`internal/store/migrations.go:16`) |
| `golang.org/x/crypto` | v0.60.0 | Argon2id password hashing (shipped); ChaCha20-Poly1305 named in contract | BSD-3-Clause | **Imported**: `argon2` only, `internal/cryptoeng/keys.go:20` |
| `golang.org/x/term` | v0.48.0 | Terminal raw mode / no-echo password read / size detection for CLI+TUI | BSD-3-Clause | Planned only (no import found on disk) |

Transitive dependencies visible in `go.mod` (e.g. `spf13/pflag`,
`golang.org/x/sys`, `modernc.org/libc|mathutil|memory`,
`charmbracelet/x/{ansi,cellbuf,term}`, `colorprofile`) are **out of scope for
this survey** — hand-off to `dependency-manager` for a full license tree.

---

## 1. cobra — `github.com/spf13/cobra` v1.10.2 [go.mod]

- **Purpose in Ciphy [doc]:** the CLI surface. `interface-contract.md:101`
  locks "`ciphy` (no args) → TUI" plus named subcommands, and assigns
  `internal/cli/*.go` + `cmd/ciphy/main.go` to the frontend lane
  (`interface-contract.md:32`). Cobra's command tree (nested subcommands,
  auto help, flag parsing via its companion `pflag`, shell completion) is the
  conventional way to get exactly that shape.
- **License:** Apache-2.0 [knowledge — UNVERIFIED].
- **Maintenance signals [knowledge — UNVERIFIED]:** one of the most widely
  depended-on Go CLI libraries (spf13 ecosystem, also CLI for Docker/Kubernetes
  tooling historically); steady stream of minor releases. I am not asserting a
  release date or cadence number here — re-check the releases page.
- **Why chosen over alternatives:**
  - *vs stdlib `flag`:* no subcommand tree, no generated help/completion;
    Ciphy's contract needs subcommands (`quality`, server/client modes) —
    hand-rolling that on `flag` is reinventing Cobra badly.
  - *vs `urfave/cli` / `kong` (struct-tag binding):* viable, but Cobra is the
    de-facto default contributors already know, and its `Command`/`RunE`
    shape maps cleanly onto the "no-args → TUI, else subcommand" dispatch.
  - Ecosystemgravity is a real adoption argument for a small project.
- **Risks:** low. Main risk is API-surface creep (completion/persistent-flag
  machinery you may never use) and the usual supply-chain exposure of any
  ubiquitous dependency. Pin behaviour in tests around help output if scripts
  parse it.
- **Exit cost:** moderate — command definitions translate mechanically to
  another CLI lib; the flag grammar is the user-visible contract.

## 2. bubbletea — `github.com/charmbracelet/bubbletea` v1.3.10 [go.mod]

- **Purpose in Ciphy [doc]:** the TUI. `ciphy` with no args opens the TUI
  (`interface-contract.md:101`); `internal/tui/*.go` is a planned, single-owner
  package (`interface-contract.md:33`). Non-TTY fallback is locked: "Non-TTY
  stdin/stdout must never hang in TUI: fall back to line mode"
  (`interface-contract.md:103-104`).
- **License:** MIT [knowledge — UNVERIFIED].
- **Maintenance signals [knowledge — UNVERIFIED, churn risk]:** Charmbracelet
  is active, but Bubble Tea has a **v1 → v2 major-line transition** in flight
  (upstream rework of the rendering/model API, with the new
  `colorprofile`/`x/ansi`/`x/cellbuf` stack visible as transitives in this
  very `go.mod:8-12`). Ciphy pins the **v1.3.10** line. I cannot assert from
  memory whether/when v2 is GA; treat "v2 churn" as a live risk to verify, not
  a dated fact.
- **Why chosen over alternatives:**
  - *vs `rivo/tview`:* tview is widget-first (forms/tables) and pulls a
    tcell dependency; Bubble Tea's Elm architecture (Model/Update/View +
    `Cmd` for async work) fits a message-list/conversation UI whose state is
    driven by transport events, and composes with Lip Gloss styling.
  - *vs raw ANSI / `x/term` hand-rolled:* Bubble Tea owns the painful parts —
    raw mode, alternate screen, resize, mouse/paste, renderer diffing,
    suspend/resume — which is exactly the code a small team should not write.
  - *vs `termbox-go`-style libraries:* that lineage is effectively unmaintained
    in common knowledge.
- **Risks:**
  - **v1 vs v2 churn (named in task):** if v2 changes the Model/View contract,
    `internal/tui` may face a breaking migration. Mitigation: keep all
    Bubble Tea types inside `internal/tui` (already the plan — single owner),
    never leak `tea.Msg`/`tea.Model` into `messaging`/`client`.
  - Windows console quirks via the coninput transitive (`go.mod:14`) — test on
    Windows early; Termux behaviour likewise.
  - Non-TTY hang is a contract-level hazard (`interface-contract.md:103-104`);
    Bubble Tea must be gated behind the `x/term` TTY check / line-mode path.
- **Exit cost:** moderate-high if TUI logic spreads; low while confined to
  `internal/tui`.

## 3. lipgloss — `github.com/charmbracelet/lipgloss` v1.1.0 [go.mod]

- **Purpose in Ciphy [doc]:** styling layer for the Bubble Tea TUI — layout
  (`JoinHorizontal/Vertical`), borders, colours, adaptive light/dark rendering
  via the `colorprofile`/`termenv` transitives (`go.mod:8,24`). Always paired
  with Bubble Tea per ADR-0001 (`docs/architecture/adr/0001-stack.md:2`).
- **License:** MIT [knowledge — UNVERIFIED].
- **Maintenance signals [knowledge — UNVERIFIED]:** same Charmbracelet org and
  same v1→v2 transition exposure as Bubble Tea (Lip Gloss v2 exists in the
  same upstream rework wave, from memory). `go.mod` pins **v1.1.0**; no
  freshness claim made.
- **Why chosen:** it is the standard companion to Bubble Tea — styles are
  values composed into `View()` strings, with colour-profile detection handled
  for you. The alternative (hand-rolled ANSI strings) fights every terminal
  Ciphy targets (macOS, Windows Terminal, Termux, SSH-redirected sessions).
  `tcell`/`tview` styling would only make sense if tview were the TUI choice,
  which it is not (see §2).
- **Risks:** version coupling with Bubble Tea (upgrade them together, test the
  TUI render); colour-profile edge cases on dumb terminals / Termux — the
  line-mode fallback (§2) is the safety net. Layout bugs (width miscalc via
  `go-runewidth`/`uniseg` transitives, `go.mod:21,27`) show up as wrapping
  glitches, not crashes.
- **Exit cost:** low-medium — styles are declarative strings; a renderer swap
  is cosmetic-layer work if kept inside `internal/tui`.

## 4. gorilla/websocket — `github.com/gorilla/websocket` v1.5.3 [go.mod]

- **Purpose in Ciphy [code][doc]:** the live-event transport. Server side:
  `GET /ws` carrying `core.Event` frames, Bearer preferred, `?token=` also
  accepted (`interface-contract.md:81`; risk flagged at
  `transport-architecture.md:87` — query tokens leak into logs/proxies).
  Client side **already shipped**: `internal/transport/websocket_transport.go`
  dials ws/wss with a 15 s handshake timeout (`:19,39`), one pump goroutine per
  connection so `Recv` can honour ctx cancellation without orphaning a second
  concurrent reader — which gorilla forbids (`:23-27` comment), binary frames
  (`websocket.BinaryMessage`, `:237`), Ping control frames for `Health`
  (`:154`).
- **License:** BSD-2-Clause [knowledge — UNVERIFIED].
- **Maintenance signals [knowledge — UNVERIFIED — the named risk]:** gorilla is
  the classic Go WebSocket library, but its release history has been sparse
  (long gaps between minor releases in my knowledge; v1.5.x line is old by Go
  standards) and maintainer capacity has been a recurring community concern.
  I am **not** asserting archived/unarchived status or any date — verify live
  before relying on this. The practical reading: the API is frozen-stable and
  battle-tested, but upstream bug/security-fix velocity may be slow, so Ciphy
  should expect to carry its own workarounds in the transport wrapper.
- **Why chosen over alternatives:**
  - *vs `golang.org/x/net/websocket`:* stale/minimal, no permessage-deflate,
    awkward hijack-based server API — not recommended for new work in common
    knowledge.
  - *vs `github.com/coder/websocket` (formerly nhooyr.io/websocket):* the
    credible modern alternative — ctx-aware first-class API, actively
    maintained by Coder (from memory). It would simplify the pump-goroutine
    dance in `websocket_transport.go`. Gorilla wins on familiarity, mature
    `Upgrader`/`Dialer` knobs (compression, subprotocols, handshake control),
    and the fact that the shipped client code already wraps it.
  - *vs stdlib:* Go's `net/http` has no general WebSocket client/server
    primitive to build on (as of the contract's framing, ADR-0001 treats
    gorilla as the chosen stack), so a library is unavoidable.
- **Risks:**
  - **Maintenance velocity** (above): pin the version, wrap every gorilla type
    behind `internal/transport` (already done — `transport.go` imports only
    `context`+`time`), so a swap to `coder/websocket` later touches one file.
  - **One-in-flight-frame rule:** gorilla permits one concurrent reader and
    one concurrent writer per conn; the shipped pump design (`:23-27`) exists
    because of this. Any future server code must preserve single-writer
    discipline or expect panics/races.
  - No read/write deadlines by default in spirit — Ciphy sets handshake
    timeout but per-frame `SetReadDeadline` policy is a server-lane decision
    to lock down; slow-loris/idle connections are the server's problem.
  - `?token=` auth fallback leaks tokens into logs (`transport-architecture.md:87`).
- **Exit cost:** low by design (transport abstraction, opaque `[]byte`).

## 5. modernc.org/sqlite — `modernc.org/sqlite` v1.64.0 [go.mod]

- **Purpose in Ciphy [doc][code]:** the production/self-hosted store driver.
  `internal/store/store.go:2` — "SQLite (production/self-hosted,
  `database/sql` + modernc.org/sqlite)"; the migrations lane expects
  `sql.Open("sqlite", path)` with `_ "modernc.org/sqlite"` and a bounded pool
  (`SetMaxOpenConns(1)` writer default) at
  `internal/store/migrations.go:16-18`. The in-memory store remains the
  tests/dev implementation behind the same `Store` interface
  (`store.go:19-104`).
- **License:** BSD-3-Clause [knowledge — UNVERIFIED]. (Note: it transpiles
  SQLite's C source; SQLite itself is public-domain upstream — the *driver's*
  license is the BSD-3 claim to re-verify in its `LICENSE` file.)
- **Maintenance signals [knowledge — UNVERIFIED]:** modernc.org drivers are
  famously release-driven (very frequent releases tracking upstream SQLite),
  effectively a small-team, high-automation operation. Verify cadence live;
  do not quote numbers from memory.
- **Why chosen over alternatives — the cgo question (ADR-0001, explicit):**
  - *vs `github.com/mattn/go-sqlite3` (cgo):* **rejected in ADR-0001**
    (`docs/architecture/adr/0001-stack.md:2`): "cgo mattn/go-sqlite3 (breaks
    Windows/Termux cross-compile)". mattn is the mature, faster-per-op driver,
    but cgo means cross-compiling for Windows/Termux targets needs a C
    toolchain per target and `CGO_ENABLED=1` binaries — fatal to Ciphy's
    "single static binary, `GOOS/GOARCH` matrix incl. Termux/Windows"
    distribution goal (`interface-contract.md:11`).
  - *vs other pure-Go routes (e.g. WASM-based `ncruces/go-sqlite3` via wazero,
    from memory):* also cgo-free, but modernc is the more direct
    `database/sql` driver shape Ciphy's `Store` coding already assumes
    (`sql.Open("sqlite", …)`), with the largest adoption base of the pure-Go
    options. This alternative was not recorded in ADR-0001 — flagged here as
    surveyor inference, not a Ciphy decision record.
  - *vs a server database (Postgres etc.):* Ciphy's self-hosted, single-binary
    shape (`store.go` interface + SQLite file) is deliberate; not a driver
    question.
- **Risks:**
  - **Performance:** transpiled C-to-Go is slower than native cgo SQLite
    (qualitative claim only — no benchmark numbers asserted; the repo has a
    `benchmarks/` dir for measuring this properly). Mitigation already in the
    design: writes serialised (`MaxOpenConns(1)`, `migrations.go:17`), chat
    workload is small-row/infrequent-write.
  - **Binary size / build time:** pulls `modernc.org/libc|mathutil|memory`
    transitives (`go.mod:35-37`) — large generated code, slower builds.
  - **Upstream SQLite lag:** each driver release bundles a specific SQLite
    version; security fixes to SQLite arrive when modernc releases — pin and
    periodically bump deliberately.
  - mattn comparison cuts the other way on exotic platforms: if Ciphy ever
    ships only native builds, revisiting mattn is legitimate; ADR-0001's
    rejection is distribution-driven, not quality-driven.

## 6. golang.org/x/crypto — `golang.org/x/crypto` v0.60.0 [go.mod]

- **Purpose in Ciphy [code][doc]:** *shipped* use is exactly one import:
  `argon2` for password hashing (`internal/cryptoeng/keys.go:20,221` —
  Argon2id, time=3, 64 MiB, threads=4, PHC string output, with defensive
  bounds against hash-DoS on verify at `:197-208,292-294`).
  The contract additionally names ChaCha20-Poly1305 "via x/crypto"
  (`interface-contract.md:13`) — but **[code] no chacha20 import exists on
  disk**; the shipped E2EE payload cipher is stdlib AES-256-GCM
  (`internal/cryptoeng/e2ee.go:17-23`). Treat ChaCha as contract intent, not
  current code.
- **License:** BSD-3-Clause [knowledge — UNVERIFIED] (Go project subrepository
  terms).
- **Maintenance signals [knowledge — UNVERIFIED]:** maintained by the Go team
  alongside `golang.org/x/{term,sys,text}` (all pinned together in
  `go.mod:31-34`); moves with Go releases. Lowest supply-chain risk in this
  survey.
- **Why chosen over alternatives:**
  - *vs rolling Argon2id in-process / third-party argon2 wrappers:* there is
    no reason — `x/crypto/argon2` is the reference implementation from the Go
    team; anything else adds audit surface.
  - *vs bcrypt/scrypt (also in x/crypto):* Argon2id is the memory-hard choice
    the contract locks (`interface-contract.md:55`, RFC 9106 parameters cited
    at `keys.go:186-187`). The decision was algorithm-first, library-second.
  - *vs vendoring a Signal-protocol library:* see §8 — deliberately not done
    for v1; x/crypto supplies primitives, not a messaging protocol.
- **Risks:** minimal as a library. The cryptographic risk in Ciphy is at the
  *construction* level (§8), not the primitive level. One operational note:
  Argon2id parameters (64 MiB) are a DoS/cost dial on login — keep the verify
  bounds (`keys.go:199-208`) under test.
- **Exit cost:** n/a — this is the Go team's crypto subrepo; essentially a
  permanent dependency for Argon2id.

## 7. golang.org/x/term — `golang.org/x/term` v0.48.0 [go.mod]

- **Purpose in Ciphy [doc]:** terminal primitives for the CLI/TUI edge —
  raw mode for the TUI, no-echo password entry at login/register, and the
  TTY check that drives the locked line-mode fallback
  (`interface-contract.md:103-104`). **[code] No import on disk yet** — the
  `internal/cli`/`internal/tui` lanes that will use it have not landed.
- **License:** BSD-3-Clause [knowledge — UNVERIFIED] (Go project subrepository).
- **Maintenance signals [knowledge — UNVERIFIED]:** Go-team maintained, same
  train as x/crypto (§6).
- **Why chosen over alternatives:**
  - *vs hand-rolled termios/syscalls:* platform termios/ioctl code is exactly
    the portability trap x/term exists to absorb (Unix + Windows console).
  - *vs `github.com/charmbracelet/x/term`:* note `go.mod:12` **already carries
    Charm's fork transitively** via Bubble Tea. For Ciphy's own code the
    golang.org one is the plainer, dependency-light choice (raw mode, read-password,
    size); duplicating both term libraries is already true transitively, but
    direct code should pick one — recommend golang.org/x/term for direct use
    and let Bubble Tea keep its internal one. (Surveyor inference; no Ciphy
    ADR records this choice yet.)
- **Risks:** very low. Edge cases are behavioural (Windows console handles,
  Termux), covered by testing the no-TTY fallback, not library risk.
- **Exit cost:** negligible (3-function surface).

## 8. Cross-cutting decision: Signal-protocol libraries vs the v1 static wrap

Ciphy did **not** adopt a Signal client library (no Double Ratchet / Sender
Keys / Sesame-style session state). The locked construction is ADR-0003
(`docs/architecture/adr/0003-e2ee.md:2`, implemented at
`internal/cryptoeng/e2ee.go:15-32`): fresh random 256-bit message key per
message, AES-256-GCM payload, message key wrapped **per recipient device** via
static X25519 ECDH → HKDF-SHA256(`info="ciphy-wrap-v1"`) → AES-GCM. Group =
wrap to every member device, O(members × devices), "acceptable v1"
(`adr/0003-e2ee.md:2`).

**Documented limitation (must never be softened in user-facing docs):**
"Forward secrecy for interactive DM ratcheting is NOT claimed (per-message
keys from static ECDH)"
(`adr/0003-e2ee.md:2`; repeated at `e2ee.go:30-31`). Concretely:

- Compromise of a device's static X25519 private key plus recorded
  ciphertexts/wrapped keys decrypts **past** messages → no forward secrecy.
- No post-compromise security / healing (no ratcheted DH to re-key after
  compromise), no disappearing-session semantics.
- Per-device wrapping cost grows linearly with group size.

**Why not a Signal lib for v1 (surveyor synthesis of the ADR position):**
a Double Ratchet implementation means prekey lifecycle, session stores,
identity-key management, and multi-device fan-out — a protocol project inside
the messaging project. Ciphy v1 prioritises a reviewable construction from
stdlib+x/crypto primitives ("No custom algorithms", `interface-contract.md:57`)
over FS claims it cannot yet operate correctly. The honest-documentation
posture matches the preserved Android app, whose README likewise states
offline file encryption "does not provide interactive Double Ratchet forward
secrecy" (`README.md:73`).

**Migration path if/when FS is required:** version the wrap
(`ciphy-wrap-v2` info string / new `Message.WrappedKeys` scheme), because the
v1 static-ECDH entries are wire-incompatible with ratcheted sessions. Any
Signal-lib adoption needs its own ADR + license/vendor review (candidate
ecosystems — libsignal/vodozemac bindings, pure-Go ratchet implementations —
were **not** verified this session; do not pick from memory).

## 9. Cross-cutting decision: system `ssh` binary vs an SSH client library

The `ssh` transport **does not implement an SSH client**:
"Port-forward via the system `ssh` binary; honest error if absent"
(`interface-contract.md:88`), i.e. `ssh -L` forwarding produced by the user's
OpenSSH install, with conformance requiring an honest error when the binary is
missing from PATH (`transport-architecture.md:89,148`). No `ssh.go` has landed
yet **[code]**.

**Why system binary over `golang.org/x/crypto/ssh` (the client library inside
the already-depended-on x/crypto):**

- *Reuses the user's existing SSH estate:* `~/.ssh/config` hosts, keys, agent,
  jump hosts, certificates — zero new credential UX, and OpenSSH's decades of
  hardening. An embedded client would need host-key policies, auth-method
  plumbing, agent forwarding decisions, and its own bug surface.
- *Honest failure mode fits Ciphy's contract:* absent binary → named error
  (`transport-architecture.md:89`), same pattern as the Tor transport assuming
  an external proxy (`:90`). Capability honesty is a locked design value
  (ADR-0004/0005).
- *Cost:* subprocess lifecycle (spawn/kill, port allocation, log capture),
  PATH-trust (mitigate: resolve absolute path via `exec.LookPath` once,
  fixed argv, no shell), platform variance (Windows ships OpenSSH optionally;
  Termux has its own packaging), and unstructured errors.

**Verdict:** correct call for v1. Revisit `x/crypto/ssh` only if Ciphy needs
in-process SSH semantics the binary cannot express (e.g. programmatic
jump-host chains) — that would be a new ADR, not a refactor.

## 10. Reference implementations for patterns (one line each)

Patterns to borrow, **not** protocols to adopt; all from general knowledge,
unverified against current specs this session:

- **Matrix (Client-Server API `/sync`):** long-poll sync with a `since` token +
  incremental catch-up — the model for Ciphy's `GET …?before_seq=` /
  WS-replay resync (`interface-contract.md:120`); also its idempotent
  `txnId` PUT pattern is already mirrored by the Kotlin
  `MatrixDeliveryAdapter` (`app/…/DeliveryAdapters.kt:345-346`).
- **XMPP (XEP-0198 stream management + XEP-0313 MAM):** resumable sessions
  with acked-stanza resume + archived-message catch-up — the pattern for WS
  reconnect resume beyond simple Seq replay.
- **Signal Double Ratchet spec:** the reference design if Ciphy ever needs
  forward secrecy/post-compromise security — borrow the *properties
  checklist* now, the protocol only via a future ADR (§8).
- **Telegram Bot API (`getUpdates` offset confirmation):** client-acknowledged
  read cursors over an at-least-once update stream — analogue for Ciphy's
  per-conversation read positions (`ReadSeq`/`MarkRead`, `store.go:64-65`).
- **IRCv3 / Discord gateway (resume + sequence numbers):** `RESUME` with last
  sequence number after disconnect — a minimal, proven shape for the WS
  transport's reconnect handshake.
- **Tor / OpenSSH (external-tool transports):** Ciphy's own `tor` (SOCKS5 to a
  local proxy, `interface-contract.md:89`) and `ssh` (§9) already follow the
  "delegate to the installed tool, fail honestly" pattern — keep new external
  transports in that mould until an ADR says otherwise.

## 11. Risk register (summary) and hand-offs

| Risk | Severity | Owner to hand off to |
|---|---|---|
| Gorilla/websocket maintenance velocity; frozen API, slow fix uptake | Medium | `dependency-manager` (verify live status; price a `coder/websocket` exit) |
| Bubble Tea + Lip Gloss v1→v2 upstream churn breaking `internal/tui` | Medium | `frontend-specialist` (confine Charm types to `internal/tui`; test Windows/Termux early) |
| modernc.org/sqlite perf/binary-size vs mattn cgo; SQLite-version lag | Low-Medium | `database-expert` + `performance-optimizer` (use repo `benchmarks/`) |
| `go.mod` `// indirect` comments stale vs actual imports | Low (hygiene) | whoever runs `go mod tidy` at integration; `dependency-manager` |
| No forward secrecy in v1 static wrap — **documentation** risk if overstated | **High if misdocumented** | `security-hardener` / `docs-writer` (ADR-0003 wording is normative) |
| System-`ssh` subprocess handling (PATH trust, argv safety, orphan processes) | Medium | `security-hardener` (when `ssh.go` lands) |
| License claims in this survey are unverified memory | Medium | `dependency-manager` (re-verify each `LICENSE`; full transitive tree incl. `modernc.org/libc`, `pflag`, Charm x/ libs) |

## Open questions

1. Live maintenance status of `gorilla/websocket` and Charmbracelet's v2
   lines — both flagged UNVERIFIED above; neither was web-checked this session.
2. Does the eventual `internal/tui` import `golang.org/x/term` directly, or
   rely on Bubble Tea's internal terminal handling + Charm's `x/term`?
3. Server-side gorilla `Upgrader` write discipline and read-deadline policy —
   unpinned until the server lane lands.
4. If forward secrecy becomes a requirement: which ratchet implementation,
   under what license, with what interop story vs the preserved Kotlin app?
