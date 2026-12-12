# Ciphy CLI Reference (`ciphy`)

Command list: the `ciphy` command set from the task contract (spec Part 6/3
as enumerated in the swarm brief) — root/no-args TUI; `login/register/logout/
whoami`; `server *`; `msg`/`chat`; `conversations`; `group`/`channel`;
`send`/`files`/`download`; `devices`/`keys`; `contacts`/`search`/`saved`/
`bookmarks`; `block`/`report`; `presence`; `status`/`doctor`;
`connections`/`connect`/`network`; `quality`; `dev setup`;
`update`/`uninstall`; `export`; `notify`; `webhook`; `plugin`; `settings`.

Authority: `docs/architecture/interface-contract.md` lines 99–114 + the
transport/quality contracts (lines 83–98, 106–114), and
`internal/core/core.go`. `internal/cli` is owned by the frontend-specialist
in parallel; the on-disk Part 6/3 spec text was not present when this was
written.

> **Honesty legend (read first).**
> - **LOCKED** — stated in the interface contract: no-args → TUI; config dir
>   `$CIPHY_HOME` or `~/.ciphy` with `config.json`/`keys.json` (0600) and
>   `outbox.json`; server list persisted in config; non-TTY must never hang
>   in TUI (fall back to line mode); `quality [--quick|--full|--security|
>   --platforms]` flags and report location/statuses.
> - **PROPOSED** — flag spellings and subcommand shapes below are the
>   documented CLI contract for this swarm, derived from the locked HTTP API
>   (`API.md` in this directory) so every command names its backing endpoint.
>   Reconcile against `internal/cli` on landing; where they differ, fix this
>   file or the code via ADR — do not silently diverge.
> - **⚠ EXPERIMENTAL** — transports `quic`, `bluetooth`, `bluetooth-le`,
>   `wifi-direct`, `vpn` (contract lines 92–94): capability-gated, honestly
>   unsupported where unavailable. Never report them as connected when not.

## Global behaviour (all commands)

| Item | Behaviour |
|---|---|
| Config/state | `$CIPHY_HOME` if set, else `~/.ciphy`. `config.json` 0600 (servers, session pointers, settings), `keys.json` 0600 (device private keys — **never printed, never uploaded**), `outbox.json` (offline queue). **LOCKED** |
| No args | `ciphy` with no subcommand starts the TUI on a TTY; on non-TTY stdin/stdout it falls back to line mode and **must never hang**. **LOCKED** |
| Auth | Bearer token from `login`/`register` is stored locally and sent on every API call (`API.md` §2). Missing/expired token → command fails with the server's 401 message and a "run `ciphy login`" hint. |
| Human vs machine output | Default: human-readable text to stdout, errors to stderr. `--json` (PROPOSED, where listed) prints the raw API-shaped JSON object to stdout and nothing else — safe for scripts/`jq`. |
| Exit codes (PROPOSED convention) | `0` success · `1` runtime/API failure (server `{"error":...}` + HTTP status printed to stderr; includes 401/403/404/409/410/429/501 mappings in `API.md` §4) · `2` usage error (unknown flag/command, missing required argument — Cobra convention). `quality` exits `1` if any gate is **FAIL** (never for WARN/SKIPPED alone). `doctor` exits `1` if any check FAILs. |
| Retries | Sends are idempotent (`client_msg_id`, `API.md` §5): re-running a failed `send` with `--client-msg-id` reuses the same key and will not duplicate. Offline sends queue to `outbox.json` via the `offline` transport and flush on reconnect. |

Global flags (PROPOSED, accepted by API-backed commands):

```bash
ciphy --help                 # usage; exit 0
ciphy --version              # build version; exit 0
ciphy conversations list --server work --json
#   --server <name|url>  saved server profile (see `server`) or raw base URL;
#                        default: the profile marked current in config
#   --json               machine-readable stdout
#   --home <dir>         override $CIPHY_HOME / ~/.ciphy for this invocation
```

## Command index

| Command | Backing API (`API.md`) | Kind |
|---|---|---|
| *(none)* | WS + REST session | LOCKED (TUI/line mode) |
| `login`, `register`, `logout`, `whoami` | `/auth/*`, `/me` | PROPOSED flags |
| `server add/list/use/remove/show/test` | profiles in `config.json`; `test` → `GET /healthz` | PROPOSED |
| `msg …`, `chat …` | `/conversations/{id}/messages`, … | PROPOSED |
| `conversations …` | `/conversations*` | PROPOSED |
| `group …`, `channel …` | `/conversations` with `kind=group\|channel\|…` | PROPOSED shortcuts |
| `send`, `files …`, `download` | messages POST; `/files*` | PROPOSED |
| `devices …`, `keys …` | `/devices`; local `keys.json` | PROPOSED |
| `contacts`, `search`, `saved`, `bookmarks` | `/users/search`, message search, `/saved`, `/bookmarks` | PROPOSED |
| `block …`, `report` | `/blocks`, `/reports` | PROPOSED |
| `presence` | `PUT/GET /presence` + WS | PROPOSED |
| `status`, `doctor` | `/me`, `/healthz`, `/readyz` + local checks | PROPOSED |
| `connections`, `connect`, `network` | `transport` layer (no REST) | PROPOSED; ⚠ EXPERIMENTAL rows marked |
| `quality` | local gates → `quality/reports/latest/` | **LOCKED flags** |
| `dev setup` | local dev profile (no REST) | PROPOSED |
| `update`, `uninstall` | local binary/config | PROPOSED |
| `export` | REST reads → local file | PROPOSED |
| `notify` | local prefs + WS events (no notifications REST endpoint in contract) | PROPOSED, see notes |
| `webhook …` | `/webhooks`, `/hooks/token` | PROPOSED |
| `plugin …` | local plugin dir (no REST in contract) | PROPOSED/PLANNED |
| `settings …` | local `config.json` keys | PROPOSED |

---

## Root / no-args TUI

```bash
ciphy                    # TTY → interactive TUI (conversations, compose, presence)
ciphy                    # non-TTY stdin/stdout → line mode prompt, never hangs (LOCKED)
printf 'conversations list\nexit\n' | ciphy     # line mode: one command per line
```

Flags: none of its own (global flags above apply). Behaviour: requires a
logged-in session; if none, line mode prints the `login` hint and exits `1`
rather than opening an empty TUI. Exit: `0` on clean quit; `130` on
Ctrl-C/SIGINT in TUI is acceptable and not an error state to script against.

## Auth: `login`, `register`, `logout`, `whoami`

```bash
ciphy register --username alice --display-name "Alice" --device-name laptop
#   prompt: password (no echo)      → POST /auth/register → saves token+device keys
ciphy register … --password-stdin   # read password from stdin (scripts/CI)
ciphy login --username alice --device-name laptop
ciphy login … --server work         # log in against a saved server profile
ciphy whoami                        # → GET /me: id, username, display_name, role
ciphy logout                        # → POST /auth/logout; clears stored token
```

| Flag | Commands | Meaning |
|---|---|---|
| `--username` (req.) | login, register | Normalized lowercase server-side (`core.go:256`). |
| `--display-name` | register | Shown to other users. |
| `--device-name` | login, register | This installation's device name; a fresh X25519+Ed25519 keypair is generated locally if none exists in `keys.json`, and its **public** keys are registered (`API.md` §2). |
| `--password-stdin` | login, register | Read password from stdin instead of TTY prompt. Without a TTY and without this flag → exit `2` with a clear message (never hang). |

Exit: `0` on success (`whoami` prints the profile; `--json` prints raw
`/me`). `401` (bad credentials) → exit `1`, no token stored, existing session
untouched. `409` on register (username taken) → exit `1`.

## `server` — saved server profiles

The server list is persisted in `config.json` (**LOCKED**). Profile commands
never log you in by themselves (`login --server <name>` does); `test` is the
only one that touches the network.

```bash
ciphy server add work https://ciphy.example.com/api/v1     # [--name work] [--set-current]
ciphy server list                                           # name, URL, ● = current
ciphy server use work                                       # mark current
ciphy server show work                                      # one profile's details
ciphy server remove work                                    # refuses to remove the current profile (exit 1) — `use` another first
ciphy server test work                                      # GET {base}/healthz (+ federated /.well-known/ciphy probe reported, not fatal)
```

Exit: `0` on success; `2` on unknown profile name for `use/show/remove/test`;
`test` exits `1` if `/healthz` is unreachable/non-200 (prints the probe
error), `0` otherwise. Removing a profile does not delete its login token
associations silently — **PROPOSED:** it also drops stored sessions for that
profile and says so.

## `msg` / `chat` — messages

`msg` is the scriptable surface; `chat` opens one conversation interactively
(TUI on TTY, line mode otherwise). Both are thin over the same endpoints.

```bash
ciphy msg send --conversation <conv_id> "hello crew"
ciphy msg send --dm @bob "hi bob"                       # find-or-create DM, then send
ciphy msg send --conversation <id> --reply-to <msg_id> --file report.pdf "attached"
ciphy msg send --conversation <id> --client-msg-id <uuid> "retry-safe text"   # §5 idempotency
ciphy msg list --conversation <id> [--limit 50] [--before-seq 101]            # newest page / older page
ciphy msg search --conversation <id> --query release
ciphy msg edit <msg_id> "corrected text"                # sender only → 403 exit 1 otherwise
ciphy msg delete <msg_id>                               # soft-delete (sender or moderator+)
ciphy msg pin <msg_id> [--unpin]
ciphy msg react <msg_id> 🚀                             # + `msg unreact <msg_id> 🚀`
ciphy msg read --conversation <id> --seq 101            # POST .../read
ciphy chat <conv_id>                                    # interactive open (TUI/line)
ciphy chat --dm @bob                                    # open (creating if needed) the DM
```

Flags: `--conversation <id>` | `--dm <@username|user_id>` (mutually exclusive;
exit `2` if both/neither where required) · `--reply-to`, `--file` (repeatable,
uploads first via `files`), `--client-msg-id` (default: fresh random per
invocation) · `--limit`, `--before-seq` (paging, `API.md` §6) · `--json`.

Exit: `0` when the server accepts (send prints the stored message incl.
server `seq`); `1` on API error — with `--client-msg-id` supplied, re-running
the identical command is safe (returns the existing message, no duplicate).
E2EE conversations: body is encrypted locally before POST; the CLI never
prints plaintext keys. Server-side `msg search` over E2EE returns nothing by
contract — the CLI must say "search is local for encrypted conversations"
rather than print a misleading empty result (PROPOSED wording).

## `conversations` — conversation management

```bash
ciphy conversations list [--json]
ciphy conversations info <conv_id>
ciphy conversations create --kind group --name "Release crew" --member @bob,@carol --e2ee
ciphy conversations create --kind channel --name announcements --public
ciphy conversations rename <conv_id> "Release crew (2026)"
ciphy conversations dm @bob                              # find-or-create DM → prints conversation + id
ciphy conversations members <conv_id>
ciphy conversations add-member <conv_id> @dave --role member   # owner|admin|moderator|member
ciphy conversations remove-member <conv_id> @dave
ciphy conversations ban <conv_id> @dave [--unban]
ciphy conversations invite <conv_id> [--max-uses 5] [--expires-in-hours 48]   # prints code once
ciphy conversations join <code>                          # POST /invites/{code}/join
```

Kinds: `dm|group|community|channel|room_public|room_private` (`core.go:35-42`).
Flags: `--e2ee`, `--public` (create); `--member @user` repeatable; `--role`
(add-member). Exit: `0` success; `403`→`1` for non-member/non-owner actions;
`404`→`1` when the conversation is invisible to you; `join` on an
expired/exhausted code → exit `1` showing `410 expired or exhausted`.

## `group` / `channel` — kind shortcuts

Thin presets over `conversations create --kind …` (PROPOSED convenience
surface; they must not invent separate endpoints):

```bash
ciphy group create "Release crew" --member @bob --e2ee
ciphy group invite <conv_id> [--max-uses 0]              # 0 = unlimited (core.go:200)
ciphy channel create announcements --public --description "…"
ciphy channel list                                       # public channels visible to me
```

Exit/behaviour identical to the underlying `conversations` commands. Any
kind-specific restriction the server returns surfaces as its §4 status +
exit `1`.

## `send`, `files`, `download` — quick-send & file transfer

```bash
ciphy send --conversation <id> "quick text"              # shortcut for `msg send`
ciphy send --dm @bob --file photo.jpg "look"             # upload (if needed) + attach

ciphy files list [--conversation <id>]
ciphy files upload report.pdf --conversation <id> [--name report.pdf] [--expires-in-hours 168]
#   → POST /files/init → PUT chunks (server chunk_size) → POST /complete; prints file id
ciphy files info <file_id>                               # FileMeta incl. received_chunks (resume state)
ciphy files preview <file_id>                            # text files, ≤64 KiB (contract line 75)
ciphy files delete <file_id>
ciphy download <file_id> [--out ./report.pdf]            # GET /files/{id}/download (owner/member only)
ciphy download <file_id> --chunk-size-resume             # PROPOSED: fetch missing chunks only via GET .../chunks/{n}
```

Exit: `0` only after `complete` verifies SHA-256 + chunk count (`API.md`
§9); hash/count mismatch → exit `1` with `400` shown and local file kept for
inspection. Interrupted upload → exit `1`, but re-running `files upload`
against the same file id (PROPOSED `--file-id`) resumes from
`received_chunks` instead of restarting. `download` to a non-writable
`--out` path → exit `1` before any bytes are fetched where detectable.

## `devices` / `keys` — device & key management

```bash
ciphy devices list                                       # GET /devices (marks revoked)
ciphy devices add --name "alice-phone"                   # register additional device (new local keypair)
ciphy devices revoke <device_id>                         # DELETE /devices/{id}; confirm prompt unless --yes
ciphy keys show                                          # PUBLIC keys + fingerprints only (x25519/ed25519, device id)
ciphy keys fingerprint [@user]                           # safety-number style fingerprint of a user's device keys
```

Private keys live in `keys.json` (0600) and are **never printed or uploaded**
(**LOCKED** posture; there is deliberately no `keys export-private` command).
Exit: `0` success; revoking your *current* device → prints a warning, still
exits `0` only with `--yes`, otherwise `2`. `keys show` on a machine with no
keypair → exit `1` hinting `ciphy login`/`register` (which generate keys).

## `contacts`, `search`, `saved`, `bookmarks`

```bash
ciphy contacts list                                      # my known users (from conversations) — PROPOSED local view
ciphy contacts search ali                                # GET /users/search?q=ali
ciphy search release                                     # users first, then messages (per available scope)
ciphy search release --in <conv_id>                      # messages in one conversation only
ciphy search release --users-only | --messages-only
ciphy saved list                                         # GET /saved
ciphy saved add <msg_id>                                 # POST /messages/{id}/save
ciphy saved remove <msg_id>                              # DELETE /messages/{id}/save
ciphy bookmarks list                                     # GET /bookmarks
ciphy bookmarks add <msg_id>                             # POST /messages/{id}/bookmark
ciphy bookmarks remove <msg_id>                          # DELETE /messages/{id}/bookmark (PROPOSED pairing; only POST+GET are locked)
```

Exit: `0` even for zero results (prints an explicit "no matches" line —
empty stdout in `--json` mode is `[]`). E2EE caveat as under `msg search`.
`contacts list` has no dedicated REST endpoint in the contract; it is a
PROPOSED local aggregation over conversation members + user search, and must
label derived entries as such rather than presenting them as server data.

## `block`, `report`

```bash
ciphy block @spammer                                     # POST /blocks {user_id}
ciphy unblock @spammer                                   # DELETE /blocks/{user_id}
ciphy blocked                                            # GET /blocks list
ciphy report --target-type message --target-id <msg_id> --reason "spam"
ciphy report --target-type user --target-id <uid> --reason "harassment"
```

`--target-type ∈ user|message|conversation` (`core.go:220`). Exit: `0` on
acceptance (`report` prints the created Report with `status:"open"`);
`403`/`ErrBlocked`→`1` where the server refuses (e.g. actions against someone
you blocked). Blocked-user message delivery is enforced server-side — the CLI
must not promise local-only blocking.

## `presence`

```bash
ciphy presence set away        # online|away|dnd|offline → PUT /presence (+ WS presence)
ciphy presence set online
ciphy presence show @bob       # GET /presence/{user_id} → status + last_seen
ciphy presence show            # my own presence
```

Invalid status → exit `2` (lists the four allowed values). Exit `0` prints
the stored last-known presence object (`--json` supported).

## `status`, `doctor`

```bash
ciphy status                   # whoami + current server + /healthz + presence, one screen
ciphy status --json
ciphy doctor                   # diagnostics checklist (below); exit 1 if any FAIL
ciphy doctor --json
```

`doctor` checks (PROPOSED set, honest states PASS/FAIL/WARN only): config dir
exists & `config.json`/`keys.json` are `0600` · keypair present and matches
the registered device pubkeys · stored token accepted by `GET /me` · current
server `/healthz` + `/readyz` reachable · `outbox.json` queue depth (warn if
backlogged) · transport availability per `connections` (experimental
transports report WARN/unsupported, never PASS). A skipped check prints
`SKIPPED` with the reason — never counted as pass (same rule as `quality`).

## `connections`, `connect`, `network` — transports

```bash
ciphy connections list         # probe all candidates: name, ok?, latency, current?
ciphy connect --transport tor  [--proxy 127.0.0.1:9050]
ciphy connect --transport lan --endpoint http://192.168.1.20:8080
ciphy connect --transport ssh --endpoint user@host      # via system ssh binary; honest error if absent
ciphy network probe            # Health-probe reachable candidates, print scores
ciphy network info             # active transport, endpoint, stickiness/fallback state
```

| Transport | Status |
|---|---|
| `https`, `websocket`, `lan`, `ssh`, `tor`, `relay`, `offline` | Production (contract lines 85–91). `offline` always "works" (queues locally). |
| `quic` | ⚠ **EXPERIMENTAL** — capability-gated |
| `bluetooth`, `bluetooth-le` | ⚠ **EXPERIMENTAL** — capability-gated |
| `wifi-direct` | ⚠ **EXPERIMENTAL** — capability-gated |
| `vpn` | ⚠ **EXPERIMENTAL** — tun/tap detection + direct endpoint; honest fallback, not a tunnel guarantee |

Selection semantics (**LOCKED**, contract lines 95–97): probe candidates,
score by user priority then latency, stick to current unless it fails
(anti-flap: switch only if current unhealthy or a candidate is >2× better
for 3 probes). Exit: `connect` → `0` only if the chosen transport passes a
real `Health` probe; unavailable experimental transport → exit `1` with
`501 unsupported`-style message ("quic is not available in this build/
environment") — never a fake-connected success. `connections list` always
exits `0` (it is a report, not a connection attempt) unless probing itself
errors.

## `quality` (**LOCKED** flags)

```bash
ciphy quality                  # default gate set
ciphy quality --quick          # fast subset
ciphy quality --full           # everything
ciphy quality --security       # security-focused gates
ciphy quality --platforms      # cross-platform build/compat gates
```

Flags are mutually exclusive (combining → exit `2`). Reports land in
`quality/reports/latest/` (`summary.md`/`summary.json` + per-gate files) with
timestamp, commit hash, tool versions (contract lines 111–113). Statuses:
`PASS/FAIL/WARN/SKIPPED/NOT VERIFIED` — **SKIPPED is never reported as pass**.
Exit: `0` if no gate FAILs; `1` if any gate FAILs. Missing
`quality/quality-gates.yaml` → self-contained defaults run and the summary
says so (contract lines 108–110).

## `dev setup`

```bash
ciphy dev setup                # prepare a local dev environment (PROPOSED)
ciphy dev setup --server http://localhost:8080 --profile dev
ciphy dev doctor               # PROPOSED alias surface over `doctor` with dev checks
```

PROPOSED behaviour: create/point-to a `dev` server profile at a local
`ciphy-server` endpoint, generate dev device keys if absent, run `doctor`,
and print next steps (`ciphy register`/`login`, `make verify`). It must not
auto-register accounts against a non-dev server and must refuse
`--server` values that are not loopback/LAN unless `--force` is given
(PROPOSED safety). Exit: `0` when setup + checks pass; `1` on any failed
check (named, not summarised away).

## `update`, `uninstall`

```bash
ciphy update                   # check & (PROPOSED) apply a self-update if published
ciphy update --check           # report only; exit 0 even when a newer version exists
ciphy uninstall                # remove the ciphy binary; confirm prompt
ciphy uninstall --purge-config # also remove $CIPHY_HOME (keys/token/outbox) — explicit, destructive
```

Exit: `update` → `0` when up-to-date or update applied; `1` on download/
checksum failure (binary untouched). If the install method cannot
self-update, print that honestly + the manual upgrade path, exit `1` —
never fake success. `uninstall` without a TTY and without `--yes` → exit
`2` (refuses to guess); `--purge-config` additionally warns that device
keys are destroyed (re-login generates new ones; other devices keep working
via `devices revoke` cleanup).

## `export`

```bash
ciphy export --conversation <id> --out ./crew.json        # messages (+members) as JSON
ciphy export --conversation <id> --format md --out ./crew.md
ciphy export --account --out ./my-data.json               # me + conversations + saved/bookmarks (PROPOSED bundle)
```

Implemented as ordered REST reads paged per `API.md` §6 (`before_seq` walk),
written atomically to `--out` (temp file + rename, PROPOSED). E2EE exports
contain ciphertext + wrapped keys unless exported from a client that has
unwrapped locally — the file header/note must state which. Exit: `0` only
when the file is complete; `1` mid-export leaves no partial file at `--out`
(temp removed) and says so.

## `notify`

```bash
ciphy notify status            # local notification prefs + WS subscription state
ciphy notify on|off            # OS/local notifications for incoming events
ciphy notify test              # fire one local test notification
```

**Honest backing note:** the contract has no notifications REST endpoint;
notifications are driven by the WS event stream (`API.md` §7) and/or outbound
webhooks (§3.9). `notify` therefore manages *local* preferences only and
must not claim server-side push guarantees. Exit: `0` on success; `test`
exits `1` if the OS notification path is unavailable (prints why).

## `webhook` (+ inbound hook token)

```bash
ciphy webhook list                                     # GET /webhooks (secret never shown)
ciphy webhook add https://hooks.example.com/c --events message.created,file.uploaded [--secret-stdin]
ciphy webhook remove <webhook_id>
ciphy webhook test <webhook_id>                        # PROPOSED: trigger a test delivery if server supports one; else exit 1 "unsupported"
ciphy webhook hook-token                               # POST /hooks/token — raw token printed ONCE; warn to store it now
```

Exit: `0` success; `add` without `--events` → exit `2`. `hook-token`
re-issue invalidates the previous token per the server's rules (UNSPECIFIED
rotation semantics — flag if the server says otherwise); the command prints
the new token exactly once and never offers to re-display it.

## `plugin`

```bash
ciphy plugin list              # installed local plugins (name, version, path)
ciphy plugin info <name>
ciphy plugin add <path-or-url> # install (PROPOSED local copy path)
ciphy plugin remove <name>
```

**PLANNED/PROPOSED surface:** `internal/plugins` is owned by the
agentic-workflow-architect; the interface contract defines no plugin REST
API or install protocol. Until that lands, `list/info` report local state
honestly and `add/remove` either work on the local plugins dir only or exit
`1` with "plugin installs are not available in this build" — never a fake
success and never code execution from an unconfirmed source (confirm prompt
unless `--yes`, PROPOSED).

## `settings`

```bash
ciphy settings list            # all local settings (values; secrets redacted)
ciphy settings get ui.theme
ciphy settings set ui.theme dark
ciphy settings set net.transport tor          # preferred transport for `connect`
ciphy settings unset ui.theme
ciphy settings set notify.enabled false --server work   # per-server override (PROPOSED scoping)
```

Settings are local `config.json` keys (0600 file); setting a key the server
also owns (e.g. presence) must say which side wins (server state wins for
`presence`; local prefs otherwise). Exit: `0` success (prints effective
value); `2` on malformed key; unknown keys are stored verbatim (forward-
compat) but `list` marks unrecognised keys. No `settings` command may print
tokens or private keys — secret-named keys render as `•••`.

## Exit-behaviour summary

| Situation | Exit | Output |
|---|---|---|
| Success | `0` | Result on stdout (or raw JSON with `--json`) |
| API/domain error (400/401/403/404/409/410/429/500) | `1` | Server error text + HTTP status on stderr; auth hint on 401 |
| Unsupported/experimental transport or feature (501-class) | `1` | "unsupported in this build/environment" — never fake success |
| Usage error (bad/missing flag, password prompt without TTY) | `2` | Usage hint on stderr |
| `quality` any gate FAIL / `doctor` any check FAIL | `1` | Summary + report path (`quality/reports/latest/`) |
| Clean TUI/line-mode quit | `0` | — |

All commands must behave identically under pipes/redirects except the TUI
entry point, which degrades to line mode rather than hanging (LOCKED).
