# Ciphy User Manual

Ciphy is a terminal messenger with a self-hostable server. The same binary
talks to your server over HTTPS/WebSocket (or LAN/SSH/Tor).
This manual covers the CLI (`ciphy`). The preserved Android CipherRelay app
in `app/` is a separate product with its own README section.

## Install

macOS/Linux/Termux:

```sh
curl -fsSL https://raw.githubusercontent.com/Bvesroy/cipher/main/install.sh | sh
```

Windows PowerShell:

```powershell
irm https://raw.githubusercontent.com/Bvesroy/cipher/main/install.ps1 | iex
```

Or from source: `go build -o ~/.local/bin/ciphers ./cmd/ciphers` (repo root).

## First run

```bash
ciphy                              # opens the interactive UI (TUI, or line mode when piped)
ciphy server add http://127.0.0.1:8787
ciphy register alice               # prompts for password if not given
ciphy login alice
ciphy whoami
```

Passwords are never sent in plaintext beyond TLS to your server; the server
stores only Argon2id hashes. Device keys (X25519/Ed25519) are generated on
this device and never leave it (`~/.ciphy/keys` vault, mode 0600).

## Messaging

```bash
ciphy msg @bob "hello"             # DM (find-or-create), optionally --encrypt for E2EE DMs via group flow
ciphy chat @bob                    # open conversation (TUI/line)
ciphy conversations                # numbered list
ciphy history 1                    # recent messages
ciphy group create devs --member @bob --member @carol
ciphy group create secret --e2ee --member @bob
ciphy channel create announcements --public
ciphy group invite <id>            # prints an invite code
ciphy group join <code>
ciphy search "keyword"             # server search (plaintext conversations only)
```

Message actions: `edit`, `delete`, `pin`, `react <emoji>`, `save`/`bookmark`
(+ `saved`, `bookmarks` lists), `export <conv>` (local decryption for E2EE).
Scheduling: `ciphy msg @bob "later" --at "2026-12-13T09:00:00Z"` if your
build exposes `--schedule` (check `ciphy msg --help`). Typing indicators and
presence ride the WebSocket; read receipts via `ciphy read`/automatic in TUI.

## E2EE conversations

Groups created with `--e2ee` encrypt every message to each member device
(per-message keys wrapped with X25519+HKDF, AES-256-GCM payloads). The
server stores only ciphertext. Search over E2EE happens locally
(`ciphy export`, local cache) — the server cannot search what it cannot read.
There is no ratchet forward secrecy in v1 (see docs/security/cryptographic-design.md).

## Files

```bash
ciphy send @bob ./report.pdf
ciphy send @bob ./project-dir/        # directories transfer as .tar.gz
ciphy files list
ciphy files preview <id>              # text files, 64 KiB cap
ciphy download <id> [dest]            # integrity-verified (SHA-256)
```

Transfers are chunked, resumable (re-running `send` skips chunks the server
already has), streaming (bounded memory), and expire per server policy.

## Connections & transports

```bash
ciphy connections                   # transports + capabilities + health probes
ciphy connect --auto                # pick best healthy transport
ciphy connect --lan | --ssh | --tor | --websocket | --offline
ciphy network diagnose              # capability + probe report
ciphy network benchmark             # latency probes
ciphy doctor                        # config/keys/server/transports/disk checks
```

Production transports: https, websocket, lan, ssh (port-forward via your
OpenSSH), tor (local SOCKS5 proxy), relay, offline queue. QUIC, Bluetooth,
Bluetooth LE, Wi-Fi Direct are **experimental and report unsupported**
honestly; VPN is detect-only. The server stays authoritative on every
transport — LAN/SSH/Tor only change how you reach it.

## Devices, blocking, safety

```bash
ciphy devices list|add|revoke <id>
ciphy keys show|pair
ciphy block @user · ciphersy unblock @user · ciphersy blocks
ciphy report <target-id> "reason"
ciphy presence away|online|dnd
```

## Servers & self-hosting

```bash
ciphy server list|add|use|remove|connect
cipherserver -addr :8787 -data ./ciphy-data   # your server (SQLite inside)
```

See `infra/self-host.md` and `docker-compose.yml`. Put TLS in front
(reverse proxy) for anything beyond localhost/LAN.

## Troubleshooting

Start with `ciphy doctor`, then `ciphy network diagnose`. Offline messages
queue in `~/.ciphy/outbox.json` and flush automatically on the next
successful command. Set `CIPHY_NO_TUI=1` for line mode everywhere, or
`NO_COLOR=1` to disable colors. Full command reference: `docs/api/cli-reference.md`.

## More commands (Cycles B–E)

```bash
ciphy pins <conv>                       # pinned messages only
ciphy scheduled list                    # your future scheduled messages
ciphy scheduled cancel <message-id>     # deliver it now instead
ciphy msg @bob "fwd" --forward <id>     # forward a message
ciphy msg @bob "secret" --e2ee          # fresh E2EE DM thread with @bob
ciphy send @bob ./file.pdf --expire-hours 48
echo logs | ciphy paste --to @bob       # attach stdin as a file message
ciphy paste --to @bob ./snippet.go
ciphy search-local "keyword"            # search local cache (works for E2EE; populated by history/chat)
ciphy export <conv> --context 4000      # bounded transcript for LLM/context use
ciphy voice --to @bob                   # record via ffmpeg or CIPHY_VOICE_CMD (see --help)
ciphy who                               # presence list
ciphy read-all                          # mark everything read
ciphy backup create ~/ciphy-backup.tar.gz   # config + device keys + outbox (KEEP ENCRYPTED)
ciphy backup restore ~/ciphy-backup.tar.gz  # --force to overwrite
ciphy admin audit | reports | resolve <id> resolved | disable @user
ciphy webhook-test <webhook-id>
curl http://yourserver/metrics          # Prometheus exposition (protect it!)
```

Interrupted downloads resume automatically when a chunk-aligned
`<dest>.part` file exists (unencrypted files; SHA-256 verified at the end).

## Code rooms (password-code encrypted rooms)

Anyone with the room code can join and decrypt — no prior device pairing needed:

```bash
ciphy room create secretnest --code "correct horse battery staple"   # prompts if omitted
# -> prints the room ID; share ID and code through separate channels
ciphy room join <room-id> --code "correct horse battery staple"
ciphy msg <room> "hello"        # encrypted with the room key (Argon2id-derived)
ciphy history <room>            # decrypted locally; server only stores ciphertext
```

The server stores the ciphertext, a public salt, and a one-way verifier hash — never the code itself. Wrong codes are rejected (401) and join attempts are rate-limited. Use a 12+ character passphrase: a leaked verifier allows offline brute-force of weak codes. Leaving a room doesn't revoke code knowledge for already-captured ciphertext — rotate by creating a new room. In the TUI, opening a code room prompts for the code (masked); the derived key is cached in your vault (`0600`).

## Accounts: passwords, public accounts, guests, connect passwords

`ciphy` with no arguments opens the TUI. If you're not signed in it shows a
welcome screen: **Log in**, **Sign up**, or **Continue as guest**.

- **Sign up** — username + password (10+ chars). Two optional extras:
  - *No password* (blank password = public throwaway account): your device
    token is the only credential; losing this device's config loses the account.
  - *Connect password* (optional second secret): only people who enter this
    code can find you in search or start a DM with you. Share it privately
    with people you want to reach you. Independently protected from your
    login password.
- **Guest** (temporary account): instant `guest-xxxxxx` ID, no password,
  expires after 24 hours (server-side), then it's tombstoned.
- **Search people**: in the TUI press `ctrl+k`, type a username; online
  status dots show who's around. Protected users appear only when you
  search their exact username with their connect code — starting the chat
  then prompts for that code (CLI: `ciphy contacts <name> --connect-code …`,
  and DM commands prompt automatically on a 403).
- CLI equivalents: `ciphy register <name>` (see `--help` for
  `--no-password` / `--connect-code`), `ciphy guest`, `ciphy login <name>`.
