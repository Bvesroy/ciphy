# Ciphy Plugin SDK

Plugins extend Ciphy without recompiling it. A plugin is any **executable**
in `~/.ciphy/plugins/` (or `$CIPHY_HOME/plugins/`). There is no plugin
marketplace in v1 (planned; see final report) — install is "drop an
executable in the directory".

## Protocol (JSON-lines over stdio)

For each event, Ciphy runs the plugin once, writes one JSON line to its
stdin, and reads stdout lines until EOF (10s timeout, 1 MiB output cap):

```json
{"event":"message.created","data":{...},"timestamp":"2026-12-12T00:00:00Z"}
```

- `event`: e.g. `message.created`, `message.deleted`, `file.uploaded`,
  `user.joined` (see `ciphy plugin --help` for the live list).
- `data`: event payload (full `core.Message` JSON for message events).
- Reading replies: anything on stdout is captured as the plugin result;
  non-zero exit marks that plugin failed (others still run).

Invoke manually:

```bash
ciphy plugin list
ciphy plugin run message.created '{"text":"ping"}'   # test-payload a plugin
```

## Example plugin (Python)

```python
#!/usr/bin/env python3
import json, sys
line = sys.stdin.readline()
ev = json.loads(line)
msg = (ev.get("data") or {}).get("message") or {}
body = msg.get("body", "")
if "deploy" in body:
    print(json.dumps({"ack": msg.get("id"), "action": "deploy-noted"}))
```

## Security model

Plugins run with the user's privileges — **only install plugins you trust**,
exactly like shell scripts. Ciphy itself: execs argv directly (never
`sh -c`), validates the plugin path is inside the plugins dir, passes a
minimal environment (PATH, HOME, CIPHY_HOME), and caps time/output. Plugins
cannot call Ciphy APIs back in v1 (no RPC channel); they observe and ack.

## Webhooks (server-side, no plugin needed)

```bash
ciphy webhook add https://example.com/hook --events message.created,file.uploaded
ciphy webhook list
ciphy webhook remove <id>
```

Server POSTs JSON `{event, message, timestamp}` with header
`X-Ciphy-Signature: hex(hmac-sha256(secret, body))` (secret generated
server-side when omitted, never returned after creation). Inbound:
`ciphy notify --conv <id> "build 42 passed"` posts to your personal hook URL
(mint one with `ciphy` token flow / `POST /hooks/token`) — built for Git/CI
notifications; see `docs/api/API.md`.
