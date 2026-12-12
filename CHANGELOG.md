# Operations CHANGELOG

Device/infra changes that must be re-applied on a fresh machine. App releases live in GitHub Releases.

## 2026-12-13 — Stable phone connectivity via Tailscale
- Mac: Tailscale already installed/authed (`bhaveshs-macbook-air.tail8ba308.ts.net`, 100.113.47.56). Phone app installed/authed (`galaxy-f23-5g`, same tailnet).
- Ciphy server bound `:8080` (0.0.0.0) under launchd: `~/Library/LaunchAgents/com.ciphersy.server.plist` — label from cli dir name — RunAtLoad + KeepAlive, wrapped in `caffeinate -s`, logs to `~/ciphy-data/server.log`. Re-apply on a fresh Mac by re-creating that plist (binary `~/.local/bin/cipherserver`, data `~/ciphy-data`) + `launchctl bootstrap gui/$UID <plist>`.
- `tailscale serve --bg 8080` enabled: `https://bhaveshs-macbook-air.tail8ba308.ts.net/` → `http://127.0.0.1:8080`. Re-run after reboot only if `tailscale serve status` shows it gone.
- Phone Termux config server = `https://bhaveshs-macbook-air.tail8ba308.ts.net` (set via `ciphy server use …`). NOTE: switching server clears the stored token (`ciphy server use`); re-login after switching.
- Android DNS: pure-Go resolver can't use Android netd; Ciphy's client/transport dialers query Tailscale DNS (100.100.100.100) directly on Android (`internal/androiddns`). No user action needed.
- Android binaries must be PIE (`GOOS=android`); desktop Linux assets stay static ET_EXEC. Installer auto-selects Android assets in Termux.
- ACL (manual step in tailscale.com/admin): restrict `8080`/`443` (serve) to owned devices — snippet in the final report of this change; apply via Admin Console → Access controls if desired.

## Re-run on a fresh machine (checklist)
```bash
brew install tailscale        # then: open Tailscale app / `tailscale up`, sign in, enable MagicDNS
curl -fsSL https://raw.githubusercontent.com/Bvesroy/ciphy/main/install.sh | sh   # exact spelling: c-i-p-h-y
mkdir -p ~/ciphy-data
caffeinate -s ~/.local/bin/cipherserver -addr :8080 -data ~/ciphy-data &   # or install the LaunchAgent above
tailscale serve --bg 8080
ciphy server use https://<hostname>.<tailnet>.ts.net && ciphy register <user>
```
