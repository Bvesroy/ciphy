# Compatibility Matrix

Honest status as of 2026-12-12. "Verified" means actually run on this host
this session; everything else is labeled NOT VERIFIED / manual-required.
Cross-compilation success does not imply runtime compatibility (spec §8.6).

## Platforms

| Platform | Build (CI cross-compile) | Runtime test | Notes |
|---|---|---|---|
| macOS ARM64 | Mandatory (ci.yml matrix) | **Verified** — go build/test on darwin/arm64 host this session; live server+CLI smoke | Primary dev host |
| macOS AMD64 | Mandatory (CI) | NOT VERIFIED locally (CI only) | |
| Linux AMD64 | Mandatory (CI) | NOT VERIFIED locally (CI only) | Docker images build the same binaries |
| Linux ARM64 | Mandatory (CI) | NOT VERIFIED locally | Termux uses this target |
| Windows AMD64 | Mandatory (CI) | NOT VERIFIED locally | PowerShell installer path; cgo-free pure-Go deps chosen for this |
| Windows ARM64 | Build where deps permit (release.yml, non-blocking) | NOT VERIFIED | Best-effort |
| Android Termux ARM64 | Mandatory (GOOS=linux/arm64) | NOT VERIFIED on device — manual-required | Termux limitations: no systemd (run server in foreground/tmux), no native Android Bluetooth/Wi-Fi-Direct APIs from Go, $PREFIX paths for install dir |
| Android Termux ARM (32-bit) | Where feasible | NOT VERIFIED | modernc-sqlite supports arm; untested |
| Android (native app) | Preserved legacy app (`app/`) | NOT VERIFIED (no SDK/emulator on host) | See initial-repository-audit.md |

## Transports per platform

| Transport | macOS | Linux | Windows | Termux | Hardware/deps |
|---|---|---|---|---|---|
| https / websocket / relay | Production | Production | Production | Production | Server reachable; TLS cert for remote https |
| lan | Production | Production | Production | Production | Same Wi-Fi/LAN segment |
| ssh | Production | Production | Production | Production | OpenSSH client on PATH; reachable sshd |
| tor | Production* | Production* | Production* | Production* | *Requires local Tor SOCKS5 (not bundled) |
| offline | Production | Production | Production | Production | Local disk only |
| vpn | Experimental (detect-only) | Experimental | Experimental | Experimental | External VPN client |
| quic | Experimental (unsupported) | Experimental | Experimental | Experimental | No QUIC stack vendored |
| bluetooth / bluetooth-le | Experimental (unsupported) | Experimental | Experimental | Experimental (Android APIs unavailable in Termux) | OS BT stack + native bindings absent |
| wifi-direct | Experimental (unsupported) | Experimental | Experimental | Experimental | Native APIs absent |

Manual/hardware tests still required before claiming more: Termux on-device
run, Windows PowerShell install on a real Windows box, Tor end-to-end
through a .onion-free server hop, Wi-Fi hotspot LAN between two devices.

## Update 2026-12-12 (phone verification)

- **Android Termux ARM64: VERIFIED on Samsung Galaxy F23 (SM-E236B, Android 14)**
  via adb: linux/arm64 binary executed both as shell user
  (`/data/local/tmp/ciphers`) and inside the Termux app context
  (`run-as com.termux`, binary in Termux prefix). Verified flows:
  register, DM send/receive, line-mode chat, file send, paste, status —
  against a Mac-hosted server over LAN (10.95.152.0/24).
  Found+fixed: temp-dir resolution (no /tmp on Android).
  Not verified on device: voice recording (needs mic permission grant),
  Bubble Tea TUI rendering (needs interactive Termux session), Bluetooth/Wi-Fi Direct (unsupported by design).
