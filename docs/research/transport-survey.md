# Transport Survey & Capability Assessment

Date: 2026-12-12. Companion to ADR-0004 and docs/compatibility-matrix.md.

## Production transports (implemented, conformance-tested)

| Transport | Mechanism | Notes |
|---|---|---|
| https | REST POST /transport/frame + long-poll /transport/poll | Loopback http allowed; remote http rejected unless allow_insecure |
| websocket | gorilla/websocket to /ws | Primary realtime path (client Syncer) |
| lan | https transport to a LAN/Tailnet address | Server stays authoritative; endpoint-only change |
| ssh | System `ssh -L` port-forward, length-prefixed frames | No remote shell execution, ever; argv-only exec |
| tor | Stdlib SOCKS5 client to local proxy 127.0.0.1:9050 | Proxy not bundled; honest failure offline |
| relay | https flavour flagged as server-routed | Same endpoint/token |
| offline | JSONL on-disk queues (0600) + flush-on-sync | Always available; durable across restarts |

## Experimental (honest placeholders — ErrUnsupported, Healthy=false)

- **QUIC**: no stdlib QUIC in Go; quic-go would add a large dependency and
  UDP/NAT realities (many networks block UDP) make it a poor *primary*
  transport for a server-authoritative messenger. Revisit when: (a) a
  maintained pure-Go QUIC stack is vendored, (b) measurable benefit over
  WebSocket/HTTP3 for our frame sizes is demonstrated. Plug-in point:
  `internal/transport/experimental.go` QUIC type.
- **Bluetooth Classic / BLE**: messaging fits BLE notification sizes poorly
  (MTU ~247B typical, throughput/latency tradeoffs), file transfer is
  impractical; more importantly Go has no portable BT stack — each OS needs
  native bindings (CoreBluetooth, BlueZ via dbus, Windows WinRT, Android
  APIs unavailable under Termux). Blocked on native components; classified
  EXPERIMENTAL/BLOCKED, not faked.
- **Wi-Fi Direct**: same native-API blockers per platform; additionally
  group-owner negotiation UX is a poor fit for a terminal tool. BLOCKED.
- **VPN**: detect-only. A VPN only routes traffic; Ciphy reaches the server
  over the tun interface via https/lan. Direct delegation exists
  (Metadata direct=1); tun enumeration is not implemented.

## Connection manager

`transport.Manager` probes health, ranks by user priority then latency,
and applies hysteresis (switch only when current is unhealthy or a
candidate is >3x better across 3 consecutive probes) to avoid flapping.
Exposed via `ciphersy connections|connect|network diagnose|benchmark`.
