# Ciphy Transport Architecture

Status: bound by `internal/transport/transport.go` (locked), the transport
contract in `interface-contract.md:83-97`, and ADR-0004. At writing time only
`transport.go` existed on disk; the concrete transports, registry, manager
and capabilities files (`https, websocket, lan, ssh, tor, offline,
experimental, registry, manager, capabilities`) are assigned to the
networking/backend lane and are **PLANNED** until merged. Nothing below
claims a concrete transport has been tested.

## 1. The abstraction (locked)

```go
// transport.go:13-20
type Transport interface {
    Name() string
    Start(ctx context.Context) error
    Stop(ctx context.Context) error
    Connect(ctx context.Context, target Endpoint) (Connection, error)
    Send(ctx context.Context, conn Connection, data []byte) error
    Health(ctx context.Context) HealthStatus
}
```

Supporting locked types:

- `Endpoint{Address string, Metadata map[string]string}` — address semantics
  are transport-specific: URL for https/wss, host:port for lan/ssh/tor,
  server name for relay (`transport.go:22-27`).
- `Connection` — `Send`, blocking `Recv`, `Close`, `Remote`
  (`transport.go:31-36`). `Recv` blocks until a frame arrives or ctx/conn ends.
- `HealthStatus{Healthy, Latency, Detail, CheckedAt}` — a point-in-time probe
  result, not a promise (`transport.go:38-44`).
- `Capability{Transport, Status, Platforms, Permissions, Hardware,
  Dependencies, Limitations, Tested}` where `Status` ∈
  `production|experimental|unsupported` (`transport.go:46-59`).
- Every implementation **must pass the shared conformance suite**
  (`conformance_test.go`, referenced at `transport.go:3-4`). A transport that
  cannot run the suite (no hardware, no platform API) reports
  `unsupported` — it does not skip silently (see ADR-0005 on SKIPPED ≠ PASS).

The payload on a `Connection` is opaque `[]byte`. Transports do not parse
`core.Event`, do not know what a conversation is, and do not retry semantics
of their own choosing: reliability policy lives in the client/store layers
(protocol-design.md §4). This framing is what makes "transport never imports
messaging" enforceable.

## 2. Component diagram

```mermaid
flowchart TB
  subgraph client [Client side]
    MSG[messaging / client<br/>depends on interfaces only]
    MGR[Connection Manager<br/>probe · score · anti-flap]
    REG[Registry<br/>name → Transport + Capability]
    MSG --> MGR
    MGR --> REG
    subgraph prod [Production transports]
      HTTPS[https<br/>REST client]
      WS[websocket<br/>gorilla/websocket]
      LAN[lan<br/>HTTP(S) to LAN address]
      SSH[ssh<br/>system ssh -L forward]
      TOR[tor<br/>SOCKS5 → local proxy]
      RELAY[relay<br/>server-routed, https endpoint flagged]
      OFF[offline<br/>outbox queue]
    end
    subgraph exp [Experimental — capability-gated, honest unsupported]
      QUIC[quic]
      BT[bluetooth / bluetooth-le]
      WIFI[wifi-direct]
      VPN[vpn detect-only]
    end
    REG --> prod & exp
  end
  SRV[(Ciphy Server<br/>authoritative on every transport)]
  HTTPS & WS & LAN & SSH & TOR & RELAY -->|bytes| SRV
  OFF -.->|queued locally, flushed via<br/>a real transport later| OUT[(outbox.json)]
  classDef exp fill:#f8d7da,stroke:#999,stroke-dasharray:5 5
  class QUIC,BT,WIFI,VPN exp
```

## 3. Transport matrix (honest status)

| Name | Status | What it actually is | Honest limits |
|---|---|---|---|
| `https` | production | REST client transport to the server (`interface-contract.md:85`) | TLS is hop security, **not** E2EE (`interface-contract.md:57-58`). |
| `websocket` | production | `GET /ws` frames carrying `core.Event` (gorilla/websocket, ADR-0001) | Bearer via header preferred; `?token=` also accepted (`interface-contract.md:81`) — query tokens leak into logs/proxies; document the risk wherever documented. |
| `lan` | production | Plain HTTP(S) to the server's LAN address; *"just changes endpoint"* (`interface-contract.md:86-87`) | No different authz, no peer-to-peer mode. Server remains authoritative. |
| `ssh` | production* | Port-forward via the **system `ssh` binary** (`interface-contract.md:88`) | *Production-shaped but environment-dependent: honest error if `ssh` is absent from PATH. Ciphy does not implement an SSH client. |
| `tor` | production* | SOCKS5 dialer to a **local Tor proxy**, default `127.0.0.1:9050` (`interface-contract.md:89`) | *Assumes an externally-running Tor. Ciphy does not bundle/run a Tor daemon. No onion-service hosting claim. |
| `relay` | production | Same endpoint as https but flagged server-routed (`interface-contract.md:90`) | Not a separate network; do not market as anonymising. |
| `offline` | production | Local queue: `Send` enqueues to the outbox file, `Recv` returns queued inbound; *"always-conforming"* (`interface-contract.md:90-92`) | Delivers nothing by itself. A message is only `queued` until another transport carries it (client-architecture.md §6). |
| `quic` | **experimental / unsupported where unavailable** | — | No stdlib QUIC (ADR-0001/0004). Capability-gated; must return `core.ErrUnsupported` with a named reason rather than pretending. |
| `bluetooth`, `bluetooth-le` | **experimental / unsupported where unavailable** | — | Platform/hardware/permission dependent; recorded in the capability matrix with `Tested` left honest (`transport.go:50-59`). |
| `wifi-direct` | **experimental / unsupported where unavailable** | — | Same as above. |
| `vpn` | **detect-only** | Detection of tun/tap interface + direct endpoint (`interface-contract.md:93-94`) | Ciphy does not create VPN tunnels. If no supported route exists: fall back / report honestly. |

"Production" above means *the contract intends these to work*, per
ADR-0004's roadmap. It is not a test-pass claim: each transport's
`Capability.Tested` field must say what was actually verified, on which
platform, or remain empty.

## 4. Connection manager (locked policy)

From `interface-contract.md:95-97`:

1. Probe `Health` of candidates.
2. Score by **user priority first, then latency**.
3. **Stickiness / anti-flap hysteresis:** stay on the current transport
   unless it becomes unhealthy, *or* a candidate is >2× better for
   **3 consecutive probes**. A single fast probe never causes a switch.
4. On failure of the active transport, fall to the next-best healthy
   candidate; if none is healthy, the offline queue absorbs sends.

Normative details the manager owner must still pin down (PLANNED, not
locked): probe interval, probe timeout, WS-vs-REST health source
(`/healthz` reachability), and whether `offline` participates in scoring
(it must not outrank a healthy network transport — it is the floor, not a
candidate).

```mermaid
stateDiagram-v2
  [*] --> Probing: start / reconnect
  Probing --> Connected: best healthy candidate (priority, then latency)
  Probing --> Queuing: no healthy candidate
  Connected --> Connected: candidate >2x better ×3 probes → switch (hysteresis)
  Connected --> Probing: current unhealthy / connection error
  Queuing --> Probing: periodic re-probe / user retry
  Queuing --> Connected: healthy candidate found → flush outbox in Seq order of enqueue
```

## 5. Dependency rules (normative)

| # | Rule | Evidence |
|---|---|---|
| T1 | `internal/transport` never imports `messaging`, `client`, `server`, `store`, `tui`, or `cli`. `transport.go` itself imports only `context`+`time`. | `transport.go:1-10` |
| T2 | Messaging/client code depends on `Transport`/`Connection` interfaces, never concrete types. Concrete wiring only in composition roots (`cmd/ciphy`, manager construction). | `transport.go:2-4` |
| T3 | Transports carry opaque bytes; no transport parses JSON, `core.Event`, or routes. Framing (length prefix / WS frames / HTTP bodies) is the transport's only job. | Locked interface shape (`[]byte` everywhere). |
| T4 | Unsupported ⇒ `ErrUnsupported`-style failure with a named reason, wrapped `core.ErrUnsupported` where the implementation reports through core errors (`transport.go:46-49`). Note the direction: a *concrete transport file* returning `core.ErrUnsupported` imports `core` — that is permitted; importing `messaging` is not. The locked `transport.go` deliberately does not import `core`, so the capability/error glue belongs in the concrete files/registry, reviewed against T1. | `transport.go:46-49`; `core.go:266,286-287` (501) |
| T5 | No transport may weaken server authority: lan/ssh/tor/relay change *how bytes arrive*, never *what the server checks*. | ADR-0004; `interface-contract.md:86-87` |
| T6 | Experimental transports are capability-gated in UI/CLI: a user must be able to see `experimental`/`unsupported` + limitations from `Capability` before selecting one. | `transport.go:50-59` fields exist for this purpose. |

## 6. Conformance expectations (for the test owner)

Every production transport must pass the shared suite: Start/Stop idempotence,
Connect→Send→Recv round-trip, Recv unblocks on ctx cancel and on Close,
Health shape (CheckedAt set, Latency measured not zero-faked), honest error
when the peer/tool is absent (ssh binary missing, Tor proxy refused).
Experimental transports must instead prove: `Capability.Status` is
truthful, `Connect` fails with the unsupported error and reason, and the
manager skips them without failing the whole connection attempt. A
transport that cannot be exercised on the CI platform reports
**SKIPPED with reason** in the quality gate — never PASS (ADR-0005).

## 7. Open questions

1. Probe interval/timeout and the exact ">2× better" metric (latency only, or
   latency+error rate?) — manager owner to lock in code + test.
2. WS reconnect: who owns resync — transport `Recv` error surfaces upward;
   the client owns history resync by Seq (protocol-design.md §4.3).
3. QUIC adoption criteria: which library, what license, what platforms —
   requires its own ADR before `quic` leaves experimental (ADR-0001 deferred
   it for lack of stdlib support).
4. Bluetooth/WiFi-Direct: which platform APIs, pairing/permission UX, and
   what a "connection" even means store-and-forward-wise — all PLANNED
   beyond capability reporting. Do not design them in prose here prematurely.
