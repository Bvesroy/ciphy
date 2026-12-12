# Ciphy Privacy Model

| Field | Value |
|---|---|
| Status | **PRELIMINARY — design-only, 2026-12-12.** Grounded in `interface-contract.md`, ADR-0003, `internal/core/core.go`. Describes what the *design* exposes; implementation must be checked against it. Ciphy makes **no** claim of metadata protection or anonymity — see Non-claims. |
| Rule | If a field is listed in §2, assume the server (and anyone who compromises/logs it) has it forever. E2EE (§3) protects message *bodies*, not this list. |

## 1. Data classes

| Class | Examples | Server-visible? |
|---|---|---|
| E2EE payload plaintext | body/text of `e2ee:true` conversations; encrypted file bytes | **No** (by design, if crypto implemented correctly) — server stores base64 ciphertext (`core.go:156-157`; `interface-contract.md:52`) |
| Non-E2EE payload plaintext | bodies of non-E2EE conversations, system messages from hooks | **Yes — plaintext on server** |
| Per-message AES keys | random 256-bit keys (ADR-0003) | Only wrapped form (`WrappedKeys`) |
| Private keys | device X25519/Ed25519 privates | **No** — never sent (`interface-contract.md:46`) |
| Passwords / raw tokens | credentials | No (Argon2id hash / SHA-256 hash at rest; raw password & token transit only) |
| **Metadata** | §2 — extensive | **Yes** |

## 2. What the server necessarily sees (even for E2EE)

From the locked types/routes alone:

- **Identity graph:** usernames, display names (`core.go:72-73`), user IDs,
  device IDs/names and all device **public keys** (directory exposure,
  `interface-contract.md:67`), account creation times.
- **Conversation graph:** kind, name, owner, full member list with roles,
  joined-at, ban/mute flags, `public` and `e2ee` flags (`core.go:117-127,106-112`).
- **Per-message metadata:** sender ID, conversation ID, server `Seq`,
  timestamps, `kind`, ciphertext **length**, `WrappedKeys` — i.e. the exact
  set of recipient *devices* per message (`core.go:149-159`), reply/forward
  pointers, scheduled-for times, edit/delete markers, reactions (emoji →
  users, `core.go:164`), and **mentions**: usernames the server itself
  extracts (`core.go:163`) — note mentions are derived server-side, so for
  E2EE conversations the *plaintext* mention targets must be either sent
  separately or absent; verify the implementation does not leak body-derived
  mentions for E2EE (audit F-17).
- **Files:** name, MIME, original/stored sizes, SHA-256 of stored stream,
  owner, conversation, chunk count, expiry, download counter
  (`core.go:175-193`) — for encrypted files the *bytes* are ciphertext but
  the name/metadata are plaintext to the server.
- **Presence & activity:** `Presence{status,last_seen}` (`core.go:228-232`),
  typing events over WS, read receipts (`read {seq}`), connection times/IPs
  as logged by transports (log policy unspecified — verify).
- **Social graph actions:** blocks, reports (incl. reason text,
  `core.go:222`), invites (creator, uses, expiry), saved/bookmarked message IDs.
- **Machine channels:** webhook URLs + event subscriptions, hook `source`
  strings and posting times, federation sender/target mappings.
- **Admin surface:** audit events (`core.go:207-214`), moderation reports,
  disabled accounts.

Correlating the above yields who talks to whom, when, how often, how much,
in which groups, on which devices — the standard messenger metadata set.
**Sealed sender is absent by design in v1**: the server must know sender
and conversation to route, sequence (`Seq`), and authorize. Any future
metadata protection (sealed sender, padding, private contact discovery)
needs its own ADR and must not be back-claimed onto v1.

## 3. What E2EE does and does not hide

Does (design intent, ADR-0003): message/file body plaintext from the
server, from network observers, and from other devices not in the wrap set.

Does **not**: anything in §2; plaintext length (ciphertext length ≈
plaintext length, no padding specified); which devices received a copy;
whether content is E2EE at all (`Encrypted` flag is server-visible,
`core.go:157`); content of non-E2EE conversations (plaintext server-side —
UI must label conversations whose `e2ee` is false, and `public` rooms must
never be presented as private).

Search note: search over E2EE messages happens locally on clients only
(`interface-contract.md:53`). Server-side search endpoints therefore apply
to non-E2EE content — and a client that ships E2EE plaintext to the server
query would silently void E2EE; verify no such path exists.

## 4. Transport privacy differences (contract transports)

Server is authoritative over every transport ("whether reached via LAN or
internet; LAN transport just changes endpoint", `interface-contract.md:86-87`;
ADR-0004). Transport choice changes *network-observer* exposure, **never**
server exposure (§2 always applies):

| Transport | Hides from LAN/network observer | Still exposes | Contract caveats |
|---|---|---|---|
| `https` | Content + tokens from passive network attackers (TLS); endpoint is the server hostname | To server: everything in §2 + client IP. To network: server identity, timing, sizes | TLS is *not* E2EE (`interface-contract.md:57-58`); verify fail-closed cert validation |
| `websocket` (`wss`) | Same as https | Same as https; typing/presence events flow here | `?token=` in URL risks log/history leakage (`authentication.md §3`) |
| `lan` | Nothing extra — it is a direct endpoint on the local network | If plain HTTP: **tokens + non-E2EE plaintext readable by any LAN observer**; observer also learns the (likely home/self-hosted) server address and usage times | Contract says "plain HTTP(S)" (`interface-contract.md:86-87`). Recommendation: HTTPS-only on LAN; HTTP only with explicit user opt-in + warning (audit F-18) |
| `ssh` (port-forward via system `ssh`) | Traffic between client and SSH host hidden from LAN observers; server sees the SSH host as the client source | SSH host operator sees destination + timing/size metadata; server still sees §2 | Honest error if `ssh` binary absent (`interface-contract.md:88`); host-key verification is the user's ssh config — do not claim otherwise |
| `tor` (SOCKS5, default `127.0.0.1:9050`) | Client IP hidden from the Ciphy server | Tor guard/exit path sees destination (exit sees plaintext if the Ciphy leg is not TLS — use https-over-tor); timing/size correlation still possible; a local Tor proxy is trusted locally | Hides *where you connect from*, not *what the server learns* (§2 unchanged) |
| `relay` | No additional privacy — "same endpoint as https but flagged" (`interface-contract.md:90-91`) | Same as https | Flagged ≠ private; document honestly |
| `offline` | No network at all while queued | Queued payload at rest in `outbox.json` — local filesystem exposure; server learns everything on later sync | Always-conforming local queue (`interface-contract.md:91-92`); treat outbox file like vault-adjacent data |
| `quic`, `bluetooth(-le)`, `wifi-direct`, `vpn` | **Unsupported/experimental — no privacy claim** | — | Honest `ErrUnsupported` (ADR-0004); VPN mode is tun/tap detection + direct endpoint, not a privacy tunnel (`interface-contract.md:92-94`) |

Downgrade rule: automatic transport switching (anti-flap hysteresis,
`interface-contract.md:95-97`) must never silently fall back from
https/tor/ssh to plain-HTTP LAN. If it can, that is a finding, not a feature.

## 5. Local privacy (client side)

- `~/.ciphy` (`config.json`, `keys.json`, `outbox.json`): 0600 for config/keys
  (`interface-contract.md:102-104`); outbox mode unspecified — verify it
  gets the same treatment, since queued plaintext may sit there.
- 0600 protects against other local users, not against the OS user account
  holder, malware-as-user, cloud-synced home dirs, or unencrypted backups.
  Full-disk encryption and encrypted backups are the user's layer
  (`key-management.md §7`).
- Non-TTY line mode fallback (`interface-contract.md:103-104`) must not echo
  passwords/tokens to terminal scrollback or logs.

## 6. Legacy Android privacy (preserved system — separate promises)

The legacy app strips EXIF/metadata on-device and signs manifests locally
(`README.md:9,24-25`), but its delivery adapters route through Firestore,
S3-compatible stores, Gmail, Telegram, WhatsApp, Messenger, Matrix, SMTP
(`README.md:29-32`) — each of those intermediaries sees its own transport
metadata, and `README.md:73` already concedes providers observe timestamps,
sizes, and account endpoints. `firestore.rules` applies schema/owner rules
(lines 229-412) but Firestore as a service necessarily sees account/auth and
object metadata. **None of the Go privacy statements above apply to legacy
flows and vice-versa**; do not merge the two stories in user-facing docs.

## 7. Non-claims (privacy)

- No anonymity, no sealed sender, no metadata/traffic-analysis resistance.
- No protection against a malicious/compelled server operator beyond E2EE
  body confidentiality against *passive storage* (active key substitution
  defeats even that — `threat-model.md §5.2`).
- Tor/SSH/LAN choices shift *network* observers; the server always learns §2.
- "Private" conversation flags (`room_private`, `core.go:41`) mean
  membership-gated, **not** server-blind, unless also `e2ee`.

## 8. Re-verification checklist (post-integration)

Server payloads for E2EE events carry ciphertext only; mention extraction
does not read E2EE bodies; webhook event payloads exclude E2EE plaintext
(they must — server has none — verify they also exclude non-E2EE bodies
unless the webhook owner configured that knowingly); `?token=` redaction in
logs; LAN-HTTP gating; outbox file mode; presence visibility scope.
OPEN-VERIFY until checked (F-17/F-18).
