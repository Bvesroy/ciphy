# Swarm Triage — Feature Classification (2026-12-12)

Classification per spec Part 13, based on code + tests at handoff.

| Feature area | Class | Evidence |
|---|---|---|
| CLI commands (msg/chat/groups/files/devices/etc.) | IMPLEMENTED AND VERIFIED | `go test ./...`; live smoke (register/msg/file/E2EE group) |
| Interactive TUI + line mode | IMPLEMENTED BUT NOT FULLY VERIFIED | Line mode smoked; Bubble Tea path needs a real-TTY manual pass |
| Server auth/devices | IMPLEMENTED AND VERIFIED | server tests + smoke |
| DM/group/channel/community messages, edit/delete/pin/react/read/search/save/bookmark/schedule | IMPLEMENTED AND VERIFIED | server+e2e+repro suites |
| Presence/typing, blocks, reports, moderation, invites, audit | IMPLEMENTED AND VERIFIED | server tests |
| File transfer (chunked/resume/integrity, dir→tar.gz, preview) | IMPLEMENTED AND VERIFIED | server/e2e/repro + smoke (200KB, cmp) |
| E2EE messages + encrypted files | IMPLEMENTED AND VERIFIED* | e2e scenario 8 + CLI group smoke; *no forward secrecy (ADR-0003) |
| Transports https/ws/lan/ssh/tor/relay/offline + manager | IMPLEMENTED AND VERIFIED | conformance suite; ssh/tor need live-infra manual tests |
| Federation v1 (HMAC ingest + discovery) | PARTIALLY IMPLEMENTED | Endpoint works; shared-secret trust, no per-server keys |
| Plugins (external executables) + webhooks/hooks | IMPLEMENTED AND VERIFIED | plugin tests; webhook dispatch async best-effort |
| Quality gates/hooks/CI/installers/Docker/SBOM | IMPLEMENTED AND VERIFIED (gates run locally; OSV/trivy/gosec = NOT VERIFIED when binaries absent) | `ciphy quality` reports |
| QUIC, Bluetooth/BLE, Wi-Fi Direct | EXPERIMENTAL (honest unsupported) | experimental.go + capability matrix |
| VPN transport | EXPERIMENTAL (detect/delegate only) | experimental.go |
| Plugin marketplace, voice notes, bridges, PostgreSQL backend, multi-server identity | PLANNED | Not implemented; documented as such |
| Android app changes | None (preserved) | NOT VERIFIED on this host (no SDK) |

## Cycle B–E reclassification (2026-12-12, later same day)

| Feature | Class | Evidence |
|---|---|---|
| Pins list (?pinned=1) + `ciphy pins` | IMPLEMENTED AND VERIFIED | extra_test.go TestPinsList; live smoke |
| Scheduled list/cancel + CLI | IMPLEMENTED AND VERIFIED | TestScheduledCancel; live smoke |
| Paste (stdin/file shares) | IMPLEMENTED AND VERIFIED | live smoke Mac + F23 Termux |
| Local cache + search-local + export --context | IMPLEMENTED AND VERIFIED | cachePutDecrypted on history; live search across convs |
| Typing indicators (TUI frame + relay) | IMPLEMENTED AND VERIFIED | TestTypingFrameDelivered; live poll delivery |
| Backup/restore | IMPLEMENTED AND VERIFIED | cli backup_test roundtrip; live restore whoami |
| Presence list + `who` | IMPLEMENTED AND VERIFIED | TestPresenceList; live who |
| Webhook test dispatch | IMPLEMENTED AND VERIFIED | TestWebhookTestDispatch (HMAC verified) |
| Read-seq endpoint | IMPLEMENTED AND VERIFIED | TestReadSeqEndpoint |
| Admin CLI (audit/reports/resolve/disable) | IMPLEMENTED AND VERIFIED | live audit listing |
| Forward flag, E2EE DM flag, expire-hours | IMPLEMENTED AND VERIFIED | live smoke |
| Unread counts, read-all | IMPLEMENTED AND VERIFIED | live smoke |
| Voice notes (external recorder) | IMPLEMENTED BUT NOT FULLY VERIFIED | fake-recorder E2E live; real-mic/phone NOT VERIFIED |
| Download resume | IMPLEMENTED AND VERIFIED | extra4 tests incl tamper discrimination |
| Metrics endpoint wiring | IMPLEMENTED AND VERIFIED | live curl /metrics |
| F23 Termux execution | VERIFIED | register/DM/chat/file/paste via adb+run-as |
