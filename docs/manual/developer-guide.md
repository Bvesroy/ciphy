# Ciphy Developer Guide

## Layout

```
cmd/ciphers/          CLI entrypoint (wires tui.Run into cli)
cmd/cipherserver/     server entrypoint (flags/env, SQLite open, graceful shutdown)
internal/core/        domain types + errors (no internal imports — locked)
internal/transport/   Transport interface + implementations + registry/manager
internal/store/       Store interface; SQLite (schema.go/migrations.go) + memory impl
internal/server/      HTTP/WS handlers, hub, rate limiter, webhooks, federation
internal/client/      REST client, config, outbox, sync, file transfer, cache
internal/cryptoeng/   device keys, E2EE wrap, file chunk sealing, vault, pairing
internal/messaging/   pure helpers (mentions, dedup, ordering, search ranking)
internal/cli/         Cobra command tree
internal/tui/         Bubble Tea TUI + line-mode fallback
internal/quality/     quality gate engine (ciphy quality)
internal/plugins/     external executable plugin runner (JSON-lines)
internal/resilience/  retry/circuit-breaker/DLQ helpers
internal/analytics/, internal/observability/, internal/i18n/
quality/              gate registry (yaml), check-all.sh/.ps1, reports output
scripts/              git hooks, release/SBOM helpers
specs/                OpenAPI + JSON schemas (from the interface contract)
app/, firestore.*     preserved Android app (do not modify for Go work)
```

## Build & test

```bash
go build ./...
go test ./...                 # unit + integration + e2e + repro edge cases
go test -race ./internal/... ./tests/...
make verify                   # ciphersy quality --full (fmt/vet/tests/security/arch/...)
make quality                  # --quick
make security                 # --security gates
make release-check            # cross-builds + checksums + SBOM presence
```

Quality statuses are PASS / FAIL / WARN / SKIPPED / **NOT VERIFIED** —
a missing tool (golangci-lint, gosec, govulncheck, gitleaks, shellcheck,
trivy) is always NOT VERIFIED, never PASS. Reports land in
`quality/reports/latest/` (`summary.md/json`, per-gate files, timestamp +
commit + tool versions). Coverage thresholds: see ADR-0006 (interim
ratchet; the spec's 80% overall / 90% security-critical targets are the
declared destination, not yet met — see final report).

## Architecture rules (enforced by the quality architecture gate)

- `internal/core` imports no other internal package.
- `internal/transport` never imports server/cli/tui/client.
- Messaging/business logic never imports TUI or CLI packages.
- Server handlers depend on `store.Store` only for persistence.
- E2EE ciphertext handling: server stores `Message.Body` opaquely when
  `Encrypted` is true; plaintext search is local-only for E2EE.

## Adding a transport

Implement `transport.Transport` (see `internal/transport/transport.go`),
register it in `DefaultRegistry`, add a `Capability` row, and make the
conformance suite (`internal/transport/conformance_test.go`) pass for it.
Unsupported platforms must return `core.ErrUnsupported` wrapped errors —
never fake success.

## Adding a CLI command

Add a `newXCmd()` in `internal/cli/commands2.go` (or commands.go), register
in `newRootCmd`, document in `docs/api/cli-reference.md`. Commands must work
non-interactively (no TTY assumptions): use `outW(cmd)`, `loadApp(true)` for
auth-required commands, and bounded contexts via `ctxTimeout`.

## Hooks & CI

`scripts/git/setup-hooks.sh` installs pre-commit (fmt + secret scan + vet on
changed packages) and pre-push (vet + tests + arch checks). Emergency bypass
`CIPHY_SKIP_HOOKS=1` is logged to `.git/ciphersy-bypass.log` — never the norm.
GitHub Actions: `ci.yml` (build/test/race + cross-builds), `quality.yml`
(nightly full gates + scanners), `release.yml` (tag-triggered matrix +
checksums + SBOM), `android.yml` (preserved app; fails loudly without SDK),
`security.yml` (pre-existing gitleaks).

## Contributing rules

No secrets in git. No `|| true` masking of mandatory checks. No skipped-test
laundering. Crypto: use `internal/cryptoeng` primitives; never invent
algorithms (ADR-0003). New dependencies need a justification + license check
(`scripts/check-licenses.sh`, `configs/dependencies/`).
