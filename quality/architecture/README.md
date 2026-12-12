# Architecture gate

Verified by `go list -deps ./internal/<pkg>` in the `architecture` gate
(`internal/quality/gates.go`). Transitive imports are checked, so an
indirect forbidden dependency also fails.

## Rules (enforced in v1)

| Subject package | Must NOT import |
|---|---|
| `internal/transport` | `internal/server`, `internal/cli`, `internal/tui`, `internal/client` |
| `internal/core` | any other `internal/*` package (itself excepted) |
| `internal/messaging` | `internal/tui`, `internal/cli` |

Rationale: `internal/core` holds shared domain types and must stay
dependency-free of Ciphy packages; `internal/transport` is the network
abstraction and must not know about server/UI/CLI implementations;
`internal/messaging` (domain logic) must not depend on presentation layers.

## Missing packages

While the tree is being built in parallel lanes, a subject package that does
not exist yet is reported as an unchecked sub-check inside the PASS detail —
or `NOT VERIFIED` for the whole gate if *no* subject package exists yet. A
missing package is never reported as a pass for that sub-rule. Once the
package lands, the rule is enforced with no further changes.

## Remediation

Remove the forbidden import. If two packages genuinely need a shared type,
move the type to `internal/core` (or a narrower interface in the subject
package) instead of importing sideways/upwards.

Evidence: the `architecture` gate inside `summary.json` and
`architecture-report.json` in `quality/reports/latest/`.
