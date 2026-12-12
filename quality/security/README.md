# Security gates

All of these run in `--full`/`--security` modes (and in a bare default run).
An installed tool that reports findings FAILs the run. A tool that is
**not on PATH** makes its gate `NOT VERIFIED` — never a pass — so a machine
without the scanners shows `PASS_WITH_WARNINGS`, not a clean PASS.

| Gate | Tool | Missing-tool behaviour |
|---|---|---|
| `govulncheck` | `govulncheck ./...` | NOT VERIFIED |
| `gosec` | `gosec ./...` | NOT VERIFIED |
| `secret_scan` | `gitleaks detect --no-git --source .` | Builtin WARN-only fallback (below) |
| `staticcheck` | `staticcheck ./...` | NOT VERIFIED |
| `lint` | `golangci-lint run ./...` | NOT VERIFIED |
| `shellcheck` | `shellcheck <repo .sh files>` | NOT VERIFIED |

Install hints (adjust to your platform/package manager):
`go install golang.org/x/vuln/cmd/govulncheck@latest`,
`go install github.com/securego/gosec/v2/cmd/gosec@latest`,
`go install honnef.co/go/tools/cmd/staticcheck@latest`,
golangci-lint and gitleaks from their release pages,
shellcheck from your OS package manager.

## Release severity contract

`quality/quality-config.yaml` documents that a release must block on
**critical/high** findings. In v1 the gates are stricter and simpler: any
non-zero tool exit (findings or tool error) is FAIL. Severity-aware release
tooling can read the same tool outputs itself; the quality command does not
parse severities.

## Builtin secret-scan fallback (limits — read before trusting it)

When `gitleaks` is absent, `secret_scan` falls back to narrow regexes over
git-tracked files (`git ls-files`; bounded walk if git fails): AWS access-key
ids, private-key blocks, GitHub tokens, Slack tokens, OpenAI-style keys and
quoted credential assignments, skipping obvious placeholders
(`example`, `xxxx`, `${...}`, …). Properties:

- findings are **WARN only** — a shape match cannot prove a live secret;
- a clean builtin scan means only “no obvious shapes matched”, **not**
  “no secrets exist” — install gitleaks for a real scan;
- **secret values are never copied into reports** — only `file:line` and the
  pattern label are reported, and the same holds for gitleaks output;
- binary files >1 MiB, files under `quality/reports/`, and `.git/` are skipped.

Treat any builtin WARN as a prompt to confirm and, for anything real,
rotate the credential and purge it from git history.

Evidence: `security-report.json` in `quality/reports/latest/`.
