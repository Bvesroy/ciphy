# Git workflow — Ciphy

Versioned hooks live in `scripts/git-hooks/` and are installed per-clone with
`git config core.hooksPath`. They are a **fast local safety net**, not the
authority: branch protection and CI (`.github/workflows/security.yml`) are.
Hooks never run in CI and can always be bypassed locally (see
[Bypass policy](#bypass-policy-emergency-only)) — which is exactly why the
bypass is loud and logged, and why `main` must be protected server-side.

## One-time setup

```sh
# POSIX (macOS/Linux/Git Bash)
scripts/git/setup-hooks.sh
```

```powershell
# Windows (PowerShell 7+ / pwsh)
pwsh -File scripts\git\setup-hooks.ps1
```

Both scripts are idempotent and do the same three things:

1. Mark `scripts/git-hooks/pre-commit` and `scripts/git-hooks/pre-push`
   executable (`chmod +x`, and record the bit in the git index).
2. Set `git config core.hooksPath scripts/git-hooks` for this clone.
3. Verify the config value and that both hook files exist and are executable.

Re-run the script after moving/renaming the clone directory (the path is
stored in your local `.git/config`, which does not travel with the files).

### Equivalence with `ciphy dev setup`

`ciphy dev setup` (CLI command, when it lands) is defined to be **equivalent**
to running the setup script above: set `core.hooksPath` to
`scripts/git-hooks`, ensure the executable bits, verify. The scripts remain
the fallback and the reference implementation — if `ciphy dev setup` and
`scripts/git/setup-hooks.*` ever disagree, the scripts win and the CLI should
be fixed to match. Neither form is pushed to remotes; hook installation is
always per-clone local configuration.

## Branch strategy

| Branch | Rule |
|---|---|
| `main` | **Protected. No direct pushes.** All changes land via pull request with green required checks. This is a server-side branch-protection setting (GitHub Settings → Branches), not something a local hook can enforce — every contributor's setup must assume it is on. |
| `feat/<short-name>`, `fix/<short-name>`, `chore/<short-name>` | One topic per branch, branched from `main`. Keep PRs small and single-purpose (one conceptual change per commit series). |
| `release/*` (if used) | Cut from `main`, tagged with SemVer, then merged back. |

Commits: imperative mood, conventional prefixes where useful
(`feat:`, `fix:`, `chore:`, `docs:`). One conceptual change per commit so
`git bisect` stays meaningful.

### PR gates

A PR should not be opened until the local hooks pass; CI then re-verifies
what hooks cannot (clean machine, full history). Current gates:

1. **Local (hooks):** pre-commit + pre-push — see below.
2. **CI:** the Security workflow (`.github/workflows/security.yml`) runs a
   gitleaks secret scan on every push/PR. Treat a red secret scan as a
   credential-rotation event, not a formatting nuisance.
3. **Review:** architecture rules in `docs/architecture/*-architecture.md`
   (mirrored by the pre-push greps) and, once it lands, the canonical
   `internal/quality` package.

## What the hooks run

### `scripts/git-hooks/pre-commit` — fast, target <30s, no test suite

| # | Check | Required tool? | On failure |
|---|---|---|---|
| 1 | `gofmt -l` on staged `.go` files (checks the *staged blob*, so partially staged files are judged on what will actually be committed) | **Yes** — missing `gofmt`/`go` fails loudly | Commit blocked; offenders listed; fix with `gofmt -w` and re-stage |
| 2 | Secret scan of the staged snapshot: `gitleaks protect --staged` if installed, else a builtin grep pattern scan (labelled `builtin-grep`) over added lines of the staged diff | No — absent gitleaks prints `NOT VERIFIED` and continues | Commit blocked on a match |
| 3 | `shellcheck` on staged `.sh` files | No — absent shellcheck prints `NOT VERIFIED` and continues | Commit blocked on findings |
| 4 | `go vet` on **changed packages only** | **Yes** (via `go`) | Commit blocked |

All checks run even if an earlier one fails, so one commit attempt shows
every problem at once. No `go test` here — that is pre-push/CI territory,
and a slow pre-commit hook teaches people to bypass it.

### `scripts/git-hooks/pre-push` — stricter

| # | Check | Notes |
|---|---|---|
| 1 | `go vet ./...` | Whole module |
| 2 | `go test ./internal/...` | Quick subset per the hook contract; full suites run in CI |
| 3 | Architecture greps (below) | Fast mirror of the quality rules |
| 4 | Cross-build for the **current GOOS/GOARCH only** (`go env GOOS/GOARCH`) | Binaries go to a temp dir and are discarded; other platforms are CI's job, not every developer's laptop |
| 5 | `gitleaks detect` over the pushed range (`remote..local`; tip commit only for a new branch) | Optional tool — absent ⇒ loud `NOT VERIFIED` banner, push continues |
| 6 | `shellcheck` over the hook/setup scripts | Optional tool — absent ⇒ loud `NOT VERIFIED` banner, push continues |

**Tool-absence policy (both hooks):** tools a hook actually invokes for
gofmt/vet/build/test (`go`, `gofmt`) are *required* — if they are missing the
hook fails loudly instead of silently passing. Optional tools (`gitleaks`,
`shellcheck`) degrade to a `NOT VERIFIED` warning/banner and the operation
continues: pre-commit prints a one-line warning; pre-push prints a full
banner (stricter presentation, same non-blocking outcome). A missing
optional linter must never make a repo unusable, and must never be silent
either.

### Architecture greps in pre-push

Mirrors of the locked dependency rules (canonical source:
`docs/architecture/*-architecture.md` and the `internal/quality` package
when it lands — if the two disagree, the quality package wins and this hook
must be updated in the same change):

| Rule | Grep |
|---|---|
| **T1/C3** `internal/transport` must not import `messaging`, `client`, `server`, `store`, `tui`, or `cli` (the minimum contract: transport must not import server/cli) | imports of `…/internal/{messaging,client,server,store,tui,cli}` under `internal/transport` |
| **C1** `internal/core` imports standard library only | any `…/internal/…` import under `internal/core` |
| **S2** `internal/store` depends on `core` + stdlib only | imports of `…/internal/{server,transport,client,tui,cli}` under `internal/store` |
| **C2** `internal/messaging`, `internal/client`, `internal/cryptoeng` never import presentation | imports of `…/internal/{tui,cli}` under those dirs |

Directories that do not exist yet (parallel work in progress) are reported
as skipped, not failed.

## Bypass policy (emergency only)

```sh
CIPHY_SKIP_HOOKS=1 git commit ...   # or: git push
```

`CIPHY_SKIP_HOOKS=1` is an **emergency-only** escape hatch for a broken hook
blocking urgent work — not a convenience switch, not a CI setting (hooks do
not run in CI at all), and not a way to land red code routinely.

When set, either hook:

1. Prints a loud `!!! CIPHY HOOK BYPASS IN EFFECT !!!` banner to stderr
   naming the skipped hook and the manual remediation commands.
2. Appends one line to **`.git/ciphy-bypass.log`**:
   `timestamp hook=… user=… branch=… head=… CIPHY_SKIP_HOOKS=1 emergency-bypass`.
   The log lives inside `.git/`, so it is runtime state that can never be
   staged or pushed — that is how it stays committed-tree-clean without a
   `.gitignore` entry. Review it (`cat .git/ciphy-bypass.log`) before PRs;
   unexplained entries are a review conversation.
3. Exits 0 immediately. The skipped checks did **not** run — run them
   manually (`gofmt -l`, `go vet ./...`, `go test ./internal/...`) before
   pushing, and disclose the bypass in the PR description.

Unsetting the variable (or using any value other than exactly `1`) restores
normal hook behaviour.

## Troubleshooting

| Symptom | Fix |
|---|---|
| Hooks do not run at all | `git config --get core.hooksPath` must print `scripts/git-hooks`; re-run the setup script. Check the files are executable (`ls -l scripts/git-hooks/`). |
| `gofmt` lists files you didn't touch | You have unstaged edits in a partially staged file — the hook checks the staged blob. `gofmt -w` the file and re-stage. |
| `go vet` fails on a package you didn't change | Vet runs on changed packages, which type-checks their dependencies. Fix forward, or split the change. |
| `NOT VERIFIED` banners keep appearing | Install the named optional tool: [gitleaks](https://github.com/gitleaks/gitleaks#installation), [shellcheck](https://www.shellcheck.net). Optional, but the banner is the hook telling you that check did not happen. |
| Hook misbehaves after moving the clone | Re-run `scripts/git/setup-hooks.sh` (or the `.ps1`). |
| Windows: hook runs but `sh` not found | Hooks are POSIX `sh`; install [Git for Windows](https://git-scm.com/download/win) so git ships its `sh`, and run setup from `pwsh` or Git Bash. |
| Genuinely stuck, urgent | `CIPHY_SKIP_HOOKS=1` — see [Bypass policy](#bypass-policy-emergency-only). Fix the root cause afterwards; the log line is permanent until you delete it. |

## Files in this setup

| File | Role |
|---|---|
| `scripts/git-hooks/pre-commit` | Fast staged-change gate (above) |
| `scripts/git-hooks/pre-push` | Stricter push gate (above) |
| `scripts/git/setup-hooks.sh` | POSIX installer/verifier |
| `scripts/git/setup-hooks.ps1` | PowerShell (`pwsh`) equivalent installer/verifier |
| `docs/git-workflow.md` | This document |
| `.git/ciphy-bypass.log` | Runtime bypass audit log (never tracked) |
