# Dependency Policy

## Rules

1. **Pin everything**: versions live in `go.mod`/`go.sum`; CI runs
   `go mod verify`. Update batches are pull requests, one concern per PR.
2. **Justify new deps**: a new direct dependency needs a short ADR note
   (why stdlib/existing deps are insufficient) — see ADR-0001 for the
   original stack choices (Cobra, Bubble Tea/Lip Gloss, gorilla/websocket,
   modernc.org/sqlite, x/crypto, x/term — all pure-Go, cross-compiling
   incl. Windows/Termux without cgo).
3. **Vulnerability blocking**: critical/high exploitable findings block
   releases (govulncheck/osv in `ciphy quality --security`). Mediums need a
   documented risk acceptance + remediation date in the release notes.
   No known-vulnerable dependency ships without a maintainer exception
   recorded here.
4. **Licenses**: allowlist MIT, Apache-2.0, BSD-2/3-Clause, MPL-2.0
   (file-level), ISC, 0BSD. GPL/AGPL in the main module graph = release
   blocker. `scripts/check-licenses.sh` enforces this locally;
   `configs/dependencies/licenses-inventory.md` is the generated record.
5. **No download-and-trust**: installers verify SHA-256 checksums
   (signatures when tooling is present); build tools are version-pinned in
   CI (`setup-go` exact version).
6. **SBOM per release**: CycloneDX JSON from `go list -m -json all`
   (`scripts/generate-sbom.sh`, release workflow).

## Current direct dependencies

See `go.mod` (Cobra CLI, Bubble Tea/Lip Gloss TUI, gorilla/websocket,
modernc.org/sqlite, golang.org/x/crypto + x/term). Transitive closure +
licenses: `licenses-inventory.md`.
