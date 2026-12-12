# Release readiness (what the quality command does and does not prove)

## Proven by `ciphy quality`

| Claim | Gate | Evidence |
|---|---|---|
| Dependencies resolve | `dependency_scan` | `go list -m all` count + root license files, in `summary.json` |
| An SBOM can be generated | `sbom` | CycloneDX-ish `dependency-report.json` from `go list -m -json all`: components with `bom-ref`, `name`, `version`, `purl` |
| Binaries compile for release targets | `cross_platform` (`--full`/`--platforms`) | `platform-report.json` (build-only; runtime NOT VERIFIED) |
| Installer script is syntactically valid | `installation_check` | `bash -n install.sh` — **NOT VERIFIED while `install.sh` is absent**; syntax only, never executed |

The SBOM is explicitly a **subset** document (it says so in its own
metadata): no license resolution, no hashes. Passing `sbom` means
“generated”, not “complete or correct”.

## NOT proven by the quality command (release pipeline owns these)

`quality/quality-config.yaml` lists the release contract — require SBOM,
require checksum, require signature, require cross-platform. Of these, the
quality command contributes only SBOM generation and cross-platform
*builds*. It does **not** produce or verify release checksums, does **not**
sign artifacts, and does not attach an SBOM to a release. Treat
checksum/signature as **NOT VERIFIED by this command** until the release
pipeline (separate lane) implements them; a green quality run is necessary
evidence for release, never sufficient.

## Recommended release sequence

1. `ciphy quality --full` → overall `PASS` (not merely `PASS_WITH_WARNINGS`;
   resolve every NOT VERIFIED tool first, or explicitly accept the risk).
2. `make release-check` (Makefile lane) once available.
3. Release pipeline: build the matrix, generate checksums, sign, attach
   `dependency-report.json` (regenerated at release time, not copied from a
   stale `quality/reports/latest/`).
