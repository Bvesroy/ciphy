# ADR-0005: Fail-closed quality gates (`internal/quality`)

Status: accepted 2026-12-12 design (written with the architecture set);
bound by the quality contract in `interface-contract.md:106-114`. The
`internal/quality` package and gate definitions were assigned to the
evals-engineer and were not on disk at writing time — this ADR locks the
*semantics* those implementers must honour. Changing status semantics
requires a new ADR superseding this one.

## Context

Ciphy is built by many parallel owners across locked interfaces (core,
transport, store). Integration risk is therefore dominated not by single
bugs but by *unverified claims*: a transport marked production that was
never run, a security scan that couldn't execute, a test suite that was
skipped on a platform. The quality system exists to make "we believe it
works" mechanically distinguishable from "we ran it and saw it pass" —
including across surfaces that genuinely cannot be exercised everywhere
(QUIC/Bluetooth hardware, Tor proxy, Android SDK — see `README.md:68-72`
for an existing honest example: unit tests not run because no SDK was
installed, stated rather than hidden).

## Decision

### 1. Gate vocabulary — five statuses, never conflated

| Status | Meaning | Counts as pass? |
|---|---|---|
| `PASS` | The gate ran, on the stated toolchain/platform, and its checks succeeded. Evidence (output, counts, versions) is attached. | Yes — the only status that does. |
| `FAIL` | The gate ran and its checks failed. | No — blocks. |
| `WARN` | The gate ran; checks passed with non-blocking concerns recorded (e.g. deprecated API use, advisory advisories). | No — recorded risk, explicitly not a clean pass; release policy may accept WARNs only by naming them. |
| `SKIPPED` | The gate **deliberately did not run** (not selected by `--quick`, platform-filtered, tool absent by configuration) **with a stated reason**. | **No. Never.** |
| `NOT VERIFIED` | The gate was required but could not be run or produced no trustworthy evidence (tool missing/crashed, platform unsupported, evidence file absent/stale/unparseable). | **No. Never.** |

The locked rule (`interface-contract.md:110-112`): *"never report skipped
as pass."* This ADR extends it symmetrically: **NOT VERIFIED is not PASS,
WARN is not PASS, and an absent result is NOT VERIFIED**, not an omission.

### 2. Fail-closed roll-up

Overall verdict for a gate set (e.g. a release):

```text
any required gate FAIL                         → overall FAIL        (exit ≠ 0)
else any required gate SKIPPED or NOT VERIFIED → overall NOT VERIFIED (exit ≠ 0 for release-check)
else any gate WARN                               → overall PASS WITH WARNINGS (exit 0 only if policy allows named WARNs)
else                                             → overall PASS        (exit 0)
```

- "Required" is declared per invocation mode (`--quick` narrows the
  required set *explicitly* — a quick run's PASS is a PASS of the quick
  set, and its report must say which gates were SKIPPED-by-mode).
- `make release-check` must exit non-zero on FAIL **and** on
  NOT VERIFIED. A release cannot be cut on unverified required gates;
  the only legitimate override is a human-recorded exception naming the
  gate, the reason, and the risk — itself recorded in the report, never
  an invisible config flip.
- Optional gates that are NOT VERIFIED downgrade the overall verdict to
  PASS WITH WARNINGS at most, with the gate named. They never silently
  vanish from the summary.

### 3. Evidence, not synthesis

Every PASS/FAIL line in a report must be backed by measured evidence from
that run: command, exit code, wall-clock duration (measured, never
fabricated or copied from a previous run), tool versions, commit hash,
timestamp (`interface-contract.md:111-113`). Rules:

- Summaries are computed from per-gate result files, not written by hand.
  If `summary.json` and a per-gate file disagree, the run is NOT VERIFIED.
- A gate whose binary/tool is absent (no Android SDK, no `ssh`, no Tor)
  reports NOT VERIFIED (or SKIPPED-with-reason only when the mode
  legitimately excludes it) — the missing tool is the finding, not a
  reason to drop the row.
- Counts (tests run/passed/failed) come from the tool's own output
  (`go test -json`, etc.). Zero tests collected is NOT VERIFIED, not PASS.
- Reports land in `quality/reports/latest/` (`summary.md` + `summary.json`
  + per-gate files, timestamped, with commit hash and tool versions —
  `interface-contract.md:111-113`). The `quality/` tree on disk already
  reserves `architecture/ compatibility/ release/ reports/ security/
  testing/` areas; gate outputs belong under `reports/`, gate definitions
 /config under their topical dirs.

### 4. Gate configuration source

Gates are defined in `quality/quality-gates.yaml`
(`interface-contract.md:108`). If the YAML is missing, `internal/quality`
runs **self-contained embedded defaults** — no YAML library dependency is
required; a tiny subset parser or embedded defaults are acceptable, but
the choice must be documented in code (`interface-contract.md:108-110`).
Consequences:

- "YAML missing" is itself a WARN-level event in the report (defaults in
  force), never a silent mode — otherwise a lost config file quietly
  changes what "required" means.
- Weakening a gate (removing it from required, lowering a threshold)
  produces a visible diff in a reviewed file. The quality package must
  not be able to edit its own gate definitions at runtime.

### 5. Entry points (locked)

- `ciphy quality [--quick|--full|--security|--platforms]`
- `make verify|quality|test|security|release-check`

all must work (`interface-contract.md:113-114`). Mode semantics (normative
sketch for the evals-engineer to pin in `quality-gates.yaml`):

| Mode | Required set (sketch) |
|---|---|
| `--quick` | build + unit tests + vet/format for touched packages |
| `--full` / `make verify` | quick + race + conformance suites + protocol/store contract tests |
| `--security` | dependency/vuln scan, secret scan, crypto-touching tests, file-permission checks (0600 config/keys — client-architecture.md §4) |
| `--platforms` | cross-compile matrix incl. Windows/Termux-shaped targets (pure-Go SQLite rationale, ADR-0001) + experimental-transport capability honesty checks |
| `make release-check` | `--full` + `--security` + reports present and fresh; fail-closed per §2 |

## Consequences

**Positive.** Skipped-for-hardware transports (QUIC/Bluetooth/WiFi-Direct,
transport-architecture.md §3), a missing Android SDK, and "the security
scanner isn't installed" all surface as named NOT VERIFIED rows instead of
green checkmarks — which is exactly the honesty ADR-0004 demands of
capabilities. Parallel owners gain a single shared definition of "done".

**Negative / costs.** Release-check will sometimes refuse to go green for
environmental reasons (CI image lacks a tool). That friction is intended:
the fix is to install the tool or record a named exception (§2), not to
downgrade the status vocabulary. Gate definitions become a reviewed
surface that needs the same care as the locked interfaces.

**Rejected alternatives.**

- *Treat SKIPPED as PASS when the reason is "not applicable here."*
  Rejected: applicability is a human judgement that must be recorded as a
  mode selection (§2), not auto-applied per run — otherwise a platform
  filter silently deletes a security gate.
- *Boolean-only CI (green/red).* Rejected: two bits of information
  (PASS/WARN vs FAIL vs NOT VERIFIED) are load-bearing for a multi-owner
  swarm; collapsing them recreates the over-claiming this ADR exists to stop.
- *Vendor a YAML library / heavy gate framework.* Rejected for v1 per the
  contract (`interface-contract.md:109`): embedded defaults or a tiny
  parser suffice until gate count justifies otherwise.

## Verification of this ADR itself

The evals-engineer must ship tests proving: (1) a SKIPPED required gate
yields overall NOT VERIFIED and non-zero exit; (2) a NOT VERIFIED required
gate blocks `release-check`; (3) missing YAML yields embedded defaults +
WARN recorded; (4) summary/per-gate disagreement yields NOT VERIFIED;
(5) PASS WITH WARNINGS requires the WARNs to be named in `summary.md`.
Until those tests exist and pass, this ADR's own roll-up is `NOT VERIFIED`
— the system must not claim its fail-closed semantics work before proving
it. That self-application is deliberate.

## References

- `interface-contract.md:106-114` (quality contract), `:110-112` (statuses)
- `transport.go:46-59` (capability honesty feeding `--platforms`)
- ADR-0001 (stack/platforms), ADR-0004 (experimental transport honesty)
- `README.md:68-72` (precedent: stated-not-run verification limits)
