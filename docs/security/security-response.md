# Security Response Process

Companion to the repository-root `SECURITY.md` (reporting channel).

1. **Report privately** to the maintainer (never a public issue for
   exploitable bugs). Include component, impact, reproduction, redacted logs.
2. **Triage within 7 days**: severity (critical/high/medium/low) using the
   quality policy in `configs/dependencies/dependency-policy.md` for
   dependency CVEs; exploitable critical/high blocks releases.
3. **Fix on a branch** with regression tests (security regression tests are a
   required suite per spec §8.5); run `ciphy quality --security`.
4. **Release**: version bump, checksums + SBOM regenerated
   (`make release-check`), notes crediting the reporter (with permission).
5. **Disclosure**: coordinated, default 90 days from report or fix release,
   whichever is sooner; earlier for actively exploited issues.

Scope of particular interest: `internal/cryptoeng/`, `internal/server/auth.go`,
`internal/server/handlers*.go` authorization checks, file chunk handling
(`internal/server/files.go`), the preserved Android `app/.../crypto/` and
`firestore.rules`. Known v1 limitations (documented, not vulnerabilities per
se): no ratchet forward secrecy (ADR-0003), federation shared-secret trust
(ADR-0002), metadata visibility to the server operator (privacy-model.md),
in-memory poll queues (TD-07). Receiving a report about model limitations
above triggers a documentation/ADR review, not an emergency patch — unless
it demonstrates plaintext exposure beyond the documented model, which is
treated as critical.
