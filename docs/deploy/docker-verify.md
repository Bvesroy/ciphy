# Docker verification (2026-12-13)

Host: macOS (Colima Docker 29.9). Repo root `docker-compose.yml` + `docker/Dockerfile.server`.

Two bugs found & fixed during verification:
1. Dockerfile `HEALTHCHECK ... CMD-SHELL` — CMD-SHELL is compose syntax; changed to shell-form `CMD`.
2. Dockerfile build path `./cmd/ciphersy-server` (wrong) → `./cmd/cipherserver` (actual dir).

Results:
- `docker compose up -d --build` → healthy in ~5s (`/healthz` 200, container reports `(healthy)`).
- Register via API on mapped port 8787 → 201 + token.
- `docker compose down` + `up` (volume kept) → login with same credentials succeeds (SQLite volume persistence verified).
- `docker compose down -v` → test volume removed.

Production notes: image is Alpine + static Go binary, non-root user, read-only rootfs, cap_drop ALL. The server speaks plain HTTP — do not expose 8787 publicly without a TLS proxy (Tailscale Serve, Caddy, or Fly HTTPS).
