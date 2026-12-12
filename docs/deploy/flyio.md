# Deploying Ciphy on Fly.io (recipe — NOT YET DEPLOYED)

Status: recipe only. Requires your Fly.io account + approval before any deploy (per project rules). Estimated cost: ~$2–5/month (shared-cpu-1x 256MB–1GB) + volume $0.15/GB-mo. Free allowances may cover a hobby app at times; check current Fly pricing before deploying.

## Prerequisites
- Fly account + `flyctl` (`brew install flyctl`), `fly auth login`
- A domain is NOT required: Fly gives `https://<app>.fly.dev` with automatic TLS. WebSockets supported.
- Optional: Tailscale on the VM (below) if you want tailnet-only access instead of public HTTPS.

## fly.toml essentials
```toml
app = "ciphy"
primary_region = "bom"        # Mumbai, closest to the user; alternatives: sin, fra
kill_signal = "SIGTERM"

[build]
  dockerfile = "docker/Dockerfile.server"

[env]
  CIPHY_ADDR = ":8080"
  CIPHY_DATA_DIR = "/data"

[[mounts]]
  source = "ciphy_data"
  destination = "/data"

[http_service]
  internal_port = 8080
  force_https = true
  auto_stop_machines = false   # WebSocket chat: keep machines awake
  auto_start_machines = true
  min_machines_running = 1

[[vm]]
  size = "shared-cpu-1x"
  memory = "512mb"
```
Our Dockerfile defaults `CIPHY_DATA_DIR=/data` and exposes 8787 — override `CIPHY_ADDR=:8080` as above or change EXPOSE/ports consistently (Fly routes to internal_port regardless of EXPOSE).

## Steps
```bash
fly launch --no-deploy --copy-config --name ciphersy   # or hand-write fly.toml above + `fly apps create ciphersy`
fly volumes create ciphy_data --region bom --size 1
fly secrets set CIPHY_ADMIN_USERS=bves CIPHY_FEDERATION_SECRET="$(openssl rand -hex 32)"
fly deploy
curl https://ciphersy.fly.dev/healthz
```
Phone config then becomes `ciphy server use https://ciphersy.fly.dev` — works from any network, no Tailscale needed. Android Go client verifies the Fly cert via system roots ✓.

## Tailscale alongside (optional, keeps access tailnet-only)
Run Tailscale as a sidecar sharing the network namespace with a stateful volume + auth key secret:
```toml
[[mounts]]
  source = "tailscale_state"
  destination = "/var/lib/tailscale"
```
sidecar command: `tailscale up --hostname=ciphy --authkey=tskey-...` (secret, never commit). Then phone uses `http://ciphy:8080` on the tailnet identically to the Mac setup. This is more moving parts — prefer plain Fly HTTPS unless you specifically want unpublicized access.

## Backups / rollback
- Volume snapshot: `fly volumes snapshots create` / `fly ssh console` → tar /data.
- Rollback: `fly releases` → `fly deploy --image <previous>` or `fly machine run` with previous image tag. Image tags: push versioned images (`ciphy-server:v0.2.0`) from GHCR (release workflow already pushes ghcr.io on tags) and deploy by digest for reproducibility.
