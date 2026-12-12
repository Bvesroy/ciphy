# Deploying Ciphy on a VPS (recipe — NOT YET DEPLOYED)

Status: recipe only. Pick a host, create the VM, then follow this. No public deploy has been performed.

## Sizing / cost options
- **Hetzner CX22** (2 vCPU, 4 GB, 40 GB): ~€4.50/mo — recommended default.
- **Oracle Cloud Always Free ARM** (Ampere A1, 4 OCPU/24 GB): $0 if capacity available; flaky availability.
- Any Ubuntu 24.04 x86_64/arm64 VM ≥1 GB RAM works (SQLite + Go server is light).

## Install (Ubuntu 24.04)
```bash
ssh ubuntu@<vps>
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker $USER && newgrp docker
git clone https://github.com/Bvesroy/ciphy.git   # exact remote name: see `git remote get-url origin`
cd ciphersy
cp infra/ciphersy-server.env.example infra/ciphersy-server.env
# infra/ciphersy-server.env.example is loaded first (safe defaults), and
# edit infra/ciphersy-server.env: real CIPHY_FEDERATION_SECRET, admin users
docker compose up -d --build
curl http://127.0.0.1:8787/healthz
```
(Compose file here is the repo-root `docker-compose.yml`; it maps 8787 and persists data in the `ciphy-data` volume. Adjust the `CIPHY_ADDR`/port mapping to 8080 if you prefer the desktop default.)

## Exposure options (choose ONE)
1. **Tailscale only (recommended, matches the phone setup):**
   ```bash
   curl -fsSL https://tailscale.com/install.sh | sh
   sudo tailscale up --hostname=ciphy
   ```
   Phone config stays `ciphy server use http://ciphy:8080` (MagicDNS name resolves on the tailnet). Firewall: block 8787 publicly (`ufw deny 8787` / bind compose port to 127.0.0.1 + tailscale serve).
   HTTPS via `tailscale serve --bg 8787` → phone uses `https://ciphy.<tailnet>.ts.net`.
2. **Public HTTPS with Caddy:** point a DNS A record at the VPS, put Caddyfile `your.domain { reverse_proxy 127.0.0.1:8787 }`, Caddy auto-TLS. Phone config: `https://your.domain`. Ciphy auth still protects the API; never expose without it.

## Backups
SQLite DB + files + hooks.json all live in the compose volume (`/data` in container). Nightly:
```bash
docker compose exec -T server sh -c 'tar czf - -C /data .' | gzip > ~/ciphy-backup-$(date +%F).tar.gz
# copy off-box (scp/rclone/restic to object storage); test restore quarterly:
docker compose down && dockervolume rm ... # restore: untar into fresh volume, up
```

## Updates / rollback
```bash
git pull && docker compose up -d --build   # update (migrations run on boot)
docker compose down && git checkout <prev-tag> && docker compose up -d --build  # rollback (DB migrations are expand-only; old binary tolerates new columns)
```

## Monitoring
Cron: `curl -fsS http://127.0.0.1:8787/healthz || systemctl restart cipherserver` (compose `restart: unless-stopped` already covers process crashes). Container healthcheck probes `/healthz` every 30s.
