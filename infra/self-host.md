# Self-hosting Ciphy

Ciphy has two deployable Go binaries from this repo:

| Binary | Source | Purpose |
|---|---|---|
| `ciphy-server` | `./cmd/ciphy-server` | HTTP/WebSocket server (`GET /healthz` on port 8787 by default) |
| `ciphy` | `./cmd/ciphy` | CLI + TUI client (`ciphy` with no args opens the TUI) |

Both are pure-Go static binaries (SQLite via `modernc.org/sqlite`,
`CGO_ENABLED=0` works), so a server host needs nothing but the binary
(or the Docker image) plus a writable data directory.

> **TLS, explicitly:** Ciphy itself serves **plain HTTP**. It does not
> terminate TLS. In production, put it behind a TLS-terminating reverse
> proxy (Caddy or nginx) that listens on 443 with a real certificate and
> forwards to `127.0.0.1:8787` — see [Reverse proxy / TLS](#reverse-proxy--tls).
> Never expose port 8787 directly to the internet: bearer tokens would
> travel in cleartext. TLS at the proxy is *transport* security only;
> end-to-end encryption is a separate, client-side property
> (`docs/architecture/interface-contract.md`, crypto contract) — do not
> conflate the two.

## Configuration

Server settings come from environment variables (template:
[`ciphy-server.env.example`](./ciphy-server.env.example)):

| Variable | Default (Docker) | Meaning |
|---|---|---|
| `CIPHY_ADDR` | `:8787` | Listen `host:port`; `:8787` = all interfaces |
| `CIPHY_DATA_DIR` | `/data` | Directory holding the SQLite database and uploads |
| `CIPHY_ADMIN_USERS` | *(empty)* | Comma-separated usernames granted admin at startup, e.g. `alice,bob` |
| `CIPHY_FEDERATION_SECRET` | *(placeholder — must change)* | HMAC secret for `POST /federation/v1/messages` |

Copy the template and fill it in (never commit the filled-in file):

```bash
cp infra/ciphy-server.env.example infra/ciphy-server.env
chmod 600 infra/ciphy-server.env
openssl rand -hex 32   # paste into CIPHY_FEDERATION_SECRET
```

> `.gitignore` currently covers `.env` but **not** `infra/ciphy-server.env` —
> add that path to `.gitignore` (repo-owner follow-up; not part of the
> infra files here).

## Bare metal (no Docker)

Prerequisite: Go 1.27.

```bash
# Quick smoke run (foreground, Ctrl-C to stop):
CIPHY_DATA_DIR=$HOME/.local/share/ciphy \
CIPHY_ADDR=:8787 \
  go run ./cmd/ciphy-server

# Or build a binary:
go build -trimpath -ldflags="-s -w" -o ciphy-server ./cmd/ciphy-server
mkdir -p /var/lib/ciphy            # (or your CIPHY_DATA_DIR)
CIPHY_DATA_DIR=/var/lib/ciphy CIPHY_FEDERATION_SECRET=... ./ciphy-server
curl http://127.0.0.1:8787/healthz # {"status":"ok","version":...}
```

### systemd example

```ini
# /etc/systemd/system/ciphy-server.service
[Unit]
Description=Ciphy server
After=network.target

[Service]
Type=simple
User=ciphy
WorkingDirectory=/var/lib/ciphy
EnvironmentFile=/etc/ciphy/ciphy-server.env
ExecStart=/usr/local/bin/ciphy-server
Restart=on-failure
RestartSec=3s
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/ciphy

[Install]
WantedBy=multi-user.target
```

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now ciphy-server
sudo journalctl -u ciphy-server -f
```

## Docker

Build from the repository root (build context = repo root):

```bash
docker build -f docker/Dockerfile.server -t ciphy-server .
docker build -f docker/Dockerfile.cli    -t ciphy-cli .
```

Server image notes: multi-stage (`golang:1.27-alpine` → `alpine:3.22`),
non-root user `ciphy`, `VOLUME /data`, `EXPOSE 8787`, and a `HEALTHCHECK`
that probes `/healthz` (port derived from `CIPHY_ADDR`, so changing the
listen port in the env file does not break the probe).

```bash
docker run -d --name ciphy-server \
  --restart unless-stopped \
  --env-file infra/ciphy-server.env \
  -p 8787:8787 \
  -v ciphy-data:/data \
  ciphy-server
docker logs -f ciphy-server
curl http://127.0.0.1:8787/healthz
```

### Docker Compose (recommended)

```bash
cp infra/ciphy-server.env.example infra/ciphy-server.env
# edit infra/ciphy-server.env — real federation secret + admin users
docker compose up -d --build
docker compose ps            # server should show (healthy)
docker compose logs -f server
```

`docker-compose.yml` runs a single `server` service: named volume
`ciphy-data` mounted at `/data`, env from
`infra/ciphy-server.env.example` (defaults) overridden by
`infra/ciphy-server.env` (real values, if present),
`8787:8787`, `restart: unless-stopped`, healthcheck, read-only root
filesystem with writable `/data` + `/tmp`.

For the behind-a-proxy shape (server bound to `127.0.0.1` only):

```bash
cp infra/docker-compose.override.example.yml docker-compose.override.yml
docker compose up -d
```

### CLI image

The CLI final image is `scratch` + CA certificates, running as
UID/GID 65532, `HOME=CIPHY_HOME=/home/ciphy`. Interactive use needs a
TTY (`-it`) and a named volume for `~/.ciphy` so keys/config persist:

```bash
docker run --rm -it -v ciphy-home:/home/ciphy ciphy-cli
docker run --rm -it -v ciphy-home:/home/ciphy ciphy-cli --help
# Non-interactive one-shots (line mode; no TTY required):
docker run --rm -v ciphy-home:/home/ciphy ciphy-cli <subcommand> ...
```

## Reverse proxy / TLS

Ciphy serves plain HTTP on `CIPHY_ADDR`; **TLS terminates at the proxy**,
which forwards to localhost. The proxy must pass WebSocket upgrade
headers or `/ws` realtime events will not connect.

Caddy (automatic HTTPS certificates):

```caddyfile
chat.example.com {
	reverse_proxy 127.0.0.1:8787
}
```

nginx:

```nginx
server {
    listen 443 ssl;
    server_name chat.example.com;
    # ssl_certificate / ssl_certificate_key / TLS settings here

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # WebSocket upgrade (for /ws):
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
    }
}
```

With this in place, bind the container port to localhost only
(`127.0.0.1:8787:8787`, see the override example) so 8787 is reachable
only via the proxy.

## Federation secret setup

Federation endpoints (`POST /federation/v1/messages`) are authenticated
with HMAC-SHA256 over the raw request body using
`CIPHY_FEDERATION_SECRET` (`X-Ciphy-Signature: hex(hmac(secret, rawbody))`).
Per the interface contract, the secret is the **target (receiving)
server's** secret: the receiving server verifies signatures with its own
configured secret, so a sending server must sign with the *peer's*
secret when delivering to that peer.

1. Generate a long random secret on each server: `openssl rand -hex 32`.
2. Exchange secrets with the peer operator **out-of-band** (never commit
   them, never reuse one across all peers if you can avoid it).
3. Set `CIPHY_FEDERATION_SECRET` in each server's env file and restart.
4. Verify discovery: `curl https://<peer>/.well-known/ciphy` should
   return `{"server":...,"version":...,"federation":true}`.

Rotate by generating a new pair, updating both servers, and restarting
both — in-flight signed messages during the swap will fail verification
and can be retried by the sender.

## Backup (SQLite)

All server state is the SQLite database file(s) inside
`CIPHY_DATA_DIR` (including `-wal`/`-shm` sidecars if SQLite is in WAL
mode, and any uploaded files stored alongside). **Back up the whole data
directory, not just the `.db` file**, while the server is stopped — or
use SQLite's online-backup API so you never copy a torn file.

Stopped-server backup (safest; also the pre-upgrade step below):

```bash
# Docker Compose:
docker compose stop server
docker run --rm -v "$(docker compose config -q >/dev/null; echo ${COMPOSE_PROJECT_NAME:-ciphy})_ciphy-data:/data:ro" \
  -v "$PWD/backups:/backup" alpine \
  tar czf /backup/ciphy-data-$(date +%Y%m%d-%H%M%S).tar.gz -C /data .
docker compose start server
```

(Use `docker volume ls` to find the exact volume name — Compose prefixes
it with the project name.)

Bare metal / systemd:

```bash
sudo systemctl stop ciphy-server
sudo tar czf /backups/ciphy-data-$(date +%Y%m%d-%H%M%S).tar.gz -C /var/lib/ciphy .
sudo systemctl start ciphy-server
```

Online backup without stopping (requires the `sqlite3` CLI on the host;
run against a copy or use `.backup` which handles WAL correctly):

```bash
sqlite3 /var/lib/ciphy/<db-file> ".backup '/backups/ciphy-$(date +%Y%m%d-%H%M%S).db'"
```

Restore: stop the server, remove the data directory contents, untar the
backup into `CIPHY_DATA_DIR` (preserving the `ciphy` user's ownership),
start the server, and confirm `GET /healthz` is `ok`. Test restores
periodically — an untested backup is a hope, not a backup.

## Upgrade / rollback

Upgrade (Docker Compose):

```bash
git pull
docker compose stop server                       # 1. backup first (above)
# ... take the tar backup ...
docker compose up -d --build                     # 2. rebuild + recreate
docker compose ps                                # 3. wait for (healthy)
curl http://127.0.0.1:8787/healthz               # 4. smoke check
docker compose logs -f server                    # 5. watch for migration errors
```

Schema migrations live in `internal/store/migrations.go` and run at
startup. A downgrade across a schema migration may not work against a
newer database — that is what the pre-upgrade backup is for.

Rollback:

```bash
docker compose stop server
# restore the pre-upgrade tarball into the ciphy-data volume
#   (stop any running container using the volume, untar backup over /data)
docker tag ciphy-server:latest ciphy-server:previous   # (do this BEFORE upgrading next time)
docker compose up -d
curl http://127.0.0.1:8787/healthz
```

Tip: tag known-good images before upgrading
(`docker build -f docker/Dockerfile.server -t ciphy-server:v1.2.3 .`) so
rollback is an image-tag change plus a data restore, not a rebuild of
old source. For bare metal, keep the previous binary
(`ciphy-server.previous`) and swap it back under systemd.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| Container `unhealthy`, `/healthz` unreachable | `CIPHY_ADDR` changed to a non-8787 port *and* an old image is running (probe follows `CIPHY_ADDR` in current images), or the server crashed — check `docker compose logs server`. |
| `permission denied` writing the database | Volume/dir not owned by the container user. Named volumes inherit ownership from the image's `/data` (`ciphy`); for bind mounts, `chown` the host dir to the container UID. |
| Port 8787 already in use | Another service (or a previous container) holds it: `lsof -i :8787`. Behind a proxy, bind `127.0.0.1:8787:8787` instead of publishing publicly. |
| Realtime (WS) connects over HTTP but drops behind proxy | Missing `Upgrade`/`Connection` headers at the proxy — see nginx snippet above. |
| Federation messages rejected (403/401) | Secret mismatch between sender and receiver (see Federation setup), or the target user is not a member of `to_conversation_id` (403 by contract). |
| No admins after first start | Set `CIPHY_ADMIN_USERS` (comma-separated usernames) in the env file and restart. |
