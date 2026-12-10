# Deployment and Operations

This covers the local evaluation stack, the native real-camera gateway, the CGNAT lab, and how to start, stop, recover, remove and rebuild each of them.
**Nothing here deploys publicly.** A production deployment needs [PRODUCTION_CHECKLIST.md](PRODUCTION_CHECKLIST.md) first.

## Components and where they run

| Component | Dev/evaluation (this server) | Production target |
|---|---|---|
| Cloud (API, signaling, web app) | Compose service `cloud`, `127.0.0.1:18080` | Oracle VPS behind TLS (reverse proxy you control) |
| PostgreSQL | Compose service `postgres` (internal network only) | Same host or managed DB, private network |
| TURN (coturn) | Compose service `coturn`, `127.0.0.1:18478` | Same VPS, public UDP 3478 + TLS 5349, relay range 49160–49200 |
| Gateway, synthetic cameras | Compose service `gateway-sim` + simulators | — |
| Gateway, real cameras | Native Windows process (`scripts/start-real-gateway.ps1`), loopback only | Small Linux box or container on the camera VLAN, outbound-only |
| CGNAT lab | Separate compose project `eclipse-cctv-lab`, no host ports | — |

Ports: every published port binds to `127.0.0.1`. The gateway admin API (18081) is not published at all.

## Prerequisites

- Docker Desktop / Docker Engine with Compose v2.
- Node.js 22+ (only to build the web app).
- PowerShell (Windows scripts) or bash (lab and Go wrapper).
- Go is **not** required on the host: `scripts/go.sh` runs the pinned Go toolchain in a container.

## 1. Evaluation stack (synthetic cameras)

```powershell
# 1. Secrets (random, 0600, gitignored). No default passwords exist anywhere.
scripts\init-secrets.ps1

# 2. Web app (served by the cloud from /web unless ECLIPSE_WEB_DIR=none)
cd apps\web; npm ci; npm run build; cd ..\..

# 3. Build and start
docker compose up -d --build
docker compose ps            # postgres, cloud, gateway-sim healthy

# 4. Create the owner: one-time setup token, then open http://localhost:18080 and register a passkey
docker compose exec cloud cloud setup-token

# 5. Enroll the gateway in the owner's account (one-time token, 24 h)
docker compose exec cloud cloud enroll-token --email <owner e-mail> > secrets\enroll_token
docker compose up -d --force-recreate gateway-sim
# once the gateway log shows "connected to cloud", empty the file:
Clear-Content secrets\enroll_token

# 6. Pair a viewing device. The code is shown only on the gateway host; enter it in Web → "Pair gateway".
docker compose exec gateway-sim gateway pair --role admin --cameras "*" --ttl 10
```

Other useful commands:

```powershell
docker compose exec gateway-sim gateway devices                  # ACL
docker compose exec gateway-sim gateway devices revoke <dev_id>
docker compose logs -f cloud gateway-sim
docker compose exec cloud cloud audit-verify                     # audit hash chain
```

## 2. Real-camera gateway (native, this server)

The containerised gateway cannot reach the camera LAN on this host (KNOWN_ISSUES KI-02), so it runs natively. It binds only to loopback.

```powershell
# Build the Windows binaries (containerised Go toolchain)
$env:ECLIPSE_GO_ENV = "GOOS=windows GOARCH=amd64"
bash scripts/go.sh build -o bin/gateway.exe ./cmd/gateway
bash scripts/go.sh build -o bin/probe.exe ./cmd/probe
Remove-Item Env:ECLIPSE_GO_ENV

# First start with an enrollment token, later starts without
scripts\start-real-gateway.ps1 -EnrollToken (docker compose exec cloud cloud enroll-token --email <owner e-mail>)
scripts\start-real-gateway.ps1 [-MaxMainPerDevice 4] [-LatencySEI]

# Stop (only the PID recorded by the start script, and only if it is our gateway.exe)
scripts\stop-real-gateway.ps1
```

- The camera password comes from the server vault (`kamera`) and is injected only into the gateway process environment. It never appears in files, argv or logs. The script never prompts for it.
- Configuration: `config/gateway.real.json`. Cameras have `record: false` and `motion_events: false`, so the gateway only streams on demand.
- Data, keys and logs: `data/gateway-real/` (gitignored). Pair a device with `services\bin\gateway.exe pair` using the same environment, or with `probe pair`.

## 3. CGNAT lab

```bash
bash infrastructure/lab/run-lab.sh all    # build, bootstrap owner, enroll, pair, run every scenario
bash infrastructure/lab/run-lab.sh test   # re-run scenarios on a running lab
bash infrastructure/lab/run-lab.sh down   # remove the lab (containers, networks, tmpfs volumes)
```

Results go to `reports/lab/lab-results.md` plus one JSON file per scenario. The lab uses its own networks (10.89.0.0/16, 100.64.0.0/10), has no host ports and no route to the real Internet, and only changes iptables **inside** its own router containers.

## 4. Shutdown

| What | Command | Effect |
|---|---|---|
| Evaluation stack | `docker compose stop` | Containers stop; volumes (DB, recordings, keys) are kept |
| Real gateway | `scripts\stop-real-gateway.ps1` | Stops our process only. An open recording segment stays as `.part` and is pruned later; real cameras do not record. |
| Lab | `bash infrastructure/lab/run-lab.sh down` | Removes everything of the lab |

Restart order does not matter: the gateway reconnects with back-off (1 s → 30 s, reset after each successful connection). Clients re-signal on demand.

## 5. Recovery

| Situation | What to do |
|---|---|
| Cloud restarted or briefly down | Nothing. Gateways reconnect (lab: 1.4 s after a restart). Running E2E sessions are peer-to-peer and survive a cloud restart. |
| Internet / CGNAT outage | Nothing. The gateway reconnects after the link returns (lab: about 0.5 s after a 20 s cut). |
| Gateway shows `auth.err: gateway not enrolled` | The account no longer knows the gateway. Create a new enrollment token, put it in `secrets/enroll_token` (or `-EnrollToken`), delete `data/enrolled` and restart. |
| Camera authentication fails | The gateway backs off 10 minutes per camera (no account lockout). Check the vault entry; do **not** retry rapidly. |
| Device lost or stolen | Gateway: `gateway devices revoke <dev_id>` (immediate, signed receipt via the admin RPC). Cloud: revoke in Web → Devices (best effort, suspends on gateways). |
| Gateway key lost | Clients must re-pair: the gateway ID is derived from its key. Keep `keys/` in an encrypted backup. |
| Recording key lost | Recordings are unrecoverable by design. Back up `keys/recording.agekey` offline. |
| Database lost | Restore from backup. Without it, users re-register (passkeys) and gateways re-enroll. Pairings are stored on the gateways, not in the cloud. |
| Audit chain broken | `cloud audit-verify` shows the first broken ID: investigate tampering; do not repair silently. |

Backups:

- Database: `docker compose exec postgres pg_dump -U eclipse eclipse > backup.sql`.
- Gateway: the `keys/` and `data/` directories.
- Recordings: already encrypted, so they can be copied anywhere.

## 6. Safe removal

Everything belongs to the project namespace `eclipse-cctv*`. Nothing outside it is created or changed.

```powershell
scripts\stop-real-gateway.ps1
bash infrastructure/lab/run-lab.sh down
docker compose down                     # keeps volumes
docker compose down -v                  # ALSO deletes DB, recordings and gateway keys (irreversible)
docker volume rm eclipse-cctv-gomod eclipse-cctv-gocache eclipse-cctv_simclips   # build caches, clips
docker image rm eclipse-cctv/cloud:dev eclipse-cctv/gateway:dev eclipse-cctv/tools:dev eclipse-cctv/lab-router:dev
# finally delete the repository folder, including secrets\ and data\ (gitignored)
```

Before removing, check that the volume names start with `eclipse-cctv` (`docker volume ls --filter name=eclipse-cctv`). Do not use `docker system prune`: it would touch other projects on the host.

## 7. Reproducible builds

- Go: version 1.26 via `golang:1.26-alpine@sha256:7092ef53…`, `CGO_ENABLED=0`, `-trimpath`, `-buildvcs=false`, `go.sum` locked. govulncheck is clean.
- Runtime base: `alpine:3.22@sha256:49340b34…`.
- Third-party images are pinned by digest: postgres 17.12, coturn 4.19.2, mediamtx 1.22.1, ffmpeg 9.0.2 (linuxserver `latest` tag at `sha256:e8310ad0…`).
- Web: `package-lock.json`, `npm ci`, exact dependency versions. npm audit: 0 vulnerabilities.
- To rebuild identically: check out the commit, then run `npm ci && npm run build` in `apps/web` and `docker compose build --no-cache`.
- Dependency inventory and versions: [DEPENDENCY_REPORT.md](DEPENDENCY_REPORT.md).

## 8. Configuration reference

All variables are listed with comments in [.env.example](.env.example). The ones that matter most for production:

| Variable | Default | Production |
|---|---|---|
| `ECLIPSE_PUBLIC_ORIGIN`, `ECLIPSE_RP_ID` | `http://localhost:18080`, `localhost` | `https://<domain>`, `<domain>` |
| `ECLIPSE_COOKIE_SECURE` | `false` | `true` |
| `ECLIPSE_TRUST_PROXY` | `false` | `true` only behind your own proxy |
| `ECLIPSE_WEB_DIR` | `/web` | `none` switches the cloud-served web client off (native apps only; T-17). A separately served web origin is not yet supported (KI-01). |
| `ECLIPSE_APP_ORIGINS` | empty | Exact origins of packaged TV/native apps, as sent in their `Origin` header (check the TV app's first request in the cloud log) |
| `ECLIPSE_TURN_URLS` | local | `turns:<domain>:5349?transport=tcp,turn:<domain>:3478?transport=udp` |
| Gateway `ECLIPSE_CLOUD_URL` | — | `wss://<domain>/ws/gateway` |
| Gateway `ECLIPSE_MAX_MAIN_PER_DEVICE` | 4 | Keep low; grids use sub-streams |
