# Eclipse CCTV

A privacy-first, vendor-independent IP camera platform (MVP). Cameras stay on the local network. A small **gateway** next to them makes only outbound connections. Video goes **end-to-end encrypted** from the gateway to your phone, browser or TV, directly or through a relay that cannot decrypt it. It needs no open ports, no VPN and no static IP, and it works behind carrier-grade NAT.

> Status: **MVP for evaluation, not production.** See [FINAL_REPORT.md](FINAL_REPORT.md), [KNOWN_ISSUES.md](KNOWN_ISSUES.md) and [PRODUCTION_CHECKLIST.md](PRODUCTION_CHECKLIST.md).

## What it does

- **Live view:** single camera or grids of 1/4/9/16/18/25. Grids use sub-streams automatically; full screen switches to the main stream.
- **Encrypted recording** on the gateway (age, hybrid ML-KEM-768 + X25519). Playback travels over the same E2E channel as live video.
- **Motion events** from ONVIF PullPoint (verified on the ONVIF simulator; disabled on the real cameras in this mission).
- **Camera discovery and inventory** over ONVIF and RTSP (read-only). Health monitoring, reconnects, one shared upstream per camera×stream.
- **Accounts with passkeys only** (no passwords). Device linking, invites, and a hash-chained audit log.
- **Gateway pairing** with a one-time code shown only on the gateway. The cloud can never grant access to a camera.
- **Clients:** web (React/TypeScript), mobile (Flutter, source only) and TV (Tizen, source only).

## Architecture in one picture

```text
 Cameras ──RTSP/ONVIF (LAN)──▶ Gateway ──outbound WSS──▶ Cloud (auth, signaling, audit)   ◀── HTTPS ── Clients
                                   │                     TURN (relays ciphertext only)
                                   └═══════ DTLS-SRTP, end-to-end, signed + pinned keys ═══════▶ Clients
```

Details: [ARCHITECTURE.md](ARCHITECTURE.md). Security model: [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md).

## Prerequisites

| Tool | Version used | Needed for |
|---|---|---|
| Docker with Compose v2 | Docker Desktop, Compose v5.7.0 | Everything (cloud, gateway-sim, PostgreSQL, coturn, simulators, Go toolchain, CGNAT lab) |
| Node.js + npm | Node 26.13 | Web client build and tests, TV protocol tests |
| PowerShell 5.1+ | Windows PowerShell 5.1 | `scripts/*.ps1` |
| Bash (Git Bash on Windows) | — | `scripts/go.sh`, CGNAT lab |
| Go | **not needed on the host**: `scripts/go.sh` runs `golang:1.26-alpine` in a container with `CGO_ENABLED=0` | Building and testing `services/` |
| Flutter SDK / Tizen Studio | not installed here | Mobile / TV apps (source only, never built; KI-11) |

The evaluation stack was developed and tested on Windows 11 with Docker Desktop. On Git Bash, set `MSYS_NO_PATHCONV=1` for commands that pass container paths.

## Installation

```powershell
git clone <repository-url> eclipse-cctv
cd eclipse-cctv

# Random dev secrets (0600 files under .\secrets, gitignored). No default passwords exist anywhere.
scripts\init-secrets.ps1

# Web client (the cloud serves apps/web/dist at /web)
cd apps\web; npm ci; npm run build; cd ..\..

# Build the images (Go is compiled inside the Dockerfile; base images are pinned by digest)
docker compose build
```

## Configuration

- **Environment:** every variable, with its default and its production value, is listed in [.env.example](.env.example) and [DEPLOYMENT.md](DEPLOYMENT.md). Copy it to `.env` only if you need overrides. `.env` is gitignored and must never contain secrets.
- **Secrets** are files, never environment defaults or committed values:
  - `secrets/` (created by `init-secrets.ps1`): `db_password`, `database_url`, `turn_secret` (shared by the cloud and coturn), `sim_camera_password`. The one-time `enroll_token` is added during startup (below).
  - Camera passwords: the gateway reads `password_secret: <name>` from `ECLIPSE_SECRETS_DIR/<name>`, or from the process environment `ECLIPSE_SECRET_<NAME>`. They are never read from the config file.
- **Gateway camera configuration:** `config/gateway.sim.json` (synthetic cameras, used by `docker compose`) and `config/gateway.real.json` (the 18 cameras tested in this project; it holds addresses and the user name, but no password).
- **Ports:** everything binds to `127.0.0.1` (18080 cloud/web, 18478 STUN/TURN, 18555/udp gateway-sim ICE). The gateway admin API stays inside its container or loopback.

## Startup (synthetic cameras, local only)

```powershell
docker compose up -d
docker compose ps                                   # postgres, cloud, gateway-sim healthy

# Owner account: one-time setup token, then open http://localhost:18080 and register a passkey
docker compose exec cloud cloud setup-token

# Enroll the gateway in the owner's account
docker compose exec cloud cloud enroll-token --email <owner e-mail> > secrets\enroll_token
docker compose up -d --force-recreate gateway-sim   # wait for "connected to cloud" in the log
Clear-Content secrets\enroll_token

# Pair a viewing device: the code is shown only on the gateway; enter it in the web app under "Pair gateway"
docker compose exec gateway-sim gateway pair --role admin --cameras "*" --ttl 10
```

- **Real cameras:** see [DEPLOYMENT.md](DEPLOYMENT.md) §2. On the development server, the real-camera gateway runs as a native Windows process, because a Docker network there overlaps the camera LAN (KI-02).
- **CGNAT lab:** see DEPLOYMENT.md §3.

**Shutdown:**
- `docker compose down` stops everything and keeps the data.
- `docker compose down -v` also deletes the volumes (database, keys, synthetic recordings).
- Recovery and safe removal: DEPLOYMENT.md §4–6.

## Testing

```bash
# Go: vet + unit tests (all packages; 4 tests skip without a database)
scripts/go.sh vet ./...
scripts/go.sh test ./... -count=1 -cover

# Go: cloud package against PostgreSQL (needs a database whose name ends in _test, reachable on the stack's backend network)
ECLIPSE_GO_NET=eclipse-cctv_backend \
ECLIPSE_GO_ENV="ECLIPSE_TEST_DATABASE_URL=postgres://<user>:<password>@postgres:5432/<name>_test?sslmode=disable" \
  scripts/go.sh test ./internal/cloud/ -count=1 -v

# Web: unit tests, then end-to-end in Chromium against the running stack
# (prerequisites: docker compose up -d, an owner created with `probe owner-bootstrap --state-dir data/lab/owner`, gateway-sim enrolled; see the header of apps/web/tests/e2e/web.spec.ts)
cd apps/web && npm test && npm run e2e

# TV protocol tests (shared cross-language vectors)
cd apps/tv && node --test test/

# CGNAT lab: builds, bootstraps, runs every scenario, writes reports/lab/
bash infrastructure/lab/run-lab.sh all
bash infrastructure/lab/run-lab.sh down
```

- **Secret scan:** `powershell scripts\secret-scan.ps1` scans the working tree for planted secrets, keys and URL credentials. On the development server it also uses the real camera password from the vault as a search term.
- **Results** of every run in this project are in [TEST_REPORT.md](TEST_REPORT.md) and `reports/`. The race detector (`-race`) cannot run with the cgo-free toolchain (KI-21).

**Site-specific scripts.** `scripts/start-real-gateway.ps1`, `scripts/camera-inventory.ps1` and `scripts/secret-scan.ps1` call the development server's local password vault through a fixed path. They run on that host only. Elsewhere, put the camera password into `ECLIPSE_SECRETS_DIR/camera_password` or into the gateway's process environment (`ECLIPSE_SECRET_CAMERA_PASSWORD`). The scripts never print the password.

## Repository layout

| Path | Contents |
|---|---|
| `services/` | Go module: `cmd/gateway`, `cmd/cloud`, `cmd/probe` (headless test client), `cmd/fakeonvif` (ONVIF simulator); `internal/{proto,gateway,cloud,media,onvif,recording,redact,softauthn,client}` |
| `apps/web` | Web client (React 19, TypeScript, Vite, Tailwind), vitest + Playwright |
| `apps/mobile` | Flutter app (source only; untested) |
| `apps/tv` | Tizen web app (source only; protocol tests run under Node) |
| `infrastructure/lab` | CGNAT lab (Docker): routers with cone/symmetric NAT, no Internet access |
| `infrastructure/turn` | coturn entrypoint (private peers denied) |
| `config/` | Gateway configs: `gateway.sim.json` (synthetic), `gateway.real.json` (the 18 Tapo cameras, no secrets) |
| `scripts/` | Secrets init, real gateway start/stop, benchmarks, soak, inventory, secret scan, Go wrapper |
| `reports/` | Test, benchmark, lab, soak and dependency evidence |
| `docs/` | Screenshots (synthetic video only) and supervisor reviews |

## Documentation

| Document | Purpose |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, data flows, protocols |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, attackers, threats → controls → tests |
| [SECURITY.md](SECURITY.md) | Claims, cryptography, secrets handling, hardening |
| [NETWORK_ISOLATION.md](NETWORK_ISOLATION.md) | Recommended camera VLAN design (documentation only) |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | Cloud API, gateway protocol, RPC, local admin API |
| [DEPLOYMENT.md](DEPLOYMENT.md) | Start, stop, recovery, safe removal, reproducible builds |
| [CAMERA_INVENTORY.md](CAMERA_INVENTORY.md) / [.json](CAMERA_INVENTORY.json), [CAMERA_COMPATIBILITY_REPORT.md](CAMERA_COMPATIBILITY_REPORT.md) | The 18 cameras, as probed read-only |
| [TEST_REPORT.md](TEST_REPORT.md), [PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md) | Results and evidence |
| [DECISION_LOG.md](DECISION_LOG.md), [SUPERVISOR_REVIEW.md](SUPERVISOR_REVIEW.md) | Decisions and independent reviews |
| [DEPENDENCY_REPORT.md](DEPENDENCY_REPORT.md), [KNOWN_ISSUES.md](KNOWN_ISSUES.md), [PRODUCTION_CHECKLIST.md](PRODUCTION_CHECKLIST.md) | Supply chain, open issues, the road to production |
| [FINAL_REPORT.md](FINAL_REPORT.md) | Mission summary and recommendation |

## Principles

Security > privacy > reliability > functionality. Only standard cryptography is used. There are no default passwords. Camera credentials never leave the gateway, and the cloud stores no footage, no camera credentials and no private keys. Real camera footage is never recorded, screenshotted or uploaded during development; demos use synthetic video.
