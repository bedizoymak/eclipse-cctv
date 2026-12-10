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

## Quick start (synthetic cameras, local only)

```powershell
scripts\init-secrets.ps1
cd apps\web; npm ci; npm run build; cd ..\..
docker compose up -d --build
docker compose exec cloud cloud setup-token     # open http://localhost:18080, register the owner passkey
```

Then enroll the gateway and pair a device as described in [DEPLOYMENT.md](DEPLOYMENT.md) §1. Everything binds to 127.0.0.1.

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
