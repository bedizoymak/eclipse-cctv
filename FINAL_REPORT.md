# Final Report: Eclipse CCTV overnight mission

Date: 2026-12-10. Repository: `C:\Users\Bediz\Documents\eclipse-cctv` (local Git only, never pushed).

## Verdict

| Item | Value |
|---|---|
| Git commits | **9** (milestone commits; `git log --oneline`) |
| Supervisor score (Agent B, review 03) | **71.0 / 100**, with no unresolved CRITICAL finding (review 01: design approved with conditions; review 02: 69.0) |
| Supervisor recommendation | **ACCEPT WITH MODIFICATIONS** (approved with conditions) |
| Developer recommendation | **ACCEPT WITH MODIFICATIONS** |

The core works end to end and was measured on real hardware. Before any external user, the web client must stop being served by the cloud (HIGH, KI-01), and the mobile and TV apps must be built and tested.

The score was given before the review-03 fixes were made, so those fixes are not counted in it (SUPERVISOR_REVIEW.md).

## What was built

| Component | State | Tested |
|---|---|---|
| **Gateway** (Go) | ONVIF discovery and inventory, RTSP ingest with one upstream per camera and stream, main/sub selection, health, reconnect with auth back-off, motion events, encrypted recording (age, hybrid ML-KEM-768 + X25519) with retention, E2E WebRTC sessions and playback, outbound-only cloud link, local identity (ECDSA P-256), ACL, pairing, signed revocation receipts, loopback admin API | Unit, integration, lab, 18 real cameras |
| **Cloud** (Go) | Passkey login (WebAuthn), device registration and pairing relay, signed signaling relay, short-lived TURN credentials, health, hash-chained audit log, PostgreSQL. It never holds camera credentials, private keys or unencrypted media. | Unit + DB integration, lab |
| **TURN** | coturn with `use-auth-secret`, no TCP relay, private peers denied | Lab (relay paths), manual configuration check |
| **Web** (React 19 / TS / Vite / Tailwind) | Login, pairing, grids 1/4/9/16/18/25 with automatic sub-streams (main stream in full screen), playback, device and ACL management, key verification | vitest 31, Playwright end-to-end against the real stack (synthetic video) |
| **Mobile** (Flutter) | Source: protocol, hardware-backed keys, grid, playback | **Not built or run** (no SDK on the server) |
| **TV** (Tizen web app) | Source: protocol, remote navigation, grid | Protocol tests 7/7; **not run on a TV or emulator** |
| **CGNAT lab** (Docker) | Home NAT + carrier-grade NAT (cone and symmetric), simulated Internet, no real Internet route | Every scenario as expected |

The design is in ARCHITECTURE.md, threats and mitigations in THREAT_MODEL.md, and the security controls in SECURITY.md.

## Security properties and their limits

- **E2E media.** DTLS-SRTP with fingerprints carried in offers and answers that are signed by device and gateway keys. These keys are pinned at pairing (EC1 code with an HMAC proof). Neither the cloud nor TURN can read the video. The lab confirmed that the three MITM variants (forged signature, swapped SDP, attacker key) are rejected.
- **No inbound ports, no VPN.** The gateway only dials out. Behind symmetric CGNAT the session falls back to TURN relay, and the media stays E2E.
- **The cloud cannot add viewers.** Granting access exists only on the gateway's local CLI and loopback API (D-007).
- **Main limitation (HIGH, KI-01):** the browser client is downloaded from the cloud. A compromised cloud could ship modified JavaScript. Native apps do not have this problem, and `ECLIPSE_WEB_DIR=none` switches the browser client off. Fixing it properly requires browser Bearer authentication plus a separately hosted, signed web origin (P-03).
- **Metadata (KI-04).** The cloud can see which camera and stream a device opens, when, and the LAN host candidates.
- The other residuals are listed in KNOWN_ISSUES.md (29 entries: 1 HIGH, 10 MEDIUM, the rest LOW/INFO/environment).

## Test results (all produced during the mission; details in TEST_REPORT.md)

| Area | Result |
|---|---|
| Go unit tests | 175 passed, 0 failed, 4 skipped (DB-gated) |
| Cloud with PostgreSQL | 30 passed. Last run before the review-03 changes, which did not touch cloud code. |
| Web / TV | vitest 31/31; Playwright 1 passed (1 debug spec skipped); TV 7/7 |
| Real cameras, A–D (1/4/9/18) × main/sub | 8/8 stages, every session OK, 0 % RTP loss. Gateway at 18 cameras: about 1.3 % host CPU, 126 MB RAM (main). |
| Main vs sub (18 cameras) | 14.9 vs 1.2 Mbit/s (12.6×); grids therefore use sub-streams |
| First frame | 0.73–0.95 s on the LAN; lab cone NAT 1.03 s, relay 2.07 s, symmetric CGNAT automatic 5.7 s (KI-15) |
| Soak, 20 min, 4 real cameras, 2 cloud restarts | Sessions uninterrupted (≈18,000 frames each, 0 loss); gateway reconnected in 1.6 s / 1.7 s; RAM stable at about 33 MB |
| Final build on real cameras (all 3 models) | 4/4 OK, 0.84–0.89 s, 0 loss |
| Dependencies | govulncheck clean, npm audit 0; base images pinned by digest |
| Secret scan (real password from the vault as a search term) | 226 files, 0 findings |

**Not tested:** mobile and TV apps on devices; motion detection on real cameras (scope); recording real cameras (privacy, deliberately); `go test -race` (cgo-free toolchain); daytime bitrates (benchmarks ran at night); a real public deployment; multi-day soak; fuzzing of RTSP/ONVIF parsers.

## How the work was done

- **Supervision.** Agent B (independent supervisor) reviewed three times: the design before code, the code and security after implementation, and a final review. All CRITICAL and most HIGH/MEDIUM findings were fixed; the rest are in KNOWN_ISSUES.md. Decisions are recorded in DECISION_LOG.md (D-001…D-027).
- **Real cameras.** Read-only: no configuration changes, reboots, firmware, password changes, audio or PTZ. The password came from the vault at runtime and was never written to a file, log, command line or commit. Video was only counted, never decoded or stored. Screenshots and recordings use synthetic video only.
- **Server.** Only the `eclipse-cctv` and `eclipse-cctv-lab` Docker projects were created. No existing container, image, volume, network, firewall rule or service was touched. The 61 other containers on the server were already stopped before the mission and remain so. The change is recorded in the server change log, with a backup and an undo script.

## Environment finding: Docker overlap with the camera network

The existing, unrelated Docker network **`eclipseiso_egress` (192.168.0.0/20)** contains the camera LAN 192.168.1.0/24. Inside Docker Desktop's VM this route shadows the real LAN, so **no container on this server can reach the cameras**. That is why the real-camera gateway runs as a native Windows process (D-011, KI-02).

This network was not changed. Fixing it is the decision of whoever owns that project: give it a non-overlapping subnet (P-40), or keep the gateway native.

## State left behind

| Item | State |
|---|---|
| Docker project `eclipse-cctv` | **Running**, synthetic only: cloud (127.0.0.1:18080), coturn (127.0.0.1:18478), gateway-sim (127.0.0.1:18555/udp), PostgreSQL (internal), RTSP/ONVIF simulators. Nothing is published beyond localhost. |
| Native real-camera gateway | **Stopped** (no connections to cameras overnight). Start with `scripts\start-real-gateway.ps1`, stop with `scripts\stop-real-gateway.ps1`. |
| CGNAT lab (`eclipse-cctv-lab`) | **Removed** (`infrastructure/lab/run-lab.sh down`); rebuild with `run-lab.sh up`. |
| Real-camera footage | None stored anywhere. |
| Git | 9 local commits, not pushed. |

- **Stop:** `docker compose -p eclipse-cctv down`.
- **Remove everything, including data:** `docker compose -p eclipse-cctv down -v`, remove the `eclipse-cctv/*` images, then delete the folder (DEPLOYMENT.md "Safe removal").

## Recommended next steps

1. Browser Bearer authentication and a separately hosted, signed web app (KI-01 / P-03).
2. Build and test the mobile and TV apps on real devices (KI-11).
3. Fuzz and test the RTSP/ONVIF parsers; run `-race` with a cgo toolchain (KI-21).
4. Persistent replay cache and key rotation (KI-03, KI-06).
5. Daytime and multi-day soak on real cameras; trickle ICE to shorten the first frame (KI-10, KI-15).
6. Work through PRODUCTION_CHECKLIST.md before any deployment on the Oracle VPS.
