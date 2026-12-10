# Dependency Report

Generated 2026-12-10. Raw scanner output: [reports/deps/govulncheck.txt](reports/deps/govulncheck.txt), [reports/deps/npm-audit.txt](reports/deps/npm-audit.txt).

## Vulnerability scans

| Scanner | Scope | Result |
|---|---|---|
| `govulncheck v1.1.4` (symbol-level, Go vuln DB) | `services/...` (gateway, cloud, probe, fakeonvif) | **No vulnerabilities found** after the fix below |
| `npm audit` | `apps/web` (prod + dev) | **0 vulnerabilities** |
| Pion advisory GHSA-9pr8-85xc-qhv7 (flagged in supervisor review 01) | pion/webrtc | Using v4.2.29, which is above the fixed 4.2.28 |

**Fixed during the mission:** the first govulncheck run reported **GO-2026-6278** (weak PRNG for the WebSocket mask key) in `github.com/gorilla/websocket v1.5.3`. This is an indirect dependency through gortsplib's RTSP-over-WebSocket support, which Eclipse does not use. There is no tagged release with the fix, so the module is pinned to the advisory's fixed commit `v1.5.4-0.20240701034025-d67f41855da4`. All Go tests pass after the upgrade.

## Go modules (direct)

| Module | Version | License | Purpose |
|---|---|---|---|
| github.com/pion/webrtc/v4 | v4.2.29 | MIT | WebRTC (DTLS-SRTP, ICE) gateway and probe |
| github.com/pion/ice/v4, interceptor, rtp, sdp/v3 | v4.4.9 / v0.1.51 / v1.10.6 / v3.0.20 | MIT | ICE, RTCP feedback, SDP policy checks |
| github.com/bluenviron/gortsplib/v5 | v5.7.1 | MIT | RTSP client (TCP, video only) |
| github.com/bluenviron/mediacommon/v2 | v2.10.1 | MIT | H.264 parsing (SPS, access units) |
| filippo.io/age | v1.4.0 | BSD-3-Clause | Recording encryption (hybrid ML-KEM-768 + X25519) |
| github.com/go-webauthn/webauthn | v0.18.2 | BSD-3-Clause | Passkeys (cloud) |
| github.com/jackc/pgx/v5 | v5.13.0 | MIT | PostgreSQL driver (extended protocol only) |
| github.com/coder/websocket | v1.8.16 | ISC | Gateway ↔ cloud link |
| github.com/google/uuid | v1.6.0 | BSD-3-Clause | IDs |
| golang.org/x/time | v0.14.0 | BSD-3-Clause | Rate limiting |

Toolchain: Go 1.26 (`golang:1.26-alpine` build image), `CGO_ENABLED=0`, `-trimpath`. Builds are reproducible from `services/go.sum`.

## Web (apps/web)

| Package | Version | License | Scope |
|---|---|---|---|
| react / react-dom | 19.3.1 | MIT | runtime |
| lucide-react | 1.89.0 | ISC | runtime (icons) |
| vite, @vitejs/plugin-react | 8.4.2, 6.3.1 | MIT | build |
| tailwindcss, @tailwindcss/vite | 4.3.5 | MIT | build |
| typescript | 7.0.2 | Apache-2.0 | build |
| vitest | 5.1.2 | MIT | test |
| @playwright/test | 1.65.2 | Apache-2.0 | test |

The production bundle contains only React, React DOM and the Lucide icons. It ships no analytics or third-party network calls, and the CSP restricts it to `connect-src 'self'`.

## Mobile / TV (source only, not built)

| Package | Version | License | Note |
|---|---|---|---|
| flutter_webrtc | 1.7.0 | MIT | media |
| flutter_secure_storage | 11.2.0 | BSD-3-Clause | token + pinned gateway keys |
| local_auth | 3.0.2 | BSD-3-Clause | biometric gate (UX), keys also bound to biometrics natively |
| pointycastle | 4.0.0 | MIT | **verify only** (device keys live in Keystore / Secure Enclave) |

TV (Tizen) uses no third-party packages (WebCrypto + WebRTC from the platform).

## Container images

| Image | Tag / version | License | Used for |
|---|---|---|---|
| golang | 1.26-alpine | BSD-3-Clause | build only |
| alpine | 3.22 | MIT (+ package licenses) | gateway / cloud / tools runtime base |
| postgres | 17-alpine (17.12, digest `cc4e2396…`) | PostgreSQL License | cloud database |
| coturn/coturn | 4.19.2 | BSD-3-Clause | TURN/STUN |
| bluenviron/mediamtx | 1.22.1 | MIT | **lab/simulator only** (synthetic RTSP cameras) |
| linuxserver/ffmpeg | 9.0.2-cli-ls92 (digest `e8310ad0…`) | GPL (FFmpeg build) | **lab/simulator only** (synthetic clips). Never shipped with the product. |

All licenses are permissive (MIT, BSD, ISC, Apache-2.0, PostgreSQL) except the lab-only FFmpeg image (GPL). That image is used only to generate synthetic test video and is not part of any deliverable artifact.

## Rejected dependencies (see DECISION_LOG D-003, D-008)

- **go2rtc, Frigate:** these bring their own unauthenticated HTTP APIs and UIs and do not fit the signed E2E session model.
- **pion/webrtc v5 (RC):** pre-release.
- **age X25519-only recipients:** replaced by the hybrid post-quantum recipient.
