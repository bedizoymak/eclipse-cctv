# Test Report

Date: 2026-12-10. Code state: the commit containing this file. Every result below was produced on this server during the mission. Raw outputs are linked. Results that were **not** tested are listed as such. Nothing is marked PASS without a run.

## Summary

| Area | Result | Evidence |
|---|---|---|
| Go unit tests (all packages) | **175 passed, 0 failed, 4 skipped** (the skips need a database; they pass in the DB run) | [reports/tests/go-unit.txt](reports/tests/go-unit.txt) |
| Go cloud package with PostgreSQL (unit + integration) | **30 passed, 0 failed, 0 skipped** | [reports/tests/go-integration.txt](reports/tests/go-integration.txt) |
| `go vet ./...` | clean | — |
| `go test -race` | **NOT RUN.** The containerised toolchain builds with `CGO_ENABLED=0`, and the race detector needs cgo. Known races N-09 were fixed by review, not by tooling. | KI-21 |
| Web unit tests (vitest) | **31 passed** (protocol, cross-language vectors, grid layout) | `apps/web/tests/unit/` |
| Web end-to-end (Playwright, real Chromium, virtual passkey authenticator, real stack) | **1 passed**, 1 skipped (a debug-only spec) | `apps/web/tests/e2e/web.spec.ts` |
| TV protocol tests (node:test) | **7 passed** | `apps/tv/test/protocol.test.mjs` |
| Mobile (Flutter) | **NOT RUN.** The Flutter SDK is not installed on this server (KI-11). `apps/mobile/test/protocol_test.dart` exists but was never executed. | — |
| TV app on a real TV / Tizen emulator | **NOT RUN** (KI-11) | — |
| CGNAT lab (Docker) | **Every scenario behaved as expected** (see below) | [reports/lab/lab-results.md](reports/lab/lab-results.md) |
| Real cameras, progressive 1/4/9/18, main and sub | **All sessions OK, 0 % RTP loss** | PERFORMANCE_REPORT.md, `reports/bench/real/` |
| Real-camera soak, 20 min, 4 cameras, 2 cloud restarts | **4/4 sessions uninterrupted** (≈18,000 frames each, 0 RTP loss); gateway reconnected in 1.6 s / 1.7 s; memory stable at about 33 MB | `reports/soak/`, PERFORMANCE_REPORT.md §4 |
| govulncheck v1.1.4 | No vulnerabilities found | [reports/deps/govulncheck.txt](reports/deps/govulncheck.txt) |
| npm audit (web) | 0 vulnerabilities | [reports/deps/npm-audit.txt](reports/deps/npm-audit.txt) |
| Secret scan (vault-backed real camera password + lab secrets + PEM/age keys + URL credentials) | 212 files, **0 findings**. Positive control: 3/3 planted leaks detected. | `scripts/secret-scan.ps1` |

Coverage by statements (unit run only, without DB): proto 88.5 %, softauthn 85.7 %, recording 71.2 %, gateway 46.1 %, cloud 17.1 % (cloud logic is mostly covered by the DB integration run, which does not measure coverage). `internal/media`, `internal/onvif` and `internal/client` have **no unit tests** (KI-21).

## Security tests

| Threat | Test | Result |
|---|---|---|
| Cloud/signaling MITM: SDP fingerprint swapped | lab `mitm-sdp`; `TestE2EMaliciousRelay` | Rejected: `answer rejected: envelope: bad signature` |
| Signature corrupted | lab `mitm-sig` | Rejected |
| Answer re-signed with an attacker key | lab `mitm-attacker-key`; web Playwright screenshot 14 | Rejected (key not pinned) |
| Unknown, revoked, suspended or foreign-key device | `TestHandleOfferRejections` | Rejected (`ErrUnauthorized`) |
| Linked but unpaired device | lab `unauthorized` | Refused client-side (no pinned gateway key). Gateway-side refusal: unit test only (KI-26). |
| Replay: same nonce, stale/future timestamp, pre-restart offer | `TestHandleOfferAcceptAndReplay`, `TestHandleOfferRejections`, `TestOfferPredatingRestartRejected` | Rejected (`ErrReplay`) |
| Camera outside the allowlist, unknown or disabled camera | `TestHandleOfferRejections`, `TestRPCAuthorization` | Rejected |
| Offer with send direction or implicit sendrecv | `TestCheckOfferSDP`, `TestCheckOfferSDPImplicitSendrecv` | Rejected |
| Pairing: wrong secret, expired, reused, junk-proof DoS, failure burst | `TestPairingRejections`, `TestPairingExpiry`, `TestPairingSingleUse`, `TestPairingJunkProofsDoNotBurnCodes`, `TestPairingFailureBurstPauses`, `TestPairingOutstandingCap` | As specified |
| Session limits, including 32 concurrent reservations | `TestSessionLimits` (sequential), `TestCheckLimitsConcurrentReservations` (concurrent) | Caps enforced; exactly the cap succeeds concurrently; slots released |
| Revocation closes live sessions; gateway receipt | `TestRevocationClosesSessions`; lab `revoke` + `after-revoke` | Signed receipt delivered; next session `403 unauthorized` |
| Device token revoking another device | `TestIntegrationDevicesGatewaysSignal` | `403` |
| Cross-tenant access (gateways, devices, audit) | `TestIntegrationDevicesGatewaysSignal` | `404` / no leak |
| Passkey from the wrong origin; logout | `TestIntegrationPasskeyFlow` | Rejected; session invalid after logout |
| One-time tokens: expired, reused | `TestIntegrationOneTimeTokens` | Rejected |
| Gateway WebSocket: bad signature, reused enrollment token | `TestIntegrationDevicesGatewaysSignal` | Rejected |
| Origin/CSRF, app-origin CORS, security headers, static path traversal | `TestOriginCheck`, `TestAppOriginCORS`, `TestSecurityHeaders`, `TestStaticTraversal` | Pass |
| Spoofed `X-Forwarded-For` | `TestClientIPTrustProxySpoof` | Right-most entry only |
| Cloud-provided ICE server pointing into the LAN or at a privileged port; host-name pinning | `TestICEURLIsPublic`, `TestPinICEURLLiterals` | Ignored / pinned |
| Recording tamper, truncation, wrong key | `TestTamperDetected`, `TestTruncationDetected`, `TestWrongIdentityCannotDecrypt` | Detected / refused |
| Log redaction (URL credentials, Digest, credential-named keys, registered secrets) | `TestString`, `TestHandler`, `TestHandlerSensitiveKeys`, `TestRegisterSecret` | Redacted |
| Cross-language signature vectors (Go ⇄ TypeScript ⇄ TV JS) | `TestVectors`, web `vectors.test.ts`, TV `protocol.test.mjs` | Identical results |

### Manual checks (this session, against the running stack)

| Check | Result |
|---|---|
| A segment from SIM-02, copied into SIM-01's folder under a SIM-01 name, requested for playback | Refused: `playback rejected: segment header mismatch`; the session closes without frames. The test file was removed afterwards. |
| `http://127.0.0.1:18081/metrics` from the host | Not reachable (no port mapping) |
| `/metrics` inside the gateway container without the admin token | `403 Forbidden` |
| coturn effective config | `no-tcp-relay`, `allowed-peer-ip=10.88.2.30`, IPv6 private ranges denied. Forced-relay session still works (20 fps). |
| Synthetic stack after the review-02 changes | Live direct (host/prflx, 20 fps, 0 loss), forced relay (relay/prflx, 20 fps), encrypted playback (161 frames, 0 loss) |

### Bug found by these checks

The first smoke test after the review-02 changes hung: a scripted edit had locked the session mutex twice on the first live frame (a deadlock). The unit tests did not catch it because `TestE2EControlAndPlayback` exercises control and playback, not the live first-frame path. It was fixed before commit, and the synthetic, real-camera and lab runs above all use the fixed build. Adding a live-path E2E unit test is part of KI-21.

## CGNAT lab (Docker, `infrastructure/lab`)

Topology: gateway behind a home NAT **and** a carrier-grade NAT (100.64.0.0/10); the client behind its own NAT; cloud and TURN on a simulated Internet. There is no route to the real Internet. Latest run 2026-12-10T03:26Z:

| Scenario | Result |
|---|---|
| Inbound to the carrier NAT's public address (gateway API, ICE port) | Blocked (no port forwarding); private LAN not routable |
| Real Internet from client, gateway, cloud | None (expected) |
| Cone NAT, automatic ICE | OK, host/prflx (direct), first frame 1034 ms, 20 fps, 0 loss |
| Cone NAT, forced relay | OK, relay/prflx, 2071 ms, 20 fps |
| MITM × 3 | All rejected |
| Unauthorized device | Refused |
| Symmetric CGNAT, automatic | OK, host/relay, first frame **5710 ms** (KI-15) |
| Symmetric CGNAT, forced relay | OK, relay/prflx, 2052 ms |
| Gateway cloud link after the CGNAT re-map / after restore | Reconnected after 21.6 s / 14.1 s |
| Cloud restart | Gateway reconnected **1.4 s** after the restart command (new cloud listening after 0.4 s); live session afterwards OK, 1042 ms |
| Internet outage (uplink cut for 20 s) | Reconnected 20.5 s after the cut began (≈0.5 s after the link returned); live afterwards OK, 1077 ms |
| Gateway-side revocation | Signed receipt; next session `403 unauthorized` |

Corrections to earlier lab reports:

- **Cloud restart.** The 03:08Z run reported "reconnect after cloud restart: 1 s", but the live test after it failed with `503 gateway offline`. The timing helper used second-resolution timestamps and matched a connection made *before* the restart. In reality the gateway needed 35 s, because one short connection to the shutting-down cloud left its back-off high. Two fixes:
  - The gateway back-off now resets after every successful authentication (D-025).
  - The lab measures with nanosecond timestamps and only counts a connection after the new cloud is listening.
- **Outage.** The earlier "12 s" outage figure came from the same measurement flaw.

## Real cameras

Scope (user authorisation): **read-only** local integration with the 18 listed cameras (192.168.1.201–218).

- No configuration was changed, and there were no reboots, no firmware actions, no password changes, no audio, and no PTZ.
- The password was injected from the vault only.
- Live tests only count frames and bytes; nothing is decoded or stored, and no real footage leaves the host.
- Recording, screenshots and playback demos use synthetic video only.

| Test | Result |
|---|---|
| Inventory (ONVIF device info, capabilities, profiles, stream URIs; RTSP DESCRIBE/SETUP/PLAY for 6 s per stream) | 18/18 reachable, ONVIF auth ok, main and sub streams play; models C310 (5), C320WS (3), C530WS (10) (CAMERA_INVENTORY.md) |
| Benchmarks A–D (1/4/9/18 cameras) × main/sub | 8/8 stages, all sessions OK, 0 % loss (PERFORMANCE_REPORT.md) |
| Main-stream cap enforcement | With the default cap of 4, the 9- and 18-camera main stages returned `403` for sessions 5+ (`reports/bench/real-capped/`). This is intended. Re-run with the cap raised: 18/18 OK. |
| After the review-02 changes (4 cameras, sub) | 4/4 OK, host/host, 0.80 s first frame, 15 fps, 0 loss (`reports/bench/real/post-review02-smoke.json`) |
| Final build, after the review-03 changes (CAM-01, -06, -10, -18; all three models; sub) | 4/4 OK, host/host, first frame 840–894 ms, 14.3–16.7 fps, 0 loss (`reports/bench/real/final-smoke.json`) |
| Motion events on real cameras | **NOT TESTED** (disabled by scope; KI-14) |
| Recording of real cameras | **Deliberately not done** (privacy rule) |

## Final synthetic stack check (rebuilt images, 2026-12-10 ≈04:00Z)

After the review-03 changes, the images were rebuilt and `coturn` and `gateway-sim` were recreated. `coturn` now reads its only private peer (10.88.2.30) from `TURN_ALLOWED_PEERS`. Live, SIM-01/02: direct host/prflx and forced relay relay/prflx, both 20 fps, 0 loss. Encrypted playback of a recording: 121 frames, 0 loss.

## How to reproduce

```bash
scripts/go.sh vet ./... && scripts/go.sh test ./... -count=1
# DB integration: a database whose name ends in _test, reachable on the backend network
ECLIPSE_GO_NET=eclipse-cctv_backend ECLIPSE_GO_ENV="ECLIPSE_TEST_DATABASE_URL=postgres://…/eclipse_test?sslmode=disable" scripts/go.sh test ./internal/cloud/ -count=1 -v
cd apps/web && npm test && npm run e2e
cd apps/tv && node --test test/
bash infrastructure/lab/run-lab.sh all
powershell scripts/secret-scan.ps1
```
