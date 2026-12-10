# Supervisor Review (summary of reviews 01–03)

Agent B is an independent supervisor subagent. It did not write production code, received only file paths and its own instructions, and wrote its reviews to `docs/supervisor/`. The full texts are the authoritative record; this file summarises them and records how Agent A responded.

| Review | Scope | Result |
|---|---|---|
| [01 – Design](docs/supervisor/01-design-review.md) | ARCHITECTURE.md + THREAT_MODEL.md before any code (technology choices, protocol, threat model) | **Approve the direction with conditions.** 1 CRITICAL (F-01), 4 HIGH (F-02…F-05), 11 MEDIUM. No numeric score (design only). |
| [02 – Code & security](docs/supervisor/02-code-security-review.md) | All code, tests and evidence after the first full implementation | **69.0 / 100.** No CRITICAL; H-1 (HIGH, carried F-01 residual), N-01…N-21 |
| [03 – Final](docs/supervisor/03-final-review.md) | Verification of the review-02 fixes, fresh pass over the diff, documentation claims | **71.0 / 100. ACCEPT WITH MODIFICATIONS, approved with conditions.** No CRITICAL; H-1 still PARTIAL; R3-01…R3-08 |

## Final score (review 03)

| Area | Weight | Score (0–10) | Weighted |
|---|---|---|---|
| Security | 30 | 7.0 | 21.0 |
| Architecture | 20 | 7.5 | 15.0 |
| Functionality | 20 | 7.0 | 14.0 |
| Code quality | 15 | 7.0 | 10.5 |
| Performance | 10 | 7.0 | 7.0 |
| Maintainability | 5 | 7.0 | 3.5 |
| **Total** | 100 | | **71.0** |

The score was given **before** the developer's response to review 03 (below). Agent B has not re-scored those changes, so they are not counted in the 71.0.

## How the major findings were handled

| Finding | Severity | Outcome |
|---|---|---|
| F-01: a cloud-served web client defeats "the cloud cannot add viewers" | CRITICAL (01) | **Design changed** (D-007): granting operations exist only on the gateway's local CLI / loopback API, and remote RPC can only revoke. The residual for the browser client is documented as H-1 / T-17 / KI-01. |
| F-02 … F-05: mobile key handling, signature canonicalisation, revocation guarantees, SDP/data-channel/renegotiation authorisation | HIGH (01) | Review 02: F-02 resolved in source (runtime **unverified**, apps not built), F-03 mostly resolved, F-04 mostly resolved (gateway revocation with signed receipt; cloud revoke labelled "not guaranteed"), F-05 resolved. F-01 itself: PARTIAL, residual HIGH = H-1. |
| H-1: the cloud still serves the web app and its pairing page | HIGH (02, 03) | **PARTIAL.** SECURITY.md states the caveat; `ECLIPSE_WEB_DIR=none` switches the browser client off. A separately served web origin needs browser Bearer authentication, which is not implemented (R3-02, D-027, P-03). This is the main condition for external users. |
| N-01: the cloud can aim gateway ICE traffic at the LAN | MEDIUM (02) | Filter added (02 → PARTIAL). After review 03: DNS-rebinding fix (host names pinned), port restriction. `turns:` residual in KI-28. |
| N-02 … N-20 | MEDIUM/LOW (02) | Resolved: N-02, N-03, N-04, N-05, N-08, N-09, N-11, N-16, N-18. Mostly resolved: N-19, N-20. Partial: N-10, N-17. Deferred to KNOWN_ISSUES: N-07, N-12, N-13, N-14, N-15, N-21. |
| R3-01, R3-05, R3-07, R3-08 | MEDIUM/LOW (03) | Fixed after review 03 (D-027), with tests `TestPinICEURLLiterals` and `TestCheckLimitsConcurrentReservations`. |
| R3-02, R3-03, R3-06 | MEDIUM/LOW (03) | Documentation corrected (SECURITY, THREAT_MODEL, KNOWN_ISSUES, PRODUCTION_CHECKLIST, API_DOCUMENTATION, DEPLOYMENT, TEST_REPORT). |
| R3-04 | LOW (03) | KI-27. |

## Conditions attached to the approval (review 03)

1. Fix H-1 / R3-02 properly (browser Bearer auth + separately served web origin) before any external user. **Open.**
2. Enforce the ICE filter at connection time. **Addressed** for `stun:`/`turn:`; `turns:` residual documented (KI-28).
3. Correct the replay claim, the documentation errors and the `TURN_ALLOWED_PEERS` default. **Done.**
4. Add a concurrent session-limit test, a live-path test and a swapped-segment playback test. **Partly done:** the concurrency test was added. The live-path and playback-header tests remain (KI-29); the header check was verified manually.
5. Build and run the mobile and TV apps before claiming anything about them. **Open** (KI-11); the reports mark them UNTESTED.

## What Agent B could and could not verify

- **Re-ran:** `go vet`, the full Go unit suite (173 passed, 4 DB-gated skips), web unit tests (31). It checked every test name cited in the documents automatically, and all exist.
- **Read only (not allowed to run):** DB integration tests, the CGNAT lab, real-camera benchmarks, soak; the race detector cannot run in the cgo-free toolchain.
- Agent B could approve routine, reversible engineering decisions only. No OS permissions, security exceptions, purchases or destructive operations were requested or needed.
