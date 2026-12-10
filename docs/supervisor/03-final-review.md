# Supervisor Review 03: Final Review

Reviewer: Agent B (independent supervisor)
Date: 2026-12-10
Baseline: HEAD `68623f1` (branch `main`). The diff reviewed is `0779b4b..68623f1` (commits `0faa99a` and `68623f1`). **Every `file:line` reference below is for HEAD `68623f1`.** The only untracked path was `reports/soak/` (the soak run that is still going). PERFORMANCE_REPORT.md, SUPERVISOR_REVIEW.md and FINAL_REPORT.md were still being written, so I did not review or score them.
Method: I read the code myself and did not rely on the developer's list of changes. I re-ran the Go and web unit tests. I did not touch cameras, the camera LAN, the lab, the benchmarks or any container.

---

## 1. Summary

The developer fixed most of the review-02 findings, and most fixes are small, correct and covered by new tests. Pairing codes can no longer be burned by junk proofs (N-04). Session limits are now reserved atomically (N-05). `/metrics` is behind the admin token and the local API listens on loopback only (N-03). coturn now has `no-tcp-relay`, a single allowed private peer and IPv6 denials (N-02). A device token can revoke only itself (N-11). ONVIF does not follow redirects (N-18). The data races in N-09 are fixed. The CGNAT lab was re-run with real Internet isolation and a delivered revocation receipt (N-19). THREAT_MODEL now cites only tests that exist (N-16).

I found no new CRITICAL issue and no deadlock or lock-ordering problem in the new code. The remaining weaknesses are:

1. **H-1 is still HIGH.** By default the cloud still serves the web app, including the `/pair` page. The new `ECLIPSE_WEB_DIR=none` switch only turns the web app off. The documented alternative, "a separate pinned origin listed in `ECLIPSE_APP_ORIGINS`", cannot work with the current web client: the client uses only same-origin relative `fetch` calls with cookie authentication, and the app-origin CORS path refuses cookies. The SECURITY.md caveat is now honest about the default.
2. **The new ICE URL filter (N-01) can be bypassed with DNS rebinding.** The filter resolves a hostname once, and Pion resolves it again when it gathers candidates. It also does not restrict ports, so a malicious cloud can still point gateway traffic at the camera LAN through a hostname it controls.
3. **The restart-replay fix (N-10) is partial.** It refuses offers time-stamped before the process started. An offer time-stamped in the future (client clock ahead, or a cloud-induced offset of up to +30 s) can still be replayed once after a restart. SECURITY.md says "Replay protection survives restarts", which overstates this.
4. **Some documentation claims still do not match the code or the evidence.** For example, T-18 says the recording identity is "on a separate volume", which is false. TEST_REPORT says "session limits under concurrency" are tested, but the test is sequential. API_DOCUMENTATION describes `/metrics` as "Prometheus-style", but it returns JSON. Section 3.3 lists all of these.

Mobile (Flutter) and TV (Tizen) apps were never built or run. I count them as untested, not as passing.

### Score

| Area | Weight | Score (0-10) | Weighted | Rationale |
|---|---|---|---|---|
| Security | 30 | 7.0 | 21.0 | Up from 6.5. N-02, N-03, N-04, N-05, N-09, N-11 and N-18 are fixed correctly, and N-06 is fixed to the minimum that review 02 asked for. Deductions: H-1 is still HIGH and its documented mitigation does not work. N-01 can be bypassed by DNS rebinding. The N-10 replay residual remains. F-06 (cleartext metadata) and F-09 (no segment manifest, plaintext recording key) are unchanged. |
| Architecture | 20 | 7.5 | 15.0 | Unchanged. The structure is clean and the outbound-only design holds. Key lifecycle, encrypted envelopes and signed manifests are still missing. |
| Functionality | 20 | 7.0 | 14.0 | Verified: real cameras (8/8 benchmark stages before the fixes; a 4-camera smoke test after them), a full CGNAT lab re-run, and the web client (31 vitest tests, which I re-ran; one Playwright spec, which I did not re-run). Mobile and TV were never built or run, so they are untested and not counted. The full 18-camera benchmark was not repeated after the review-02 fixes. |
| Code quality | 15 | 7.0 | 10.5 | The fixes are small and readable, with 8 new or changed tests. vet is clean and 173 tests pass. Deductions: one fix introduced a deadlock that only a manual smoke run caught (the developer reports this). The live first-frame path, the pending-slot reservation under concurrency and the playback header check have no unit tests. `-race` still cannot run. `media`, `onvif` and `client` still have no tests. |
| Performance | 10 | 7.0 | 7.0 | Unchanged baseline: about 0.8 s to first frame and 0 % loss on real cameras. Lab: 1.0 s direct, 2.0 s relay, and 5.7 s on symmetric CGNAT (KI-15). The gateway now reconnects 1.4 s after a cloud restart because the back-off resets. The soak run is pending and not scored. |
| Maintainability | 5 | 7.0 | 3.5 | Up from 6.0. The new documents are clear (README, API, deployment, test report, production checklist), every test named in the docs exists, and KNOWN_ISSUES is candid. Deductions: the doc/code mismatches in section 3.3. |
| **Total** | 100 | | **71.0 / 100** | Review 02: 69.0 |

**Recommendation: ACCEPT WITH MODIFICATIONS.**
**Approval decision: approved with conditions.** No CRITICAL finding is open. It is approved for continued MVP and internal or lab use. It is **not** approved for external users or for publishing the security claims until the conditions in section 5 are met.

---

## 2. What I ran

| Check | Result |
|---|---|
| `bash scripts/go.sh vet ./...` | **PASS** (exit 0, no findings) |
| `bash scripts/go.sh test ./... -count=1 -v` | **PASS** (exit 0). 177 test and subtest runs: **173 PASS, 4 SKIP** (`TestIntegration*`, which need Postgres), 0 FAIL. This matches TEST_REPORT.md ("173 passed, 4 skipped") and `reports/tests/go-unit.txt`. No tests: `cmd/*`, `internal/client`, `internal/media`, `internal/onvif`. |
| New tests present and passing | `TestICEURLIsPublic`, `TestOfferPredatingRestartRejected`, `TestPairingJunkProofsDoNotBurnCodes`, `TestPairingFailureBurstPauses` |
| `npm test` in `apps/web` | **PASS**: 3 files, **31 tests** (matches TEST_REPORT) |
| Cloud DB integration tests | **Not reproduced** (I may not start containers). `reports/tests/go-integration.txt` (06:30) shows 30 PASS, including `TestIntegrationDevicesGatewaysSignal`, which now contains the N-11 assertion (`integration_test.go:619-622`). I treat this as evidence, not as something I verified. |
| `go test -race` | **Could not run** (`CGO_ENABLED=0`). The N-09 fixes were checked by reading the code only. |
| CGNAT lab, real-camera benchmarks, soak, Playwright, secret scan | Not run (out of bounds). I read the artifacts only. |
| Docs ⇄ tests cross-check | I extracted every `Test*`/`Fuzz*` name from all root `*.md` files and compared them with the `func Test*` list in the repo. **Every named Go test exists.** The only unmatched token is the wildcard `TestIntegration*`. The web test files named in the docs (`protocol.test.ts`, `vectors.test.ts`, `e2e/web.spec.ts`) exist. `DEPENDENCY_REPORT.md` and `PRODUCTION_CHECKLIST.md` now exist. |

---

## 3. Findings

Severity scale as in reviews 01 and 02. Items marked "(carried)" are open from earlier reviews. Items marked "R3-xx" are new in this review.

### 3.1 CRITICAL

None.

### 3.2 HIGH

**H-1 (carried, PARTIAL): By default the cloud still serves the pairing UI, and the documented mitigation does not work with the current web client.**
- Fixed: SECURITY.md:15 now qualifies "the cloud cannot add viewers" and states the caveat for the default deployment. SECURITY.md:22, THREAT_MODEL T-17, KI-01 and PRODUCTION_CHECKLIST P-03 agree. `cloud/server.go:166` adds `ECLIPSE_WEB_DIR=none`.
- Still open: `services/Dockerfile` (cloud stage) still copies `apps/web/dist` to `/web`. `docker-compose.yml` does not set `ECLIPSE_WEB_DIR`, so the default is `/web` (`server.go:66`). `apps/web/src/App.tsx:24` still has `/pair`. There is no gateway SAS or fingerprint display.
- New detail (R3-02, below): the advertised alternative, "web app on a separate, pinned origin listed in `ECLIPSE_APP_ORIGINS`" (SECURITY.md:22, KI-01, P-03, DEPLOYMENT.md:158), does not work with this client. `apps/web/src/lib/api.ts:13-21` calls `fetch(path, {credentials: "same-origin"})` with relative `/api/...` paths and authenticates with the session cookie. App-origin CORS explicitly refuses requests that carry cookies (review 02 I-1; `TestAppOriginCORS`), and passkeys are bound to `ECLIPSE_RP_ID`. In practice, `none` today means "no web client". The only workable variant is a trusted reverse proxy on the cloud's own public origin that serves pinned static files. That variant is neither documented nor tested.
- Severity stays **HIGH** (a design residual that is disclosed). It does not block MVP use, but it blocks any claim of browser E2E protection against the cloud.

### 3.3 MEDIUM

**R3-01 (N-01 residual): A malicious cloud can bypass the ICE URL filter with DNS rebinding, and the filter does not restrict ports.**
- Where: `gateway/rtc.go:703-739` (`iceURLIsPublic`; lookup at `:723`) resolves the hostname with `net.DefaultResolver.LookupIPAddr` and checks the addresses. `rtc.go:139-145` then passes the **original hostname URL** to Pion. Pion resolves it again on its own when it gathers srflx and relay candidates for each session.
- Scenario: The cloud sends `turn:x.attacker.example:80?transport=tcp` (or `stun:…:554`) with TTL 0. The first answer is a public IP and passes the filter. The second answer, given to Pion a few milliseconds later, is `192.168.1.50`. The gateway then sends STUN/TURN traffic to arbitrary camera-LAN host:port pairs (TCP for TURN-over-TCP), and the cloud reads reachability from gathering results in the signed answer. That is the original N-01 primitive. Other gaps:
  - Ports are unrestricted (review 02 suggested refusing non-standard ports).
  - The gateway's own public WAN IP counts as "public", so hairpin NAT can reach a router's admin service or port-forwarded LAN services.
  - Special ranges such as `198.18.0.0/15`, `192.0.0.0/24` and `240.0.0.0/4` are not covered.
- What works: literal IPs, IPv6 literals and zones, `localhost`, and alternative numeric forms. The filter checks resolved addresses with the same resolver that Pion uses, so these are blocked. A DNS failure fails closed. `TestICEURLIsPublic` covers the literal cases.
- Fix: Enforce the check where traffic is sent, not where the URL is parsed. Give Pion a custom `transport.Net` (`SettingEngine.SetNet`) whose `Dial`, `ListenPacket` and `ResolveUDPAddr` refuse non-public destinations. Alternatively, resolve once and pass Pion the IP literal (for `turns:` this needs care with SNI). Allow only ports 3478, 5349 and 443. Best of all, require locally configured TURN/STUN hosts in production.

**R3-02 (doc/code mismatch): The H-1 mitigation in SECURITY, KNOWN_ISSUES, PRODUCTION_CHECKLIST and DEPLOYMENT describes a deployment that the web client does not support** (details under H-1). Fix: either add bearer-token, cross-origin support to the web client (with its own RP ID and passkey flow), or change the docs to say "`none` disables the browser client; use native or TV apps, or a self-operated reverse proxy that serves a pinned bundle on the cloud's public origin". Then test whichever path you document.

**F-06 (carried, OPEN): Signed envelopes leak metadata.** `cam`, `mode`, `stream`, `rec` and the full SDP, including LAN host candidates, are still in cleartext through the cloud. No interface or IP filter is set in `rtc.go:64-87`. This is KI-04.

**F-09 a/b (carried, PARTIAL): Recording integrity and key placement.**
- Fixed: the minimum header check (N-06, `rtc.go:446-452`). A file renamed or copied into another camera's folder is refused.
- Still open:
  - Segments are encrypted to a public age recipient, so anyone with write access can still insert fabricated footage with a matching header.
  - Deletion and reordering go undetected (KI-07).
  - `recording.agekey` still sits in `KeysDir` next to `gateway.key` (`gateway.go:43,53`; KI-16).

### 3.4 LOW

| ID | Finding | Evidence | Fix |
|---|---|---|---|
| R3-03 (N-10 residual) | Future-dated offers can still be replayed once after a restart. The new check refuses only `off.TS < Started` during the first 60 s (`rtc.go:189-195`). Suppose an offer is signed at real time R with TS = R + δ, where δ is the client clock lead (≤ 60 s accepted by `CheckFresh`, `proto/envelope.go:121-128`) or a cloud-induced offset of up to 30 s (`client.go:124`, `api.ts:48`). If it is captured and replayed after a restart at time S < R + δ, it passes both checks, because the nonce cache is empty. The impact is unchanged: the replayed session does not have the device's DTLS key, so it gets no media, but it can trigger an RTSP pull. SECURITY.md:62 "Replay protection survives restarts", KI-03 "Mitigated" and T-08's residual "—" overstate the fix. | `rtc.go:189` | Persist the nonce cache (it is small: at most 2 minutes of entries), or refuse every offer during the first 2 × skew after start. Reword SECURITY.md:62 and T-08. |
| R3-04 (N-04 residual) | The pairing pause is global, in a fixed one-minute window. After 20 failed proofs in a minute, *all* pairing is refused, including valid codes (`acl.go:319-325`, verified by `TestPairingFailureBurstPauses`). An account member with several registered devices or source IPs (the cloud `pair` limit is per IP: burst 5, then 1 per 10 s, `server.go:290`) can keep the gateway's pairing paused indefinitely. Codes are no longer burned, which was the main N-04 harm. The pair nonces share the bounded `NonceCache` with offers (`rpc.go:39`, `gateway.go:191`), so a flood large enough to fill it (65,536 nonces in 120 s, realistic only for the cloud) blocks all offers too. That is a fail-closed DoS the cloud could cause anyway. | `acl.go:319-336`, `gateway.go:177-196` | Budget failures per relayed principal (have the cloud add the account and user to `CloudMsg` for accounting only), or bind requests to a code with a public tag. Give pair nonces their own, smaller cache. |
| R3-05 | Some new controls have no automated test, and the test report overstates one. (a) TEST_REPORT.md:40 says "Session limits under concurrency: `TestSessionLimits`", but that test is sequential (`rtc_test.go:437-480`). The pending-slot reservation (`rtc.go:562-604`) is never exercised concurrently. (b) The playback header check (N-06) is verified only manually. (c) The live first-frame path has no unit test. TEST_REPORT.md says a review-02 edit deadlocked there and that only the smoke run caught it. | as cited | Add a concurrent `HandleOffer` test (N goroutines, check the caps and that `len(r.pending)` returns to 0), a swapped-segment playback test and a live-mode E2E test. Correct TEST_REPORT.md:40. |
| R3-06 | Documentation inaccuracies. **THREAT_MODEL T-18**: says "identity on a separate volume", but `recording.agekey` is in `KeysDir` with `gateway.key` (`gateway.go:43,53`). **T-20**: the control still says metadata travels "only over the E2E data channel", and the residual omits the cleartext `cam`/`mode`/`rec` and host candidates (F-06, KI-04). **T-03**: cites `TestICEServersTURNCredentials` for "TURN refuses private peers and TCP relay", but that test checks credentials only. Peer denial was checked manually (config only), and no lab relay attempt was made (review 02 asked for one). **API_DOCUMENTATION.md:148-149**: `/healthz` actually returns `{ok, gateway_id, version, cloud_connected, cameras, cameras_online, sessions}` (`link.go:217-227`), and `/metrics` returns JSON, not "Prometheus-style counters" (`link.go:241-247`). **SECURITY.md:39**: still lists "Audit log: SHA-256 hash chain" without the F-13 caveat that the cloud can rebuild it. The THREAT_MODEL column is still headed "Control (implemented)". | as cited | Correct the text. |
| R3-07 (N-02 residual) | `TURN_ALLOWED_PEERS` cannot be turned off. `allowed-peer-ip=${TURN_ALLOWED_PEERS:-10.88.2.30}` (`infrastructure/turn/entrypoint.sh:28`) substitutes the default when the variable is unset **or empty**, yet the comment on line 27 says "production deployments leave this unset". A production stack that reuses this entrypoint always allows 10.88.2.30, whatever happens to live there. Minor IPv6 gaps: `::`, 6to4 `2002::/16` and Teredo `2001::/32` are not denied. | `entrypoint.sh:26-42` | Emit the `allowed-peer-ip` line only when the variable is non-empty (`${TURN_ALLOWED_PEERS:+…}`), and set the variable explicitly in the dev compose file. |
| R3-08 | `PruneParts` can delete an *open* segment. It removes any `.part` whose mtime is older than 3 × segment + 1 min (`workers.go:141`, `recording.go:315-333`). The recorder rotates only when a keyframe arrives (`workers.go:186`). If a camera delivers no frames for more than about 4 minutes while the subscription stays open, the open file is unlinked (on Linux). Its final rename then fails, and that segment's footage is lost. On Windows the remove fails harmlessly. | as cited | Skip files the recorder currently has open (track them in memory), or close the segment on stall. |
| N-07 (carried) | The recording identity, gateway key and admin token are plaintext files in one directory. | KI-16 | Deferred. |
| N-12, N-13, N-14, N-15, N-21 (carried) | The audit chain is recomputed on every call (`gateways.go:413`). The WebAuthn ceremony and challenge maps are unbounded (`auth.go:186-193`). JSON decoding is not strict (`rtc.go:179`). The iOS key-auth window is weaker than documented. `media`, `onvif` and `client` have no tests or fuzzers. | KI-17..KI-21 | Deferred. They are correctly listed in KNOWN_ISSUES. |
| N-17 (residual) | The spent token file is now removed (`link.go:101-104`; read-only Docker secrets are covered by KI-23). The `ECLIPSE_ENROLL_TOKEN` env path (`link.go:56`) and the `ECLIPSE_SECRET_<NAME>` fallback (`config.go:196-197`) remain. The camera password is still passed through the process environment on Windows. | as cited | Disable the env fallbacks in release builds. |
| N-19 (residual) | The lab still revokes the probe *itself* (the decoded receipt has `"by" == "revoked"`), and the script only greps for the word `"receipt"` without verifying its signature (`run-lab.sh:166-167`). The "unauthorized" case is still a client-side refusal (KI-26). The "no Internet" check has no positive control: a missing `wget` would also print "no Internet access". | `reports/lab/revoke.json`, `run-lab.sh:124-128` | Revoke a second device, verify the receipt with the pinned key, and add a forged-pin probe mode. |
| N-20 (residual) | The lab gateway `/keys`, `/data` and `/recordings` tmpfs mounts are still mode `01777` (`infrastructure/lab/docker-compose.yml:138-140`). This affects the lab only. | as cited | Use `0700` with `uid: 10001`. |

### 3.5 INFO

- **I-5 Back-off reset.** The back-off now resets after every successful authentication (`link.go:36-40`). This fixed the 35-second reconnect after a cloud restart (the lab measured 1.4 s). Side effect: a cloud that accepts the gateway and immediately drops it gets a reconnect every 1–1.5 s, indefinitely. This is harmless to the gateway, but it adds no herd protection when many gateways are connected. Consider resetting only after the link has stayed up for a few seconds.
- **I-6 DNS lookups in the offer path.** `iceURLIsPublic` performs up to one 2-second DNS lookup per cloud URL, sequentially, inside `newSession` (`rtc.go:269` → `iceServers`), while a pending slot is held. Only the cloud controls those URLs, so this is not a new DoS lever, but it adds latency when DNS is slow.
- **I-7 Dependency.** `gorilla/websocket` is pinned to a pseudo-version (`go.mod:28`) for GO-2026-6278. This is justified in DEPENDENCY_REPORT.md:13. `govulncheck` and `npm audit` are clean (`reports/deps/*`). Base images and third-party images are pinned by digest in both compose files and both Dockerfiles.
- **I-8 Pending-slot double count.** Between `r.sessions[s.ID] = s` (`rtc.go:358`) and the deferred `release()`, a new session is counted twice. This is conservative (at worst a spurious `ErrBusy` in a window of microseconds) and correct on every return path: all exits after `rtc.go:222` run the `defer`, including `Seal` failures and the live `Source` error path.
- **I-9 Locking.** I checked the new `r.mu` acquisitions (`rtc.go:328-330, 408-410, 479-481`) for deadlocks. `closeSession` releases `r.mu` before `pc.Close()` (`rtc.go:493-500`). `CloseDevice` and `CloseAll` collect sessions under the lock and close them outside it. Pion calls the state-change callback asynchronously. I found no lock-order inversion or re-entrant lock in HEAD. The deadlock that the developer reported was in an intermediate edit and is not present.

---

## 4. Verification of review-02 findings

| ID | Sev (02) | Status | Evidence (HEAD `68623f1`) |
|---|---|---|---|
| **H-1** cloud serves pairing UI; SECURITY claim unqualified | HIGH | **PARTIAL** | Caveat added: SECURITY.md:15, :22; T-17; KI-01. `ECLIPSE_WEB_DIR=none`: `cloud/server.go:166`. The default still serves `/web` (Dockerfile cloud stage, `server.go:66`, compose sets nothing), and `/pair` remains (`App.tsx:24`). No SAS. The documented separate-origin alternative is not supported by the client (R3-02). |
| **N-01** cloud-chosen ICE servers → LAN SSRF | MEDIUM | **PARTIAL** | Filter: `rtc.go:139-145, 688-741`. Lab opt-out `AllowPrivateICE` (`config.go:54,108-110`) is off by default. Local overrides are trusted. Literal IPs are blocked (`TestICEURLIsPublic`). Bypassable with DNS rebinding, and no port restriction (R3-01). |
| **N-02** TURN can reach the Docker edge; TCP relay enabled | MEDIUM | **RESOLVED** (minor residual) | `entrypoint.sh:25` `no-tcp-relay`. `:28` allows only 10.88.2.30. `:37-41` IPv6 denials. The gateway's TCP 18081 is now loopback-only. Residual: the default cannot be removed by leaving the variable unset (R3-07). There is still no lab relay test. |
| **N-03** `/metrics` unauthenticated on 0.0.0.0 | MEDIUM | **RESOLVED** | `config.go:72` defaults to `127.0.0.1:18081`. `/metrics` is wrapped in `admin()` (loopback + constant-time token, `link.go:228-247`). Compose publishes no 18081 port. `/healthz` stays open on loopback and returns counts plus the gateway ID and version (acceptable). The real gateway uses `127.0.0.1:18091` (`start-real-gateway.ps1:38`). |
| **N-04** code burning; unbounded nonce cache | MEDIUM | **RESOLVED** (residual LOW, R3-04) | Failures no longer touch codes (`acl.go:331-338`). There is a global 20-per-minute pause (`acl.go:319-325`). Tests: `TestPairingJunkProofsDoNotBurnCodes`, `TestPairingFailureBurstPauses`. `NonceCache` is capped at 65,536 entries and fails closed (`gateway.go:191-193`). |
| **N-05** non-atomic limit check | LOW | **RESOLVED** (not tested concurrently) | `checkLimits` reserves a `pendingSlot` under `r.mu` and counts pending plus live sessions (`rtc.go:562-604`). `defer release()` covers every path (`rtc.go:218-222`). No concurrent test (R3-05). |
| **N-06** playback trusts any ciphertext | MEDIUM | **RESOLVED to the minimum asked** (F-09a stays open) | `rtc.go:446-452` compares the decrypted header's camera and start with the ID. Checked manually only (TEST_REPORT). Fabricated segments encrypted to the public recipient are still accepted. |
| **N-07** keys in one directory | LOW | **OPEN (deferred)** | `gateway.go:43,53`; KI-16. |
| **N-08** `.part` never pruned | LOW | **RESOLVED** (new edge case R3-08) | `recording.go:313-333`, `workers.go:140-143`. |
| **N-09** data races on `State` and `FirstMs` | LOW | **RESOLVED** (by reading; `-race` not runnable) | Writes at `rtc.go:328-330, 408-410, 479-481` and the read at `rtc.go:538-546` are all under `r.mu`. `answered` is written before the goroutines start, so the `go` statement orders it. |
| **N-10** cloud clock; pre-boot offers | LOW | **PARTIAL** | Client offset capped at 30 s (larger offsets ignored): `client.go:109,124`, `api.ts:38,48`. Pre-start offers refused for 60 s: `rtc.go:189-195`, `TestOfferPredatingRestartRejected`. The future-dated replay residual remains (R3-03). |
| **N-11** device token revokes all devices | LOW | **RESOLVED** | `cloud/auth.go:547-552`. Integration assertion at `integration_test.go:619-622`, passing in `reports/tests/go-integration.txt` (not reproduced by me). |
| **N-12** audit chain recomputed per call | LOW | **OPEN (deferred)** | `gateways.go:413`; KI-17. |
| **N-13** unbounded ceremony maps | LOW | **OPEN (deferred)** | `auth.go:186-193`; KI-18. |
| **N-14** non-strict JSON, thin vectors | LOW | **OPEN (deferred)** | `rtc.go:179`; KI-19. |
| **N-15** mobile auth window | LOW | **OPEN (deferred)**, untested | KI-20 (the mobile app was never built). |
| **N-16** fictitious test references | MEDIUM | **RESOLVED** (residual inaccuracies R3-06) | Every test name in THREAT_MODEL, SECURITY, TEST_REPORT and API_DOCUMENTATION exists (checked automatically). `DEPENDENCY_REPORT.md` and `PRODUCTION_CHECKLIST.md` exist. T-18 and T-12 are updated. T-23 is added. T-18's "separate volume", T-20, T-03 and the column heading are still wrong. |
| **N-17** secrets in env; enroll token kept | LOW | **PARTIAL** | Token file removed after auth (`link.go:101-104`). Env fallbacks remain (`link.go:56`, `config.go:196-197`). |
| **N-18** ONVIF follows redirects | LOW | **RESOLVED** | `onvif/onvif.go:45-47` (`http.ErrUseLastResponse`). |
| **N-19** lab contradicts docs | LOW | **MOSTLY RESOLVED** | Re-run at 03:26Z. The client, gateway and cloud have no Internet access (the router drops the default route and FORWARD is limited to `LAB_NETS`, `router.sh:10-30`). The signed receipt is delivered (`revoke.json`). The next session gets `403 unauthorized` from the gateway. Remaining: self-revoke only, signature not verified, unauthorized check is client-side only, no positive control (section 3.4). |
| **N-20** container hardening | LOW | **MOSTLY RESOLVED** | `cap_drop: [ALL]`, `read_only`, `/tmp` tmpfs for cloud, gateway-sim and tools. coturn keeps only `NET_BIND_SERVICE`. Images pinned by digest. The lab tmpfs mounts are still `01777`. |
| **N-21** missing tests or fuzzers for camera input | LOW | **OPEN (deferred)** | `media`, `onvif` and `client` still have no tests; KI-21. |
| Gateway back-off reset (not a 02 finding) | — | **Verified** | `link.go:36-40`. Lab: reconnect 1.4 s after a cloud restart. See I-5. |

Earlier design items with no change: F-06 OPEN, F-09 PARTIAL, F-11 OPEN (no key rotation, KI-06), F-13 PARTIAL (SECURITY.md:39 still has no caveat), F-15 PARTIAL (TV not built), F-21 OPEN.

### Documentation claims against evidence

| Claim | Verdict |
|---|---|
| TEST_REPORT: 173 passed / 4 skipped; 31 web unit tests | **Matches** my re-run. |
| TEST_REPORT: 30 integration tests passed | Matches `reports/tests/go-integration.txt`. Not reproduced. |
| TEST_REPORT: "Session limits under concurrency" | **Overstated.** The test is sequential (R3-05). |
| TEST_REPORT: lab table | Matches `reports/lab/lab-results.md` and the JSON artifacts. The "1050 ms / 2044 ms" in the table differ slightly from the artifact's 1034 / 2071 ms (trivial, probably an earlier run). |
| TEST_REPORT: real cameras after the fixes | `post-review02-smoke.json`: 4/4 OK, 0.80 s, 15 fps, 0 loss, host/host. **Matches.** The 18-camera stages date from 01:53–02:03, before the fixes. |
| SECURITY: "Replay protection survives restarts" | **Overstated** (R3-03). |
| SECURITY: "ignores cloud STUN/TURN URLs that resolve to private … addresses" | **True at check time, bypassable** (R3-01). |
| SECURITY: "TURN refuses to relay to private ranges (IPv4 and IPv6)" | Supported by the config (`entrypoint.sh`). Verified manually only, with no relay attempt. The default allow entry cannot be removed (R3-07). |
| SECURITY / KI-01 / P-03: "web app on a separate pinned origin listed in `ECLIPSE_APP_ORIGINS`" | **Not supported by the client** (R3-02). |
| THREAT_MODEL T-18 "identity on a separate volume" | **False** (R3-06). |
| API_DOCUMENTATION `/healthz` fields, `/metrics` format | **Inaccurate** (R3-06). The offer-check order (§3, steps 1–8) and the RPC method list **match** the code (`rtc.go:161-222`; `rpc.go:126-205`). |
| "Claimed, and verified by tests" for native mobile/TV clients | Gateway-side enforcement is tested through the Go client. The mobile and TV clients themselves are **untested** (KI-11). |

---

## 5. Recommendation and approval

**Recommendation: ACCEPT WITH MODIFICATIONS.** The core E2E design and the gateway enforcement are sound and well tested. The review-02 response was substantive. The remaining issues can be fixed locally and do not require refactoring.

**Approval decision: APPROVED WITH CONDITIONS.** There is no unresolved CRITICAL finding.

- **Approved now** for continued development, internal MVP use and the lab, on this server and the real cameras under the existing read-only rules.
- **Not approved** for external users, for exposing the cloud to the Internet, or for publishing the SECURITY.md claims as written. That needs:
  1. **H-1 / R3-02.** Either ship a deployment in which the browser client is not delivered by the cloud *and works* (implement and test it), or ship with `ECLIPSE_WEB_DIR=none` and native or TV clients only. Make the docs describe exactly the path that was tested.
  2. **R3-01.** Enforce the ICE destination filter at dial and send time (custom `transport.Net`), restrict ports, or require local TURN/STUN configuration in production.
  3. **R3-03, R3-06, R3-07.** Fix the overstated replay claim (or persist the nonce cache), the THREAT_MODEL, API and TEST_REPORT inaccuracies, and the `TURN_ALLOWED_PEERS` default.
  4. **R3-05.** Add a concurrent session-limit test, a live-path E2E unit test and a swapped-segment playback test.
  5. Build and run the mobile and TV apps (KI-11) before claiming anything about them. Schedule F-06, F-09, N-07 and N-21 (fuzzing of camera input) as the next security milestone.
