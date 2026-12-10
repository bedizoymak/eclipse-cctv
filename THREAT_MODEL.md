# Eclipse CCTV — Threat Model

Version 1.1 (2026-12-10). Written before remote access was implemented; updated after supervisor reviews 01 and 02.
Method: asset → trust boundary → threat → control → verification. Status column refers to the MVP.

## 1. Assets

| # | Asset | Sensitivity |
|---|---|---|
| A1 | Live video and recordings | Critical (privacy of people on camera) |
| A2 | Camera credentials (RTSP/ONVIF) | Critical (direct camera access on LAN) |
| A3 | Gateway identity private key | Critical (impersonate gateway to clients) |
| A4 | Device private keys | High (view as that device) |
| A5 | Recording encryption key | Critical (decrypt stored footage) |
| A6 | User passkeys / sessions | High |
| A7 | Metadata: camera names, health, motion event times, viewing times | Medium |
| A8 | Audit log integrity | Medium |

## 2. Trust boundaries

```
[Cameras] --LAN-- [Gateway] ==outbound WSS== [Cloud API/Signaling] -- [PostgreSQL]
                      \\                         |
                       \\== DTLS-SRTP (E2E) ==== [TURN] ==== [Clients]
```
* **Trusted:** gateway host (and its local operator), each user's own enrolled device and authenticator.
* **Untrusted for confidentiality:** cloud API, signaling, database, TURN, all networks between.
* **Partially trusted:** cameras (vendor firmware; may phone home — see NETWORK_ISOLATION.md).

## 3. Attacker capabilities considered

| Attacker | Capability |
|---|---|
| Cloud insider / full cloud compromise | read & modify DB, alter signaling messages, run TURN, serve malicious web bundle (see T-17) |
| Network attacker | on-path between any two components, replay, drop |
| Account thief | stolen passkey session / cookie |
| Device thief | holds an unlocked or locked phone/laptop |
| Malicious gateway | registers its own gateway to someone's account |
| LAN attacker | on the camera network |
| Supply-chain attacker | malicious dependency or image |

## 4. Threats and controls

"Verified by" names real tests in this repository: Go tests in `services/` (`scripts/go.sh test ./...`),
the DB integration tests (`TestIntegration*`, need `ECLIPSE_TEST_DATABASE_URL`), and the CGNAT lab
scenarios in `reports/lab/lab-results.md`. "Review only" means that no automated test covers it.

| ID | Threat | Control (implemented) | Verified by (tests in this repository, or as stated) | Residual risk |
|---|---|---|---|---|
| T-01 | **Cloud server compromise** reads video | Media is DTLS-SRTP between gateway and device. The DTLS fingerprints inside the SDP are ECDSA-signed by long-term keys pinned at pairing. The cloud never holds media keys. | `TestE2EMaliciousRelay`, lab `mitm-sdp` / `mitm-sig` / `mitm-attacker-key` | The cloud can still deny service and observe metadata (who connects when, byte counts). |
| T-02 | **Signaling server compromise** swaps SDP/fingerprint (MITM) | The client verifies the answer with the pinned gateway key before `setRemoteDescription`. The gateway verifies the offer against the ACL key. | `TestE2EMaliciousRelay`, `TestHandleOfferRejections` ("payload modified in transit", "signed by other paired key"), lab `mitm-*`, web vitest `protocol.test.ts` | — |
| T-03 | **TURN compromise** | TURN only sees SRTP/DTLS ciphertext. Credentials are short-lived HMAC (10 min). TURN refuses private peers (camera LAN) and TCP relay. | `TestICEServersTURNCredentials` (credential format and TTL only), lab `cone-forced-relay` / `symmetric-forced-relay` (media still E2E through the relay); private-peer denial: coturn configuration, verified manually (no relay attempt) | Traffic analysis (timing, bitrate). |
| T-04 | **Database compromise** | The DB holds no camera credentials, media or private keys. Session, invite, link and enrollment tokens are stored as SHA-256. Passkeys are public keys. | `TestIntegrationOneTimeTokens`, `TestTokens`; schema review (`services/internal/cloud/migrations/`) | User e-mails and names, metadata. |
| T-05 | **Account takeover** (cloud) | Passkeys only (no passwords), rate limits, session expiry. The attacker also needs a *gateway-paired device key* to view anything. | `TestIntegrationPasskeyFlow` (wrong-origin assertion rejected, logout), `TestRateLimit`, lab `unauthorized` (linked but unpaired device) | An attacker with a session can pair only with a fresh one-time pairing code. |
| T-06 | **Unauthorized device registration** | Gateway ACL grants come only from a one-time pairing proof (128-bit secret, from the local CLI) or the local admin API. Remote RPC can only revoke. Junk proofs do not burn codes; failure bursts pause pairing. | `TestHandlePair`, `TestPairingRejections`, `TestPairingSingleUse`, `TestPairingExpiry`, `TestPairingJunkProofsDoNotBurnCodes`, `TestPairingFailureBurstPauses`, `TestPairingOutstandingCap`, `TestRPCAuthorization` | An operator who leaks a pairing code within its 10-minute lifetime. |
| T-07 | **MITM** on any hop | TLS for the cloud (production), DTLS bound to signed fingerprints for media, signed envelopes for control. | T-02 tests; `TestSignVerifyP1363`, `TestAuthMessagesDomainSeparated`, `TestVectors` (cross-language) | TLS is a deployment item (PRODUCTION_CHECKLIST). |
| T-08 | **Replay** of a signed offer | `ts` within ±60 s; per-gateway nonce cache (bounded, fails closed when full); answer bound to the request nonce; offers signed before a gateway restart are refused during the first 60 s (future-dated pre-restart offers remain a residual, KI-03). | `TestHandleOfferAcceptAndReplay`, `TestHandleOfferRejections` ("stale timestamp", "future timestamp", "short nonce"), `TestNonceCache`, `TestOfferPredatingRestartRejected`, `TestCheckFresh` | — |
| T-09 | **Session hijacking** | WebRTC sessions are bound to DTLS keys. Cloud cookie is HttpOnly and SameSite=Strict. Origin checks on state-changing requests and the gateway WebSocket. App origins get CORS only without cookies. | `TestOriginCheck`, `TestAppOriginCORS`, `TestSecurityHeaders` | XSS in the web app (CSP applied). |
| T-10 | **Token theft** | Short-lived sessions, hashed storage, logout revokes, TURN credentials 10 min. A device token can revoke only its own device. | `TestIntegrationPasskeyFlow` (session invalid after logout), `TestIntegrationOneTimeTokens` (expired and reused tokens), `TestIntegrationDevicesGatewaysSignal` | Use of a live token within its TTL. |
| T-11 | **Credential leakage** (camera password) | Password only in the gateway's runtime secret. URLs are built in memory. Central log redaction (URL userinfo, `password=`, Digest headers, credential-named keys, registered secret values). Never sent to the cloud. ONVIF never follows redirects. | `TestString`, `TestRegisterSecret`, `TestHandler`, `TestHandlerSensitiveKeys`, `scripts/secret-scan.ps1` (vault-backed, positive control 3/3) | Gateway host compromise. |
| T-12 | **Stolen mobile device** | Device key in Keychain/Keystore, biometric gate before key use (mobile source; **untested**), revocation in cloud and gateway. | `TestRevokeSuspend`, `TestRevocationClosesSessions`, lab `after-revoke` | Unlocked phone before revocation; mobile app untested. |
| T-13 | **Malicious gateway registration** | Enrollment token (one-time, 24 h, owner-created). Clients only trust gateway keys pinned at pairing, so a rogue gateway in the account cannot impersonate an existing one. | `TestIntegrationDevicesGatewaysSignal` (bad signature, token reuse), `TestIDFromSPKI`, `TestParseSPKIRejectsNonP256` | A user who pairs with a rogue gateway they physically trust. |
| T-14 | **Supply chain** | Minimal dependencies, go.sum / package-lock, govulncheck + npm audit, images pinned by digest, no runtime downloads. | `reports/deps/govulncheck.txt`, `reports/deps/npm-audit.txt`, DEPENDENCY_REPORT.md | Upstream compromise of pinned versions. |
| T-15 | **Unauthorized camera access** (LAN) | NETWORK_ISOLATION.md: camera VLAN, gateway-only access. The gateway does not proxy RTSP to the LAN. Cloud-provided ICE servers in private ranges or on privileged ports are ignored; host names are pinned to the checked address. | `TestICEURLIsPublic`, `TestPinICEURLLiterals`; review only for the VLAN design (not applied in the mission) | Flat LAN until the VLAN is built. |
| T-16 | **Cross-camera authorization failure** | Per-device camera allowlist enforced at the gateway on every session and RPC; default deny; unknown or disabled cameras refused; playback checks the encrypted header's camera and start time. | `TestMayView`, `TestHandleOfferRejections` ("camera not in allowlist", "unknown camera", "disabled camera"), `TestRPCAuthorization`; manual swapped-segment check (TEST_REPORT.md) | — |
| T-17 | **Malicious web bundle served by a compromised cloud** | *Not solved for the browser client.* A cloud that serves the web app can ship JS that exfiltrates frames after decryption. Mitigations today: CSP; native mobile/TV apps; `ECLIPSE_WEB_DIR=none` switches the cloud-served browser client off. A separately served web origin needs browser Bearer authentication first (R3-02). | review only | **HIGH residual risk for the cloud-served browser client** (KNOWN_ISSUES.md). |
| T-18 | **Recording theft** | age (ML-KEM-768 + X25519) encryption at write time; authenticated container detects tampering and truncation. The recording identity currently sits next to the gateway key in `keys/` (KI-16). | `TestRoundtrip`, `TestWrongIdentityCannotDecrypt`, `TestTamperDetected`, `TestTruncationDetected`, `TestAbortLeavesNothing` | Gateway host compromise with both volumes. |
| T-19 | **Camera account lockout / camera DoS** | Single upstream per camera×stream, 10-minute back-off after an auth failure, session caps (atomic reservation). | `TestSessionLimits`, `TestCheckLimitsConcurrentReservations`; real-camera stages 1/4/9/18 (PERFORMANCE_REPORT.md) | — |
| T-20 | **Metadata exposure to the cloud** | Camera list, health, events and recording lists travel only over the E2E data channel. | `TestE2EControlAndPlayback` (RPC over the E2E channel); review | The signed (not encrypted) offers show the cloud which camera, mode, stream and recording a device opens, plus ICE host candidates (LAN addresses); connection timing; gateway online status (KI-04). |
| T-21 | **Log injection / sensitive logs** | Structured JSON logging, redaction, no SDP/candidate dumps at info level. | `TestHandler`, `TestHandlerSensitiveKeys` | — |
| T-22 | **Gateway key theft** | Key file 0600 on a dedicated volume; never exported; production: TPM/HSM. | `TestLoadOrCreateIdentity`, `TestKeysPersist`; review | Host compromise. |
| T-23 | **Gateway admin API / metrics exposure** | Loopback-only by default, bearer token for every endpoint including `/metrics`, no host port mapping in Compose. | `TestRPCAuthorization` (remote); manual check: `/metrics` returns 403 without the token (TEST_REPORT.md) | Local user on the gateway host with the token. |

## 5. Security claims we make (and do not make)

* **Claimed:** with an honest gateway and an honest client binary, a cloud/TURN/DB compromise does
  not reveal media or recordings, and cannot add a viewer to a gateway.
* **Not claimed:** protection when the *client code itself* is delivered by a compromised cloud
  (T-17), protection against a compromised gateway host, traffic-analysis resistance, or
  protection of metadata such as connection times.
