# Eclipse CCTV — Threat Model

Version 1.0 (2026-12-10). Written before remote access was implemented; updated after review.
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

| ID | Threat | Control (implemented) | Verified by | Residual risk |
|---|---|---|---|---|
| T-01 | **Cloud server compromise** reads video | Media is DTLS-SRTP between gateway and device; fingerprints inside SDP are ECDSA-signed by long-term keys pinned at pairing; cloud never holds media keys | `security/e2e_test.go` (tampering relay), lab TURN capture | Cloud can still deny service and observe metadata (who connects when, byte counts) |
| T-02 | **Signaling server compromise** — swaps SDP/fingerprint (MITM) | Answer verified with pinned gateway key before `setRemoteDescription`; offer verified by gateway against ACL key | `TestTamperedAnswerRejected`, `TestTamperedOfferRejected` | — |
| T-03 | **TURN compromise** | TURN only sees SRTP/DTLS ciphertext; credentials are short-lived HMAC (10 min) | lab relay test + packet inspection script | traffic analysis (timing/bitrate) |
| T-04 | **Database compromise** | DB holds no camera credentials, no media, no private keys; session tokens & enrollment tokens stored as SHA-256; passkeys are public keys | schema review (`migrations/`), `TestNoSecretsInDB` | user e-mails / names, metadata |
| T-05 | **Account takeover** (cloud) | passkeys only, no passwords; rate limits; session idle/absolute expiry; attacker still needs a *gateway-paired device key* to view | `TestUnpairedDeviceRejected` | attacker with session can pair only with a fresh LAN pairing code |
| T-06 | **Unauthorized device registration** | Gateway ACL changes only via (a) pairing proof with LAN-only one-time secret, (b) signed admin-device RPC, (c) local CLI | `TestPairingProofWrongSecret`, `TestPairingCodeSingleUse`, `TestPairingAttemptLimit` | operator who leaks the pairing code within 10 min |
| T-07 | **MITM** on any hop | TLS for cloud (prod), DTLS bound to signed fingerprints for media, signed envelopes for control | T-02 tests | — |
| T-08 | **Replay** of a signed offer | `ts` within ±60 s and per-gateway nonce cache (TTL 120 s); answer bound to request nonce | `TestReplayRejected`, `TestStaleTimestampRejected`, `TestAnswerNonceBinding` | — |
| T-09 | **Session hijacking** | WebRTC sessions bound to DTLS keys; cloud cookie HttpOnly/SameSite=Strict, Origin checks on WS | `TestWSOriginRejected` | XSS in web app (CSP applied) |
| T-10 | **Token theft** | short-lived sessions, hashed storage, logout revokes, TURN creds 10 min | `TestSessionExpiry`, `TestLogoutRevokes` | live token use within TTL |
| T-11 | **Credential leakage** (camera password) | password only in gateway runtime secret (`/run/secrets`), URLs built in memory, central redaction of `user:pass@` and `password=` in all logs; never sent to cloud | `TestRedaction*`, log grep in `tests/security/scan-secrets.ps1` | gateway host compromise |
| T-12 | **Stolen mobile device** | device key in Keychain/Keystore; biometric gate (local_auth) before key use; revocation in cloud + gateway | `TestRevokedDeviceRejected`, `TestRevocationClosesActiveSessions` | unlocked phone before revocation |
| T-13 | **Malicious gateway registration** | enrollment token (one-time, 24 h, admin-created); clients only trust gateway keys pinned at LAN pairing, so a rogue gateway in the account cannot impersonate an existing one | `TestEnrollmentTokenSingleUse`, `TestGatewayAuthBadSignature` | user pairs with a rogue gateway they physically trust |
| T-14 | **Supply chain** | minimal deps, go.sum / package-lock, govulncheck + npm audit, pinned image tags, no runtime downloads | `DEPENDENCY_REPORT.md` | upstream compromise of pinned versions |
| T-15 | **Unauthorized camera access** (LAN) | NETWORK_ISOLATION.md: camera VLAN, gateway-only access; gateway does not proxy RTSP to LAN | documentation (not applied in mission) | flat LAN until VLAN is built |
| T-16 | **Cross-camera authorization failure** | per-device camera allowlist enforced at gateway on every session & RPC; default deny | `TestCameraNotInACL`, `TestRPCCameraFilter` | — |
| T-17 | **Malicious web bundle served by compromised cloud** | *Not solved by MVP.* A cloud that serves the web app can ship JS that exfiltrates frames after decryption. Mitigations: CSP, SRI; recommended: install web app from a signed, versioned origin separate from the signaling service, or use native mobile/TV apps (keys + code not served by cloud) | — | **HIGH residual risk for the browser client** (documented in KNOWN_ISSUES.md) |
| T-18 | **Recording theft** | age X25519 encryption at write time; identity on separate volume | `TestRecordingEncryptedAtRest` | gateway host compromise with both volumes |
| T-19 | **Camera account lockout / DoS of cameras** | single upstream per stream, auth-failure back-off 10 min, concurrency caps | camera stage tests | — |
| T-20 | **Metadata exposure to cloud** | camera list, health, events, recordings travel only over the E2E data channel | `TestCloudSeesNoCameraNames` | connection timing, gateway online status |
| T-21 | **Log injection / sensitive logs** | structured logging, redaction, no SDP/candidate IP dumps at info level | `TestRedaction*` | — |
| T-22 | **Gateway key theft** | key file 0600 on dedicated volume; not exported; prod: TPM/HSM | review | host compromise |

## 5. Security claims we make (and do not make)

* **Claimed:** with an honest gateway and an honest client binary, a cloud/TURN/DB compromise does
  not reveal media or recordings, and cannot add a viewer to a gateway.
* **Not claimed:** protection when the *client code itself* is delivered by a compromised cloud
  (T-17), protection against a compromised gateway host, traffic-analysis resistance, or
  protection of metadata such as connection times.
