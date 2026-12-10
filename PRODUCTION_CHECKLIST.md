# Production Checklist

The MVP is **not** production-ready. Every item below must be done (or consciously accepted with a written reason) before real users or a public endpoint.
Status: ✅ done in the MVP · ⬜ open · ⚠️ partially done.

## Blocking (security)

| # | Item | Status | Notes |
|---|---|---|---|
| P-01 | TLS in front of the cloud (HTTPS + WSS), HSTS, `ECLIPSE_COOKIE_SECURE=true`, real `ECLIPSE_PUBLIC_ORIGIN` / `ECLIPSE_RP_ID` | ⬜ | Passkeys require a real domain. |
| P-02 | TURN over TLS (`turns:` on 5349), public relay range firewalled to 49160–49200/udp, `TURN_ALLOWED_PEERS` **unset** (no private peers) | ⬜ | The dev compose sets 10.88.2.30, for the containerised gateway only. |
| P-03 | Web client not served by the cloud: implement browser device-key (Bearer) authentication, host the web app on a separate, versioned, signed origin listed in `ECLIPSE_APP_ORIGINS`, and set `ECLIPSE_WEB_DIR=none`; or ship native apps only | ⬜ | KI-01 / T-17 (HIGH). Without this, the browser client's E2E guarantee depends on the cloud being honest. |
| P-04 | Camera network isolation per [NETWORK_ISOLATION.md](NETWORK_ISOLATION.md): camera VLAN, gateway as the only client, cameras without Internet | ⬜ | Documented only, not applied in the mission. |
| P-05 | Gateway identity key in TPM/secure element; recording identity kept offline or TPM-wrapped; separate encrypted volumes | ⬜ | KI-16 (N-07). |
| P-06 | Secrets from a secret manager (not environment variables) for the camera password and enrollment token | ⚠️ | Vault-injected environment today. Docker secrets for the dev stack. |
| P-07 | Persisted or HMAC-bound replay cache across gateway restarts | ⚠️ | Pre-restart offers refused for 60 s (KI-03). |
| P-08 | Signed manifest / hash chain over recording segments (detect deleted or reordered segments) | ⬜ | KI-07. |
| P-09 | Fuzz tests for RTSP/H.264 ingest and ONVIF XML; a CI job with `go test -race` (cgo) | ⬜ | KI-21. |
| P-10 | Strict JSON decoding of signed payloads + more negative cross-language vectors | ⬜ | KI-19. |
| P-11 | Key rotation flow (gateway and device keys) | ⬜ | KI-06. |
| P-12 | Encrypt signaling payloads to the peer (HPKE) to hide camera IDs and LAN candidates from the cloud | ⬜ | KI-04 (metadata). |
| P-13 | External penetration test and code review of `proto`, `gateway/rtc.go`, `cloud/auth.go` | ⬜ | Supervisor reviews 01–03 are internal. |

## Already in place (verify in each release)

| # | Item | Status |
|---|---|---|
| P-20 | End-to-end media: signed SDP with DTLS fingerprints, pinned keys; MITM rejected (lab `mitm-*`, `TestE2EMaliciousRelay`) | ✅ |
| P-21 | No inbound ports on the gateway; works behind symmetric CGNAT (lab) | ✅ |
| P-22 | Passkeys only, hashed tokens, rate limits, Origin/CSRF checks, CSP | ✅ |
| P-23 | Granting operations only on the gateway's local CLI / loopback admin API | ✅ |
| P-24 | Recordings encrypted at rest (age, ML-KEM-768 + X25519) | ✅ |
| P-25 | Containers: non-root, `no-new-privileges`, `cap_drop: [ALL]`, read-only root FS for our images, resource limits, digest-pinned images | ✅ |
| P-26 | Cloud ICE URLs in private ranges ignored by the gateway; TURN denies private peers and TCP relay | ✅ |
| P-27 | `scripts/secret-scan.ps1` clean on every commit; govulncheck and npm audit clean | ✅ |

## Operations

| # | Item | Status |
|---|---|---|
| P-30 | Database backups (encrypted, tested restore) | ⬜ |
| P-31 | Offline backup of gateway `keys/` (gateway key, recording key, admin token) | ⬜ |
| P-32 | Monitoring: cloud `/api/health`, gateway `/healthz` + `/metrics` (JSON, read locally with the admin token), TURN usage | ⬜ |
| P-33 | Log retention and access policy (logs contain device IDs, not secrets) | ⬜ |
| P-34 | Daytime benchmark with real bitrates; capacity plan for TURN bandwidth (KI-12) | ⬜ |
| P-35 | Glass-to-glass latency measurement with a filmed clock (KI-13) | ⬜ |
| P-36 | Motion events tested on a real camera in a supervised session (KI-14) | ⬜ |
| P-37 | Mobile and TV apps built, tested on devices, store review (KI-11) | ⬜ |
| P-38 | Privacy: data-protection notice, retention periods, signage for camera areas, access log review | ⬜ |
| P-39 | Incident response: device-loss procedure (revoke on gateway), key-compromise procedure | ⚠️ (DEPLOYMENT §5) |
| P-40 | Resolve the `eclipseiso_egress` 192.168.0.0/20 overlap on this server (owner of that stack), or keep the gateway native | ⬜ (KI-02) |
