# API Documentation

Eclipse CCTV has four interfaces:

1. **Cloud HTTP API** (`services/cmd/cloud`): accounts, devices, gateways, signaling relay, ICE credentials, audit.
2. **Gateway ⇄ cloud WebSocket** (`/ws/gateway`): outbound from the gateway only.
3. **End-to-end protocol** between device and gateway: signed envelopes carried through the cloud, plus JSON-RPC over the encrypted WebRTC data channel.
4. **Gateway local admin API and CLI**: loopback only, used for every *granting* operation.

All timestamps in signed messages are Unix milliseconds. All binary fields are base64url without padding.

---

## 1. Cloud HTTP API

Base URL: `ECLIPSE_PUBLIC_ORIGIN` (dev: `http://localhost:18080`). JSON in and out.
Errors are returned as `{"error": "<message>"}` with a 4xx/5xx status.

### Authentication

| Kind | How | Used by |
|---|---|---|
| Passkey session | `eclipse_session` cookie (HttpOnly, SameSite=Strict, Secure in production) after a WebAuthn ceremony | Web app |
| Device session | `Authorization: Bearer <token>` after the device proves its key (`/api/device-auth/*`) | Probe, mobile, TV, web (after linking) |

- State-changing requests from browsers must carry an allowed `Origin` (`ECLIPSE_PUBLIC_ORIGIN`).
- Origins listed in `ECLIPSE_APP_ORIGINS` (packaged TV/native apps) get CORS for **Bearer requests only**. Requests that carry cookies are refused, credentials are never allowed, and `null` / `*` are never accepted.
- Rate limits (per client IP) apply to the `auth`, `signal` and `pair` groups. `X-Forwarded-For` is honoured only with `ECLIPSE_TRUST_PROXY=true`, and then only the right-most entry.

Guards used in the table: **public** (no session), **authed** (passkey or device session), **passkey** (passkey session only), **owner** (passkey session of the account owner).

### Endpoints

| Method & path | Guard | Purpose | Response (200) |
|---|---|---|---|
| `GET /api/health` | public | Liveness + DB ping | `{ok, gateways_online, time}` (503 if the DB is down) |
| `GET /api/time` | public | Clock for signed timestamps. Clients adopt at most ±30 s of offset. | `{now_ms}` |
| `GET /api/setup/status` | public | Whether the first owner still has to be created | `{needs_setup}` |
| `POST /api/setup/begin` / `finish` | public, rate-limited | Create the owner with the one-time setup token (`cloud setup-token` CLI) and a passkey | begin: `{ceremony, options}`; finish: `{ok, user}` |
| `POST /api/register/begin` / `finish` | public, rate-limited | Register an invited user (one-time invite token) with a passkey | as above |
| `POST /api/login/begin` / `finish` | public, rate-limited | Passkey login (discoverable credentials, user verification required) | begin: `{ceremony, options}`; finish: `{ok, user}` + cookie |
| `POST /api/logout` | authed | End the session (token revoked server-side) | `{ok}` |
| `GET /api/me` | authed | Current user and session kind | `{user, session_kind, device_id}` |
| `POST /api/invites` | owner | One-time invite token (24 h) | `{token, expires_in_s}` |
| `GET /api/devices` | authed | The user's devices (the owner's passkey session sees the whole account) | `[{id, name, kind, created_at, last_seen, revoked_at, owner}]` |
| `POST /api/devices` | passkey | Register this browser's device key `{spki, name, kind}` (kind: browser, mobile, tv, probe) | `{id}` |
| `DELETE /api/devices/{id}` | authed | Revoke a device. A device session may revoke **only itself**; other devices need a passkey session. Gateways are told to *suspend* the device. | `{revoked, gateways_notified, gateway_confirmation: "not_guaranteed"}` |
| `POST /api/device-links` | passkey | One-time link code (10 min) to add a native device | `{code, expires_in_s}` |
| `POST /api/device-links/redeem` | public, rate-limited | Redeem the code with `{code, spki, name, kind, ts, sig}` (signature by the new key) | `{device_id, token, expires_at}` |
| `POST /api/device-auth/challenge` | public, rate-limited | Nonce for a device login | `{nonce}` |
| `POST /api/device-auth/verify` | public, rate-limited | `{device_id, nonce, ts, sig}` → device session | `{token, expires_at}` |
| `GET /api/gateways` | authed | Gateways in the account, with online state | `[{id, name, version, created_at, last_seen, online}]` |
| `POST /api/gateways/enrollments` | owner | One-time gateway enrollment token (24 h) | `{token, expires_in_s}` |
| `DELETE /api/gateways/{id}` | owner | Remove a gateway from the account | `{ok}` |
| `POST /api/gateways/{id}/signal` | authed, rate-limited | Relay a signed `session.offer` envelope `{env}` to the gateway; returns the gateway's signed answer | `{env}`; 503 `gateway offline` / `gateway timeout` |
| `POST /api/gateways/{id}/pair` | authed, rate-limited | Relay a signed `pair.request` | `{env}` |
| `POST /api/gateways/{id}/close` | authed, rate-limited | Relay a signed `session.close` | `{env}` or `{}` |
| `GET /api/ice` | authed | STUN/TURN servers with 10-minute TURN REST credentials | `{ice_servers, ttl_s}` |
| `GET /api/audit` | owner | The account's audit entries + hash-chain check | `{entries, chain_ok, chain_length, first_broken_id}` |
| `GET /ws/gateway` | gateway key | Gateway WebSocket (section 2) | — |
| `GET /` | public | Static web app from `ECLIPSE_WEB_DIR` (`none` disables it; see SECURITY.md) | — |

The cloud checks that a relayed envelope's `dev` matches the session's device and its `gw` matches the URL. It **cannot** verify or forge the end-to-end contents; the gateway verifies the signature against its own ACL.

---

## 2. Gateway ⇄ cloud WebSocket

The gateway dials `ECLIPSE_CLOUD_URL` (e.g. `wss://cloud.example/ws/gateway`). It never listens for inbound connections from the Internet.

1. Cloud → `{"t":"challenge","nonce":…}`
2. Gateway → `{"t":"auth","gateway_id","spki","ts","sig","version","enroll_token"?}`. The signature covers the challenge, the gateway ID and `ts` under a dedicated domain string. `enroll_token` is sent only until the gateway has enrolled (`data/enrolled`).
3. Cloud → `{"t":"auth.ok","account","ice":[…]}` or `{"t":"auth.err","error":…}`.
4. Afterwards:
   - Cloud → `{"t":"req","id","kind":"signal"|"pair"|"close","env"}`; gateway → `{"t":"res","id","env"|"error"}`.
   - Cloud → `{"t":"device.suspend","device"}` (cloud-side revocation, best effort).
   - Cloud → `{"t":"ice","ice":[…]}` (refreshed TURN credentials).

Cloud-provided STUN/TURN URLs that point at private, loopback, link-local or CGNAT addresses are ignored by the gateway. Local `ECLIPSE_STUN_URLS` / `ECLIPSE_TURN_URLS` overrides are trusted. Reconnects use exponential back-off from 1 s to 30 s, which resets after a successful authentication.

---

## 3. End-to-end protocol (device ⇄ gateway)

### Signed envelope

```json
{ "payload": "<base64url(JSON)>", "sig": "<base64url(P1363 r||s)>" }
```

The signature is ECDSA P-256 / SHA-256 over `"eclipse-env-v1\n" || payload-bytes`. Every payload starts with this header:

```json
{ "type": "...", "gw": "gw_…", "dev": "dev_…", "ts": 1796872702845, "nonce": "<≥16 bytes, base64url>" }
```

IDs are self-certifying: `gw_` / `dev_` + lowercase base32(SHA-256(SPKI DER))[:32]. Cross-language test vectors: `services/internal/proto/testdata/vectors.json`.

| Type | Signed by | Extra fields | Notes |
|---|---|---|---|
| `pair.request` | new device key | `spki`, `name`, `proof` = HMAC-SHA256(secret, `"eclipse-pair-v1\n"`‖gw‖dev‖spki‖nonce) | Secret from the pairing code `EC1.<gw_id>.<secret>` |
| `pair.result` | gateway | `gw_spki`, `role`, `cameras`, `req_nonce` | The client checks SHA-256(`gw_spki`) against the `gw_id` from the code, then pins the key |
| `session.offer` | device | `mode` (`live` \| `playback` \| `control`), `cam`, `stream` (`main` \| `sub`), `rec` (playback ID), `sdp` | Non-trickle SDP; the video m-line must be `recvonly` |
| `session.answer` | gateway | `sid`, `req_nonce`, `sdp`, `error` | The client verifies it with the **pinned** gateway key before applying the SDP |
| `session.close` | device | `sid` | — |

Gateway checks for an offer, in order:

1. The device is known, active and not suspended.
2. The signature is valid.
3. `gw` is this gateway; `type` is correct.
4. `ts` is within ±60 s, and not earlier than process start during the first 60 s after a restart.
5. The nonce is unused (cache bounded; fails closed when full).
6. The camera exists, is enabled and is in the device's allowlist.
7. The SDP is acceptable.
8. Session limits (reserved atomically): 32 per device, `ECLIPSE_MAX_MAIN_PER_DEVICE` main-stream sessions (default 4), 4 playback sessions, `ECLIPSE_MAX_SESSIONS` in total.

The DTLS fingerprints inside the signed SDPs make the media key exchange end-to-end. The cloud and TURN only forward ciphertext.

### JSON-RPC over the `rpc` data channel (`mode: control`)

Request `{"id": 1, "method": "...", "params": {...}}` → response `{"id": 1, "result": ..., "error": "..."}`. Requests are at most 64 KiB. Authorization is re-evaluated against the current ACL on every call.

| Method | Role | Params | Result |
|---|---|---|---|
| `gateway.info` | any | — | `{gateway_id, version, uptime_s, time, cloud_connected, me}` |
| `cameras.list` | any | — | Allowed, enabled cameras with health and stream stats |
| `events.list` | any | `camera?`, `since?` (ms), `limit?` (≤500) | Motion and health events, filtered by allowlist |
| `recordings.list` | any | `camera` | Encrypted segments `[{id, camera, start, end, bytes}]` (≤500) |
| `sessions.list` | admin | — | Active sessions |
| `stats.system` | admin | — | Gateway process and host stats |
| `security.log` | admin | — | Last 200 security events |
| `devices.list` | admin | — | ACL entries |
| `devices.revoke` | admin | `id` | `{revoked, receipt}`: the receipt is an envelope signed by the gateway (`type: revoke.receipt`, `acl_version`) |

There is deliberately **no** remote method that grants access (pair, add cameras, unsuspend); see section 4.

Playback: `session.offer` with `mode: playback`, `cam`, `rec: "<camera>/<start_ms>"`. The gateway decrypts the age segment and checks that the camera and start time in the authenticated header match the requested ID. It then streams the segment over the same E2E session type as live video.

---

## 4. Gateway local admin API and CLI

Listens on `ECLIPSE_LOCAL_API_ADDR` (default `127.0.0.1:18081`, loopback only; Compose publishes no host port for it). Every endpoint except `/healthz` requires `Authorization: Bearer <admin token>` from `keys/admin.token` (0600) and a loopback peer address. `/healthz` is open on the loopback listener for container health checks and returns only counts.

| Method & path | Purpose |
|---|---|
| `GET /healthz` | `{ok, gateway_id, version, cloud_connected, cameras, cameras_online, sessions}` |
| `GET /metrics` | JSON (not Prometheus format): `{sources, sessions, health}`: per-stream upstream stats, active sessions with frame/byte counters, per-camera health |
| `POST /admin/pairings` | `{role, cameras, ttl_min ≤ 60}` → `{code, gateway_id, role, cameras}` (one-time pairing code) |
| `GET /admin/devices` | ACL entries |
| `POST /admin/devices/{id}/revoke` | Revoke (permanent) |
| `POST /admin/devices/{id}/unsuspend` | Lift a cloud-initiated suspension |
| `POST /admin/devices/{id}/cameras` | `{cameras: [...]}`: change the allowlist |

CLI wrappers (`gateway <command>`, run on the gateway host or with `docker compose exec gateway-sim gateway …`):

```text
gateway run                                   # start the gateway (default)
gateway id                                    # print the gateway ID
gateway pair --role viewer|admin --cameras CAM-01,CAM-02|* --ttl 10
gateway devices [list]
gateway devices revoke|unsuspend <dev_id>
gateway devices cameras <dev_id> CAM-01,CAM-02
gateway inventory [--onvif-only] [--only CAM-01] [--out file.json]   # read-only ONVIF/RTSP probe
```

## 5. Test client (`probe`)

`services/cmd/probe` is a headless client used by the benchmarks and the lab. It makes real E2E WebRTC sessions, never decodes or stores video, and only counts frames and bytes.

```text
probe link --code <link code> | pair --code <EC1…> | id
probe live --gw <gw_id> --cams CAM-01,CAM-02|all --stream sub|main --secs 30 [--relay] [--loopback] [--out f.json]
probe play --gw <gw_id> --cam CAM-01 --rec CAM-01/<start_ms> --secs 8
probe rpc  --gw <gw_id> --method cameras.list [--params '{…}']
probe owner-bootstrap|owner-login|owner-enroll|owner-link|owner-invite|owner-gateways|owner-devices|owner-revoke|owner-audit
probe live … --tamper sdp|sig|attacker-key    # MITM simulation: corrupts the signed answer (must be rejected)
```
