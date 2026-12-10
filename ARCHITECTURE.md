# Eclipse CCTV — Architecture

Status: MVP (experimental). Date: 2026-12-10.

## 1. Design goals

1. A compromised Eclipse Cloud (API, database, signaling, TURN) must **not** yield camera footage,
   camera credentials, or the ability to add a viewer.
2. No inbound ports at the camera site; works behind NAT and CGNAT (outbound connections only).
3. One upstream RTSP connection per camera stream, fanned out to any number of viewers.
4. No transcoding on the hot path: H.264 access units are re-packetised, never decoded.
5. Vendor independent: Tapo, generic ONVIF Profile S, plain RTSP.

## 2. Components

```mermaid
flowchart LR
  subgraph Site["Camera site (LAN / future camera VLAN)"]
    C1[Tapo / ONVIF / RTSP cameras] -- RTSP (1 conn per stream) --> GW
    C1 -- ONVIF SOAP :2020 --> GW
    GW[Eclipse Gateway<br/>Go + Pion + gortsplib]
    GW --- KS[(keys volume<br/>gateway identity, recording key)]
    GW --- RS[(recordings volume<br/>age-encrypted segments)]
  end
  subgraph Cloud["Eclipse Cloud (untrusted VPS)"]
    API[Cloud API + signaling<br/>Go, WebAuthn]
    DB[(PostgreSQL)]
    TURN[coturn<br/>TURN relay]
    API --- DB
  end
  subgraph Clients
    WEB[Eclipse Web<br/>React/TS]
    MOB[Eclipse Mobile<br/>Flutter]
    TV[Eclipse TV<br/>Tizen web app]
  end
  GW -- outbound WSS, signed auth --> API
  WEB -- HTTPS + WSS (passkey session) --> API
  MOB -- WSS (device-key session) --> API
  TV -- WSS (device-key session) --> API
  GW <-. DTLS-SRTP / SCTP (end-to-end) .-> WEB
  GW <-. via TURN when direct fails (still DTLS end-to-end) .-> TURN
  TURN <-.-> MOB
```

| Component | Path | Language | Role |
|---|---|---|---|
| Gateway | `services/cmd/gateway`, `services/internal/gateway` | Go | camera ingest, ONVIF, health, fan-out, WebRTC endpoint, encrypted recording, device ACL |
| Cloud | `services/cmd/cloud`, `services/internal/cloud` | Go | passkey auth, accounts, device & gateway registry, signaling relay, TURN credentials, audit log |
| Protocol | `services/internal/proto` | Go (+ TS/Dart ports) | signed envelopes, IDs, pairing proofs |
| Web | `apps/web` | React + TS + Vite + Tailwind | VMS UI |
| Mobile | `apps/mobile` | Flutter | mobile client |
| TV | `apps/tv` | TS (Tizen web app) | 4/9 grid, remote-control navigation |
| Simulator | `simulator/` | MediaMTX + FFmpeg + Go fake ONVIF | synthetic cameras (no real footage) |
| Lab | `infrastructure/lab` | Docker Compose | double-NAT / CGNAT-like simulation |

All Go code lives in **one module** (`services/go.mod`) so the protocol package is shared by
gateway, cloud, probe client and tests (decision D-004).

## 3. Identities and trust anchors

| Identity | Key | Where stored | ID derivation |
|---|---|---|---|
| Gateway | ECDSA P-256 | gateway `keys` volume, file 0600 | `gw_` + base32(SHA-256(SPKI))[:32] — self-certifying |
| Client device (browser / phone / TV) | ECDSA P-256 | WebCrypto non-extractable key in IndexedDB / Keychain-Keystore / TV IndexedDB | `dev_` + base32(SHA-256(SPKI))[:32] — self-certifying |
| User | WebAuthn passkey | authenticator | cloud user UUID |
| Recording key | age X25519 identity | gateway `keys` volume | — |

Self-certifying IDs mean the cloud cannot substitute a different public key for a known ID.

**The gateway's device ACL is the authority for who may see video.** The cloud's registry only
decides who may *signal*. A device must be in both to view; the cloud can deny but never grant.

## 4. Flows

### 4.1 Gateway enrollment (gateway → cloud)
1. Account admin creates a one-time enrollment token in Eclipse Web (24 h TTL, hashed in DB).
2. Gateway starts with `ECLIPSE_ENROLL_TOKEN`, opens outbound WSS `/ws/gateway`.
3. Cloud sends a 32-byte challenge; gateway replies with its SPKI and a signature over
   `"eclipse-gw-auth-v1" | challenge | gateway_id | ts`. First connection also presents the
   enrollment token → cloud binds `gateway_id → account`. Later connections: signature only.
4. Heartbeat every 20 s; reconnect with exponential back-off + jitter (1 s … 30 s). The back-off resets after
   every successful authentication (D-025), so a cloud restart costs about 1.4 s (lab).
5. ICE servers from the cloud are accepted only if they resolve to public addresses (no private, loopback,
   link-local or CGNAT targets), so a malicious cloud cannot point gateway traffic at the camera LAN.

### 4.2 Device pairing (out-of-band secret, gateway-authoritative)
1. On the gateway host: `eclipse-gateway pair --role admin|viewer --cameras '*'|CAM-01,…` prints
   `EC1.<gateway_id>.<secret>` (secret = 128 random bits, 10 min TTL, one use). Failed proofs do not
   invalidate codes; about 20 failures per minute pause pairing for that minute (D-026). Shown as text/QR
   on the LAN only.
2. Client parses the code, sends via cloud: `device_spki, device_name, nonce,
   proof = HMAC-SHA256(secret, "eclipse-pair-v1"|gateway_id|device_id|device_spki|nonce)`.
3. Gateway verifies the proof (constant time), adds `{device_id, spki, role, cameras}` to its ACL
   and returns a result signed by the gateway key plus the gateway SPKI.
4. Client checks `SHA-256(gateway SPKI)` matches the `gateway_id` in the code and pins the key.

A compromised cloud cannot pair its own key (needs the secret), cannot impersonate the gateway
(ID is the key hash), and learns nothing usable from the HMAC (128-bit secret).

### 4.3 Session establishment (live, playback, control)
```mermaid
sequenceDiagram
  participant D as Device (browser/app)
  participant C as Cloud (untrusted)
  participant G as Gateway
  D->>D: createOffer (recvonly video or datachannel), gather ICE
  D->>C: Envelope{type:session.offer, gw, dev, cam, stream, mode, ts, nonce, sdp} + ECDSA sig(dev)
  C->>C: session cookie valid? device not revoked? gateway in same account?
  C->>G: relay envelope unchanged
  G->>G: verify sig with ACL key, |ts|<=60s (and >= process start in the first 60 s), nonce unseen,<br/>camera known, enabled and allowed, SDP recvonly, session slot reserved
  G->>G: Pion PeerConnection, attach shared camera track, answer, gather ICE
  G->>C: Envelope{type:session.answer, sid, req_nonce, ts, sdp} + ECDSA sig(gw)
  C->>D: relay
  D->>D: verify sig with PINNED gateway key, req_nonce==nonce, then setRemoteDescription
  D-->>G: ICE (host / srflx / relay via TURN) then DTLS handshake bound to signed fingerprints
  G-->>D: SRTP video / SCTP data channel (end-to-end)
```

Both SDPs carry the DTLS certificate fingerprints; both are signed by long-term identity keys.
The browser/Pion DTLS stack refuses a peer certificate whose fingerprint differs from the signed
SDP, so a relay (cloud or TURN) cannot terminate DTLS. TURN only forwards encrypted packets.

Session modes:
* `live` — one video transceiver; gateway attaches a subscriber to the camera hub.
* `playback` — gateway decrypts a recording segment and paces it into a video track.
* `control` — data channel `rpc` carrying JSON RPC (camera list, health, events, recordings,
  device management). Camera names, health and motion events therefore never reach the cloud.

### 4.4 Revocation
* Cloud: `DELETE /api/devices/{id}` → device marked revoked, its WebSocket closed, all future
  signaling rejected, gateway notified (`device.suspend`, deny-only — the cloud can only remove
  access, never add).
* Gateway: an admin device sends a signed `devices.revoke` RPC over the E2E control channel, or
  the operator runs `eclipse-gateway devices revoke <id>`. Active peer connections of that device
  are closed immediately.

## 5. Media pipeline (gateway)

```
RTSP (TCP interleaved, video track only — audio never set up)
  → gortsplib client (one per camera×stream, lazily started, ref-counted, 30 s idle close)
  → RTP H.264 depacketiser → access units (SPS/PPS prepended to IDR)
  → Hub fan-out (per-subscriber bounded queue; on overflow drop until next IDR)
      ├─ WebRTC subscriber: Pion TrackLocalStaticSample → H.264 payloader (no transcoding)
      └─ Recorder subscriber: age-encrypted segment writer
```

* Grid views ≥ 4 tiles request `sub` (Tapo `stream2`), single view requests `main` (`stream1`).
* H.265 cameras are detected and flagged `codec_unsupported_webrtc` (no silent transcoding).
* Reconnect: exponential back-off 1 s → 30 s; **authentication failures back off 10 min** to avoid
  camera account lockout; never retried with different credentials.

## 6. Recording

* Segment = 60 s (configurable) of H.264 access units in a simple length-prefixed container
  (`ECR1`: header, then `[pts_ms u64][flags u8][len u32][annexb]`), streamed through
  `filippo.io/age` (X25519 + ChaCha20-Poly1305 STREAM). Plaintext never touches disk.
* The age identity lives in the `keys` volume, separate from the `recordings` volume; a stolen
  recordings disk is unreadable without it. Production: move the identity to TPM/HSM/OS keystore.
* Retention: max age and max bytes per camera, oldest-first pruning.
* Playback is streamed back over an E2E `playback` session — decrypted only inside the gateway.

## 7. Cloud

* Go `net/http`, PostgreSQL (pgx), embedded SQL migrations.
* Users authenticate with **passkeys only** (go-webauthn). First admin uses a one-time setup token
  generated at first start (no default password exists). Linked devices (phone, TV) authenticate
  with device-key challenge/response after being approved by a passkey-authenticated user.
* Sessions: 256-bit random token, SHA-256 stored, HttpOnly + SameSite=Strict cookie, 30 min idle,
  12 h absolute. Origin check on all state-changing requests and WebSocket upgrades.
* TURN: coturn `use-auth-secret`; cloud issues HMAC time-limited credentials (10 min).
* Audit log: append-only table with SHA-256 hash chain (tamper evidence).
* Rate limiting: token buckets per IP and per account on auth, pairing and signaling.

## 8. Deployment topology

| Compose project | Purpose | Exposure |
|---|---|---|
| `eclipse-cctv` | cloud + postgres + coturn + gateway + simulator | 127.0.0.1 only |
| `eclipse-cctv-lab` | CGNAT-like lab (internal networks only) | none |

Published ports (all bound to 127.0.0.1): cloud 18080/tcp, gateway ICE 18555/udp, TURN 18478/udp+tcp.
The gateway's local admin API (18081/tcp, bearer token, includes `/metrics`) listens on the container's
loopback only and is reached with `docker compose exec`. The native real-camera gateway uses
127.0.0.1:18091 (admin) and 127.0.0.1:18565/udp (ICE).

See `THREAT_MODEL.md`, `SECURITY.md`, `NETWORK_ISOLATION.md`, `DEPLOYMENT.md`.
