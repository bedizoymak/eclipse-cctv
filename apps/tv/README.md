# Eclipse CCTV — Samsung TV app (Tizen web app)

> **Status: UNTESTED on a TV.** Tizen Studio, the Tizen CLI and a Samsung TV or emulator are not
> available on the development server. The app has not been packaged, installed or run.
> **Tested:** the protocol module (`js/protocol.js` + `js/encoding.js`) runs under Node's WebCrypto
> against the Go cross-language vectors: `node --test apps/tv/test/` → 7/7 pass.

## Features

- **Link with a one-time code** from the web app (Devices → Link a device). The TV generates a **non-extractable WebCrypto P-256 key** (stored as a `CryptoKey` in IndexedDB). It signs `DeviceAuthMessage(code, dev_id, ts)` and is registered with kind `tv`. Device login uses challenge/response, and 401 triggers one re-login. A revocation wipes the key, pins and token, then shows "TV revoked".
- **Pairing** with an `EC1.<gw_id>.<secret>` code, entered with the TV's on-screen keyboard (IME) or the built-in keypad. The rules match `client.Pair`: the gateway SPKI must hash to the code's gw_id, the signature must verify, and nonce, dev and gw must be bound. The key is then pinned.
- **4 and 9 camera grids** using **sub streams**, with paging. **Enter** on a tile opens fullscreen on the **main** stream. **Return (10009)** goes back to the grid, or exits from the grid.
- **D-pad navigation**: arrow keys move a visible focus ring with spatial navigation (`js/nav.js`).
- **E2E sessions** identical to the web client:
  - Non-trickle offer signed by the TV key.
  - The answer is verified against the pinned gateway key **before** use, and must be bound to the offer nonce and fresh (±60 s).
  - The "🔒 E2E verified" badge appears only once the answer is verified and DTLS is connected.
- **Automatic reconnection** with exponential backoff (1 s → 30 s). Verification failures are shown as `REJECTED` and are never retried automatically. Streams are released when the app is hidden.

## Remote keys

| Key | Code | Registered? |
|---|---|---|
| Arrow keys, Enter | 37–40, 13 | no (delivered by default) |
| Return / Back | 10009 | no (delivered by default) |
| Digits 0–9 | 48–57 | **yes** (`tizen.tvinputdevice.registerKey`), for code entry only. This is the only reason `tv.inputdevice` is requested. |

## Privileges (config.xml)

- `http://tizen.org/privilege/internet`
- `http://tizen.org/privilege/tv.inputdevice` (digit keys only)

No camera, microphone, storage, location or app-management privileges are requested.

## Platform requirements and limits

- **Minimum Tizen 6.0** (2021 TVs, Chromium 76 engine). The code avoids newer syntax and APIs (`?.`, `??`, `replaceChildren`, CSS `inset`). It needs RTCPeerConnection (unified plan), WebCrypto ECDSA P-256 / HMAC, and storing `CryptoKey` in IndexedDB. **Verify WebRTC on the target model**: Samsung's WebRTC support varies by model year and region.
- **Video decoding**: H.264 only (the gateway never transcodes; H.265 cameras are flagged unsupported by the gateway). TVs have a small number of hardware decoders. Each WebRTC video track may need one, and some models fall back to software decoding or refuse additional streams. **The 9-grid may not work on every model.** The grid already uses 640x360 sub streams. If tiles stay black beyond the first N, use the 4-grid.
- **Secure context**: `crypto.subtle` requires a secure context. Packaged Tizen apps (`file://`/`app://`) normally qualify; verify on the device.

## Cloud compatibility — action required before this can work

The packaged app runs on an app origin, not the cloud origin. With the current cloud code:

1. `services/internal/cloud/server.go` `originCheck` rejects every non-GET request whose `Origin` header differs from `ECLIPSE_PUBLIC_ORIGIN`. A packaged TV app sends its own origin, so `/api/device-links/redeem`, `/api/device-auth/*` and `/api/gateways/*/signal` would get **403 "origin not allowed"**.
2. The cloud sends no CORS headers. Tizen's `<access origin>` may or may not relax cross-origin `fetch` on a given firmware.

Options:
- **(a)** Accept Bearer-authenticated requests without a cookie from any origin, or from an allow-list such as `ECLIPSE_APP_ORIGINS`, and add CORS for those origins. This is safe because Bearer tokens are not ambient credentials. **Recommended.**
- **(b)** Host the TV app on the cloud (`<content src="https://cloud.example/tv/">`). This is same-origin and needs no server change, but the cloud then serves the TV's code, which brings back threat T-17 (malicious bundle).

## Package and install (Tizen CLI, on a workstation)

```sh
# icon.png (512x512) must be added; it is not included.
tizen certificate -a EclipseTV -p <password> -c TR -n "Eclipse"     # author certificate (keep private)
tizen security-profiles add -n EclipseTV -a ~/tizen-studio-data/keystore/author/EclipseTV.p12 -p <password>
cd apps/tv
tizen build-web -e ".git/*" -e "test/*" -e "README.md"
tizen package -t wgt -s EclipseTV -- .buildResult
sdb connect <tv-ip>            # TV in Developer Mode, host IP allowed
tizen install -n EclipseTV.wgt -t <tv-name>
```

## Security notes (TV = shared device)

- Pair the TV as a **viewer**: `gateway pair --role viewer --cameras CAM-01,CAM-02`. Restrict the camera list. Never pair a TV as admin, because anyone in the room can use it.
- The TV key is non-extractable but **not hardware-bound**: web apps on Tizen have no keystore API. Anyone with physical access while the app is installed can view the cameras the TV may view. Revoke a lost or replaced TV from the web app (cloud suspend), **and** on the gateway (`gateway devices revoke <dev_id>` or the admin RPC with a signed receipt).
- The device session token is kept in IndexedDB (app-private storage, with `encryption="enable"` in config.xml). It is short-lived (30 min) and is useless without the device key.
- In production, replace `<access origin="*">` with the cloud origin only.
