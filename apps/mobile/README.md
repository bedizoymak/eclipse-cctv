# Eclipse CCTV — mobile client (Flutter, Android + iOS)

> **Status: UNTESTED source deliverable.** The Flutter SDK, Android SDK and Xcode are not installed
> on the development server, and installing toolchains there was out of scope. This code has not been
> compiled, analysed or run. Nothing in this directory may be reported as PASS until the steps below
> have been executed on a developer workstation.

## What it does

| Feature | Implementation | File |
|---|---|---|
| Hardware device key (F-02) | Android Keystore P-256, StrongBox first then TEE; iOS Secure Enclave. Non-exportable. DER signatures are converted to P1363 in Dart. | `lib/src/keystore/device_key.dart`, `android/.../DeviceKeyPlugin.kt`, `ios/Runner/DeviceKeyPlugin.swift` |
| Key bound to user auth | Android `setUserAuthenticationParameters(300 s, BIOMETRIC_STRONG\|DEVICE_CREDENTIAL)` and invalidation on new biometric enrolment. iOS `.biometryCurrentSet` (or passcode) with a 5 min `LAContext` reuse window. | same |
| Biometric unlock on open/resume | `local_auth` (Android BiometricPrompt). On iOS the native `LAContext` evaluation, which also authorises the key. The app locks on background. | `lib/src/app_state.dart`, `lib/main.dart` |
| Device link | One-time link code from the web app. A new hardware key signs `DeviceAuthMessage(code, dev_id, ts)` and is sent to `POST /api/device-links/redeem` (kind `mobile`). | `lib/src/api/cloud_api.dart` |
| Device login | `POST /api/device-auth/challenge` → sign → `/verify` (30-min Bearer session). On 401 it re-logs in once. | `cloud_api.dart` |
| Revocation | 401 after re-login, `unknown device`, or an invalidated key wipes the token, pins and hardware key, then shows "Device revoked". | `app_state.dart` |
| Pairing | Parse `EC1.<gw_id>.<secret>`. HMAC proof plus a self-signed request. The result is accepted only if SHA-256(gateway SPKI) matches the gw_id in the code, the signature verifies, and nonce, dev and gw are bound. The key is then pinned in secure storage. | `lib/src/session/session.dart`, `lib/src/protocol/protocol.dart` |
| E2E sessions | Non-trickle (full ICE gathering). The offer is device-signed. The answer is verified against the **pinned** key **before** use, checking req_nonce binding and ±60 s freshness. Signed close. | `session.dart` |
| Dashboard | `GET /api/gateways` plus `cameras.list` over the E2E control data channel (`rpc`). One shared control session per gateway with backoff. | `app_state.dart`, `ui/screens.dart` |
| Live grid | 1 / 4 / 9 layouts. Grids above 1 use the **sub** stream. Tap opens fullscreen (main, with a main/sub toggle). The "E2E verified" badge shows only when the answer is verified and DTLS is connected. Tiles reconnect with exponential backoff, but a verification failure is never retried. | `ui/screens.dart` |
| Health | Per-camera online state and TCP latency from `cameras.list`. | `ui/screens.dart` |
| Motion notifications | **Architecture only**, not implemented. | `docs/MOBILE_NOTIFICATIONS.md` |

Crypto libraries:
- **pointycastle 4.0.0** is used only to verify gateway signatures (`verify.dart`).
- **package:crypto** provides SHA-256 and HMAC.
- No private key ever exists in Dart memory.
- No custom primitives.

Permissions: only `INTERNET` and `USE_BIOMETRIC` on Android. The camera, microphone and Bluetooth permissions that flutter_webrtc declares are removed with `tools:node="remove"`. On iOS there are no camera or microphone usage strings. Backups are disabled, cleartext is off, and only system CAs are trusted.

## Build (developer workstation)

```sh
cd apps/mobile
flutter create --platforms=android,ios --org local.eclipse --project-name eclipse_cctv_mobile .  # generates missing scaffolding; keep our files
#   then re-apply: android/app/src/main/AndroidManifest.xml, android/app/build.gradle.kts,
#   kotlin/local/eclipse/cctv/*, res/xml/*, ios/Runner/AppDelegate.swift, ios/Runner/DeviceKeyPlugin.swift,
#   and merge ios/Runner/Info.plist.fragment.xml into Info.plist (add DeviceKeyPlugin.swift to the Runner target).
flutter pub get
flutter analyze
flutter test            # protocol tests incl. ../../services/internal/proto/testdata/vectors.json
flutter run             # Android: a device with a hardware keystore; iOS: a real device (no Secure Enclave in the simulator)
```

Release build: `flutter build apk --release` or `flutter build ipa`. Use your own signing keys and never commit them. There is no store submission in this phase.

The debug build accepts a software key on emulators (`allowSoftware: kDebugMode`). Release builds refuse to run without hardware-backed keys.

## Known limitations / trade-offs

- **Re-authentication**: the key can only be used for 5 min after an unlock. Opening a *new* session after that window prompts again. Running sessions are unaffected.
- **Biometric re-enrolment** invalidates the key (`.biometryCurrentSet` / `setInvalidatedByBiometricEnrollment`). The phone must be linked and paired again. This is intentional.
- **Cleartext dev URLs**: `CloudApi` allows `http://` only for localhost and private LAN addresses, and the Android network config allows cleartext only for `localhost`/`10.0.2.2`. Remove both for production.
- **iOS review**: flutter_webrtc links AVFoundation capture APIs. App Store review may still ask for camera/microphone usage strings even though capture is never used.
- **No background streaming**. The app closes sessions and locks when backgrounded.
- **Playback/timeline** UI is not implemented on mobile (web only). The protocol (`Mode.playback`, `rec`) is supported in `SessionFactory.open`.
- **Gateway-side revocation receipts** (`devices.revoke`) are verified by `verifyRevokeReceipt`, but no admin UI exists on mobile.
