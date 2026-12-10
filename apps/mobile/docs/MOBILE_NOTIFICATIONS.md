# Motion notifications — architecture (NOT IMPLEMENTED)

Status: design only. No code in this MVP sends or receives push notifications.

## Goals

- A motion event detected by the gateway (ONVIF PullPoint) reaches a paired phone within seconds.
- The cloud and the push providers (FCM, APNs) never learn **which camera**, **when motion
  started** or any image content. They only see that "gateway X sent an opaque blob to device Y".
- A revoked device stops receiving notifications immediately, without relying on the cloud.

## Flow

```
camera --ONVIF--> gateway --(1) encrypt per device--> cloud push relay --(2)--> FCM / APNs --(3)--> phone
                                                                                              (4) decrypt + show
```

1. **Gateway encryption.** At pairing time the device sends a second public key used only for notifications. This is an ECDH P-256 key, also hardware-backed, stored in the gateway ACL next to the signing SPKI. For each event the gateway builds `{type:"motion", cam, ts, seq}` and encrypts it with **HPKE (RFC 9180)**: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. Both `info` and `aad` are set to `"eclipse-push-v1\n" + gw_id + "\n" + dev_id`. The gateway signs the ciphertext envelope with its gateway key, so the phone can tell it came from the pinned gateway. This uses only standard primitives.
2. **Cloud push relay.** The gateway sends `{device, blob}` over its existing outbound WebSocket. The cloud maps the device to its FCM/APNs token, which the phone registers over its device session, and forwards the blob unchanged. The cloud enforces size limits (blob ≤ 2 KB), per-gateway rate limits and coalescing. It cannot decrypt anything.
3. **Push provider.** The payload is a *data-only* message (`content-available` / FCM data message). Its only fields are `gw` and the base64url blob, with no visible title or body. Collapse keys stop old events from piling up.
4. **Phone.** A background handler verifies the gateway signature against the pinned key, then decrypts with the hardware ECDH key. That key is created *without* user-auth binding, otherwise background decryption would fail. The handler checks `seq` monotonicity per gateway (replay protection) and shows a **local** notification. The wording stays generic, "Motion on Camera 3", and nothing is shown at all if the user enables "hide camera names on lock screen".

## Revocation

- Gateway-side revoke removes the device's notification key from the ACL, so the gateway stops encrypting for that device. This is authoritative.
- Cloud-side revoke drops the push token (best effort). Even if the cloud kept forwarding, the blobs would be for a key the gateway no longer uses.

## Metadata that still leaks (accepted)

- FCM, APNs and the cloud learn the *timing and frequency* of events per gateway and device. Optional padding or dummy pushes could reduce this but cost battery.
- The phone's push token is known to the cloud.

## Not done / open questions

- iOS limits background execution for data-only pushes, so a Notification Service Extension with a shared Keychain access group is needed to decrypt before display.
- Key rotation for the notification key (re-pairing, or a signed rotation message over the E2E control channel).
