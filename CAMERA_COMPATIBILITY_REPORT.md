# Camera Compatibility Report

Source: read-only inventory from 2026-12-09T22:28:38.8719413Z ([CAMERA_INVENTORY.md](CAMERA_INVENTORY.md)). Live E2E streaming results are in [PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md).

## Summary by model

| Model | Firmware | Units | ONVIF | Profile S streams | Main codec / res | Sub | Events (PullPoint) | PTZ | Eclipse support |
|-------|----------|-------|-------|-------------------|------------------|-----|--------------------|-----|-----------------|
| Tapo C310 | 1.9.2 Build 260519 Rel.13997n | 5 (CAM-01, CAM-02, CAM-03, CAM-04, CAM-05) | 5/5 | main 5/5, sub 5/5 | H264 2304x1296 | 640x360 H.264 | yes | no | Supported (live main/sub, WebRTC passthrough) |
| Tapo C320WS | 1.6.6 Build 260917 Rel.81089n | 3 (CAM-10, CAM-13, CAM-17) | 3/3 | main 3/3, sub 3/3 | H264 2560x1440 | 640x360 H.264 | yes | no | Supported (live main/sub, WebRTC passthrough) |
| Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | 10 (CAM-06, CAM-07, CAM-08, CAM-09, CAM-11, CAM-12, CAM-14, CAM-15, CAM-16, CAM-18) | 10/10 | main 10/10, sub 10/10 | H264 2880x1620 | 640x360 H.264 | yes | yes | Supported (live main/sub, WebRTC passthrough) |

## Findings

- All 18 cameras answered ONVIF with the vault credential and delivered H.264 on both streams over RTSP/TCP. No H.265 was observed, so no transcoding is needed. Browsers decode the streams natively via WebRTC.
- Advertised vs measured main-stream frame rate (ONVIF profile vs 6 s RTSP measurement, night-time probe):
  - Tapo C310: advertised 15 fps, measured 14.9–15.1 fps
  - Tapo C320WS: advertised 15 fps, measured 15.0–15.1 fps
  - Tapo C530WS: advertised 25 fps, measured 14.3–20.1 fps
  The C530WS delivering well below its advertised 25 fps looks like low-light frame-rate reduction by the firmware. The C310 and C320WS deliver their advertised 15 fps.
- GOP length is 2.0–3.0 s, so a viewer joining mid-GOP would wait that long for a keyframe. The gateway therefore keeps a per-stream **GOP cache** and replays it at 1 ms spacing to new viewers (fast start).
- Clock skew relative to the server ranges from 0 to 12.9 s. ONVIF WS-Security uses the camera's clock (the gateway calls GetSystemDateAndTime and compensates). Recording timestamps use the gateway clock, not the camera's.
- Every profile list includes an MJPEG `jpegStream` (640x360 @ 1 fps, /stream8). It is unused; snapshots for thumbnails could use it in the future.
- PullPoint event subscription is advertised by every model. Motion events were **not** enabled on real cameras during this mission, because creating subscriptions consumes camera resources and was out of the agreed read-only scope beyond a single verification. The motion pipeline is verified against the ONVIF simulator.
- PTZ capability on the C530WS was detected but **never exercised** (no movement without explicit approval).
- Audio tracks were never set up (privacy: microphones stay inactive).

## Not tested

- Two-way audio, PTZ control, SD-card playback (Tapo-specific), and Tapo cloud features. These are all out of scope or forbidden.
- Firmware upgrade behaviour (forbidden).
