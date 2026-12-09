# Camera Inventory

Generated 2026-12-09T22:28:38.8719413Z from a read-only probe of the 18 authorised cameras (192.168.1.201–218). Machine-readable: [CAMERA_INVENTORY.json](CAMERA_INVENTORY.json). Credentials come from the server vault and never appear here. Serial numbers and MAC addresses are deliberately not collected.

Access was read-only: ONVIF GetDeviceInformation, GetCapabilities, GetProfiles and GetStreamUri, plus RTSP DESCRIBE/SETUP/PLAY (video only) for 6 s per stream. No settings were changed, no PTZ moves were made, and audio was never requested.

| ID | IP | Model | Firmware | ONVIF auth | Main (res @ fps, kbps) | Sub (res @ fps, kbps) | First keyframe main/sub (ms) | GOP (ms) | Clock skew (s) | PTZ |
|----|----|-------|----------|-----------|------------------------|-----------------------|------------------------------|----------|----------------|-----|
| CAM-01 | 192.168.1.201 | Tapo C310 | 1.9.2 Build 260519 Rel.13997n | ok | 2304x1296 @ 15.1, 142 | 640x360 @ 15.1, 29 | 90/50 | 2010 | -12.2 | no |
| CAM-02 | 192.168.1.202 | Tapo C310 | 1.9.2 Build 260519 Rel.13997n | ok | 2304x1296 @ 14.9, 135 | 640x360 @ 15.1, 27 | 101/98 | 2010 | -12.2 | no |
| CAM-03 | 192.168.1.203 | Tapo C310 | 1.9.2 Build 260519 Rel.13997n | ok | 2304x1296 @ 15.0, 183 | 640x360 @ 14.9, 42 | 129/48 | 2010 | -12.2 | no |
| CAM-04 | 192.168.1.204 | Tapo C310 | 1.9.2 Build 260519 Rel.13997n | ok | 2304x1296 @ 15.1, 103 | 640x360 @ 15.1, 21 | 140/59 | 2010 | -12.2 | no |
| CAM-05 | 192.168.1.205 | Tapo C310 | 1.9.2 Build 260519 Rel.13997n | ok | 2304x1296 @ 15.1, 161 | 640x360 @ 15.0, 37 | 165/60 | 2010 | -12.3 | no |
| CAM-06 | 192.168.1.206 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 14.3, 815 | 640x360 @ 14.3, 117 | 103/71 |  | -11.2 | yes |
| CAM-07 | 192.168.1.207 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 16.7, 1579 | 640x360 @ 16.7, 127 | 73/32 | 2999 | -11.5 | yes |
| CAM-08 | 192.168.1.208 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 20.1, 1306 | 640x360 @ 20.0, 49 | 72/51 | 2500 | -11.1 | yes |
| CAM-09 | 192.168.1.209 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 16.7, 1520 | 640x360 @ 16.7, 116 | 75/66 | 2999 | -12.2 | yes |
| CAM-10 | 192.168.1.210 | Tapo C320WS | 1.6.6 Build 260917 Rel.81089n | ok | 2560x1440 @ 15.1, 462 | 640x360 @ 15.1, 46 | 90/103 | 2000 | -11.6 | no |
| CAM-11 | 192.168.1.211 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 20.1, 1414 | 640x360 @ 20.0, 80 | 87/51 | 2500 | -12.3 | yes |
| CAM-12 | 192.168.1.212 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 20.1, 1322 | 640x360 @ 20.0, 108 | 105/52 | 2500 | -11.5 | yes |
| CAM-13 | 192.168.1.213 | Tapo C320WS | 1.6.6 Build 260917 Rel.81089n | ok | 2560x1440 @ 15.0, 274 | 640x360 @ 15.1, 30 | 75/90 | 2000 | -12.9 | no |
| CAM-14 | 192.168.1.214 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 16.7, 1360 | 640x360 @ 16.7, 104 | 114/63 | 2999 | -11.6 | yes |
| CAM-15 | 192.168.1.215 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 14.3, 1001 | 640x360 @ 14.3, 133 | 120/77 |  | -11.8 | yes |
| CAM-16 | 192.168.1.216 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 20.1, 1245 | 640x360 @ 20.0, 37 | 104/50 | 2500 | -11.9 | yes |
| CAM-17 | 192.168.1.217 | Tapo C320WS | 1.6.6 Build 260917 Rel.81089n | ok | 2560x1440 @ 15.0, 556 | 640x360 @ 15.0, 73 | 98/76 | 2000 | -11.1 | no |
| CAM-18 | 192.168.1.218 | Tapo C530WS | 1.4.1 Build 260612 Rel.6255n | ok | 2880x1620 @ 16.8, 1628 | 640x360 @ 16.7, 147 | 98/61 | 2999 | -11.6 | yes |
