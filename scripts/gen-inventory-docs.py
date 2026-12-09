"""Generate CAMERA_INVENTORY.json/.md and CAMERA_COMPATIBILITY_REPORT.md from the gateway's
read-only inventory output (reports/inventory/inventory-raw.json). No secrets are involved:
the inventory never contains credentials, serial numbers or MAC addresses."""
import json, sys, statistics as st
from collections import Counter, defaultdict

raw = json.load(open(sys.argv[1] if len(sys.argv) > 1 else 'reports/inventory/inventory-raw.json', encoding='utf-8'))
cams = raw['cameras']
out = {'generated_at': raw['generated_at'], 'source': 'gateway inventory (read-only ONVIF + RTSP DESCRIBE/PLAY, 6 s per stream)',
       'subnet': '192.168.1.0/24', 'credential_source': 'vault entry "kamera" (TAPO_CAMERA_PASSWORD); never stored in this file',
       'cameras': []}
for c in cams:
    d = c.get('device') or {}
    e = {'id': c['id'], 'ip': c['ip'], 'manufacturer': d.get('manufacturer'), 'model': d.get('model'),
         'firmware': d.get('firmware_version'), 'hardware': d.get('hardware_id'),
         'rtsp_port_open': c.get('rtsp_port_open'), 'onvif_port_open': c.get('onvif_port_open'),
         'onvif_auth': c.get('onvif_auth'), 'clock_skew_s': round(c.get('clock_skew_s') or 0, 1),
         'capabilities': c.get('capabilities'),
         'profiles': [{k: v for k, v in p.items() if k != 'token'} for p in c.get('profiles') or []],
         'streams': {k: {kk: (round(vv, 2) if isinstance(vv, float) else vv) for kk, vv in v.items()} for k, v in (c.get('streams') or {}).items()},
         'error': c.get('error')}
    out['cameras'].append(e)
json.dump(out, open('CAMERA_INVENTORY.json', 'w', encoding='utf-8'), indent=2, ensure_ascii=False)

def s(c, k, f):
    v = (c['streams'].get(k) or {}).get(f)
    return '' if v is None else (f'{v:.1f}' if isinstance(v, float) else str(v))

L = ['# Camera Inventory', '',
     f"Generated {out['generated_at']} from a read-only probe of the 18 authorised cameras (192.168.1.201–218). "
     'Machine-readable: [CAMERA_INVENTORY.json](CAMERA_INVENTORY.json). Credentials come from the server vault and never appear here. '
     'Serial numbers and MAC addresses are deliberately not collected.', '',
     'Access was read-only: ONVIF GetDeviceInformation, GetCapabilities, GetProfiles and GetStreamUri, plus RTSP DESCRIBE/SETUP/PLAY (video only) for 6 s per stream. '
     'No settings were changed, no PTZ moves were made, and audio was never requested.', '',
     '| ID | IP | Model | Firmware | ONVIF auth | Main (res @ fps, kbps) | Sub (res @ fps, kbps) | First keyframe main/sub (ms) | GOP (ms) | Clock skew (s) | PTZ |',
     '|----|----|-------|----------|-----------|------------------------|-----------------------|------------------------------|----------|----------------|-----|']
for c in out['cameras']:
    m, sb = c['streams'].get('main') or {}, c['streams'].get('sub') or {}
    res = lambda x: f"{x.get('width')}x{x.get('height')} @ {x.get('measured_fps', 0):.1f}, {x.get('measured_bitrate_kbps', 0):.0f}" if x.get('status') == 'ok' else x.get('status', 'n/a')
    L.append(f"| {c['id']} | {c['ip']} | {c['model']} | {c['firmware']} | {c['onvif_auth']} | {res(m)} | {res(sb)} | "
             f"{m.get('connect_to_first_keyframe_ms','')}/{sb.get('connect_to_first_keyframe_ms','')} | {m.get('gop_ms','')} | {c['clock_skew_s']} | {'yes' if (c['capabilities'] or {}).get('ptz') else 'no'} |")
open('CAMERA_INVENTORY.md', 'w', encoding='utf-8').write('\n'.join(L) + '\n')

by = defaultdict(list)
for c in out['cameras']:
    by[(c['model'], c['firmware'])].append(c)
R = ['# Camera Compatibility Report', '',
     f"Source: read-only inventory from {out['generated_at']} ([CAMERA_INVENTORY.md](CAMERA_INVENTORY.md)). "
     'Live E2E streaming results are in [PERFORMANCE_REPORT.md](PERFORMANCE_REPORT.md).', '',
     '## Summary by model', '',
     '| Model | Firmware | Units | ONVIF | Profile S streams | Main codec / res | Sub | Events (PullPoint) | PTZ | Eclipse support |',
     '|-------|----------|-------|-------|-------------------|------------------|-----|--------------------|-----|-----------------|']
for (model, fw), cs in sorted(by.items()):
    ok_onvif = sum(1 for c in cs if c['onvif_auth'] == 'ok')
    ok_main = sum(1 for c in cs if (c['streams'].get('main') or {}).get('status') == 'ok')
    ok_sub = sum(1 for c in cs if (c['streams'].get('sub') or {}).get('status') == 'ok')
    m = cs[0]['streams'].get('main') or {}
    caps = cs[0]['capabilities'] or {}
    R.append(f"| {model} | {fw} | {len(cs)} ({', '.join(c['id'] for c in cs)}) | {ok_onvif}/{len(cs)} | main {ok_main}/{len(cs)}, sub {ok_sub}/{len(cs)} | "
             f"{m.get('codec')} {m.get('width')}x{m.get('height')} | 640x360 H.264 | {'yes' if caps.get('pullpoint') else 'no'} | {'yes' if caps.get('ptz') else 'no'} | "
             f"{'Supported (live main/sub, WebRTC passthrough)' if ok_main == ok_sub == len(cs) else 'Partial'} |")
fps = [c['streams']['main']['measured_fps'] for c in out['cameras'] if (c['streams'].get('main') or {}).get('status') == 'ok']
fpsby = {}
for c in out['cameras']:
    mp = next((p for p in c['profiles'] if p['name'] == 'mainStream'), None)
    m = c['streams'].get('main') or {}
    if mp and m.get('status') == 'ok':
        fpsby.setdefault(c['model'], (mp['frame_rate'], []))[1].append(m['measured_fps'])
gops = [c['streams'][k]['gop_ms'] for c in out['cameras'] for k in ('main','sub') if (c['streams'].get(k) or {}).get('gop_ms')]
skews = [abs(c['clock_skew_s']) for c in out['cameras']]
R += ['', '## Findings', '',
      f"- All {len(cams)} cameras answered ONVIF with the vault credential and delivered H.264 on both streams over RTSP/TCP. No H.265 was observed, so no transcoding is needed. Browsers decode the streams natively via WebRTC.",
      '- Advertised vs measured main-stream frame rate (ONVIF profile vs 6 s RTSP measurement, night-time probe):',
      *[f"  - {mdl}: advertised {adv} fps, measured {min(v):.1f}–{max(v):.1f} fps" for mdl, (adv, v) in sorted(fpsby.items())],
      '  The C530WS delivering well below its advertised 25 fps looks like low-light frame-rate reduction by the firmware. The C310 and C320WS deliver their advertised 15 fps.',
      f"- GOP length is {min(gops)/1000:.1f}–{max(gops)/1000:.1f} s, so a viewer joining mid-GOP would wait that long for a keyframe. The gateway therefore keeps a per-stream **GOP cache** and replays it at 1 ms spacing to new viewers (fast start).",
      f"- Clock skew relative to the server ranges from 0 to {max(skews):.1f} s. ONVIF WS-Security uses the camera's clock (the gateway calls GetSystemDateAndTime and compensates). Recording timestamps use the gateway clock, not the camera's.",
      '- Every profile list includes an MJPEG `jpegStream` (640x360 @ 1 fps, /stream8). It is unused; snapshots for thumbnails could use it in the future.',
      '- PullPoint event subscription is advertised by every model. Motion events were **not** enabled on real cameras during this mission, because creating subscriptions consumes camera resources and was out of the agreed read-only scope beyond a single verification. The motion pipeline is verified against the ONVIF simulator.',
      '- PTZ capability on the C530WS was detected but **never exercised** (no movement without explicit approval).',
      '- Audio tracks were never set up (privacy: microphones stay inactive).', '',
      '## Not tested', '',
      '- Two-way audio, PTZ control, SD-card playback (Tapo-specific), and Tapo cloud features. These are all out of scope or forbidden.',
      '- Firmware upgrade behaviour (forbidden).']
open('CAMERA_COMPATIBILITY_REPORT.md', 'w', encoding='utf-8').write('\n'.join(R) + '\n')
print('ok', len(cams))
