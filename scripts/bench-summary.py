"""Summarise probe benchmark JSON files (reports/bench/<label>/*.json) into a Markdown table.
Gateway CPU/RAM columns come from the bench.ps1 CSV summaries (latest row per run wins)."""
import csv, glob, json, os, sys, statistics as st

label = sys.argv[1] if len(sys.argv) > 1 else 'real'
d = f'reports/bench/{label}'
res = {}
for f in sorted(glob.glob(f'{d}/summary-*.csv')):
    for row in csv.DictReader(open(f, encoding='utf-8-sig')):
        res[row['run']] = row
rows = []
for f in glob.glob(f'{d}/*.json'):
    j = json.load(open(f, encoding='utf-8'))
    s = j.get('sessions') or []
    ok = [x for x in s if x.get('ok')]
    run = os.path.basename(f)[:-5]
    lat = [x['latency_p95_ms'] for x in ok if x.get('latency_samples')]
    avg = [x['latency_avg_ms'] for x in ok if x.get('latency_samples')]
    pk = sum(x.get('rtp_packets', 0) for x in ok); lost = sum(x.get('rtp_lost', 0) for x in ok)
    c = res.get(run, {})
    rows.append(dict(run=run, cams=j.get('requested'), stream=j.get('stream'), ok=f"{len(ok)}/{len(s)}",
        sig=round(st.mean(x['signal_ms'] for x in ok)) if ok else '', ff=round(st.mean(x['first_frame_ms'] for x in ok)) if ok else '',
        ffmax=max((x['first_frame_ms'] for x in ok), default=''), fps=round(st.mean(x['fps'] for x in ok), 2) if ok else '',
        fpsmin=min((x['fps'] for x in ok), default=''), kbps=round(sum(x['kbps'] for x in ok)), loss=f"{100*lost/pk:.3f}" if pk else '',
        lat=round(st.mean(avg), 2) if avg else '', p95=max(lat) if lat else '', pair=','.join(sorted({x.get('ice_pair', '') for x in ok})),
        cpu=c.get('gw_cpu_pct_of_host', '').replace(',', '.'), mem=c.get('gw_mem_mb_max', '').replace(',', '.'), host=c.get('host_cpu_avg', '').replace(',', '.'),
        errs=';'.join(sorted({x.get('error', '') for x in s if not x.get('ok')}))))
rows.sort(key=lambda r: (r['stream'] != 'sub', r['cams'] or 0, r['run']))
print('| Run | Cams | Stream | OK | Signal ms (avg) | First frame ms avg / max | FPS avg / min | Total kbps | RTP loss % | Latency avg ms | Latency P95 max ms | ICE pair | GW CPU % of host | GW RAM MB (max) | Host CPU % | Errors |')
print('|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|')
for r in rows:
    print(f"| {r['run']} | {r['cams']} | {r['stream']} | {r['ok']} | {r['sig']} | {r['ff']} / {r['ffmax']} | {r['fps']} / {r['fpsmin']} | {r['kbps']} | {r['loss']} | {r['lat']} | {r['p95']} | {r['pair']} | {r['cpu']} | {r['mem']} | {r['host']} | {r['errs']} |")
