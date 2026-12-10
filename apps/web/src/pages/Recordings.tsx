import { useEffect, useMemo, useState } from "react";
import { Lock, X } from "lucide-react";
import { VideoTile } from "../components/VideoTile";
import { Badge, Button, Card, ErrorBox, PageHeader, Spinner, fmtBytes, fmtTime, useAsync } from "../components/ui";
import { rpc, type Segment } from "../lib/gateway";
import { useApp } from "../state";
import { DAY_MS as DAY, timelineBlocks } from "../lib/timeline";
import { NeedPairing } from "./common";

export function RecordingsPage() {
  const { gateway } = useApp();
  const cams = useAsync(() => (gateway ? rpc.cameras(gateway) : Promise.resolve([])), [gateway]);
  const recCams = useMemo(() => (cams.data ?? []).filter((c) => c.record), [cams.data]);
  const [camera, setCamera] = useState("");
  useEffect(() => {
    if (!camera && recCams.length) setCamera(recCams[0].id);
  }, [recCams, camera]);
  const segs = useAsync(() => (gateway && camera ? rpc.recordings(gateway, camera) : Promise.resolve([])), [gateway, camera], 30000);
  const [playing, setPlaying] = useState<Segment | null>(null);
  const [end, setEnd] = useState(Date.now());
  const [span, setSpan] = useState(DAY);
  useEffect(() => setEnd(Date.now()), [segs.data]);
  if (!gateway) return <NeedPairing />;
  const blocks = timelineBlocks(segs.data ?? [], end, span) as { seg: Segment; left: number; width: number }[];
  const hours = Array.from({ length: 9 }, (_, i) => new Date(end - span + (i * span) / 8));

  return (
    <div className="space-y-4">
      <PageHeader title="Recordings">
        <label className="flex items-center gap-2 text-sm">
          Camera
          <select value={camera} onChange={(e) => setCamera(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 dark:border-slate-700 dark:bg-slate-900">
            {recCams.map((c) => (
              <option key={c.id} value={c.id}>
                {c.name || c.id}
              </option>
            ))}
          </select>
        </label>
      </PageHeader>
      <p className="flex items-center gap-2 text-sm text-slate-600 dark:text-slate-400">
        <Lock className="size-4" /> Segments are encrypted on the gateway (age, ML-KEM-768 + X25519) and played back over the same end-to-end channel as live video.
      </p>
      <ErrorBox error={cams.error || segs.error} />
      {cams.data && recCams.length === 0 && <p className="text-sm text-slate-500">No camera has recording enabled on this gateway.</p>}
      {camera && (
        <Card
          title={`Last ${span === DAY ? "24 hours" : span === 6 * 3600e3 ? "6 hours" : "hour"}`}
          actions={
            <div role="group" aria-label="Timeline zoom" className="flex gap-1">
              {[
                [3600e3, "1 h"],
                [6 * 3600e3, "6 h"],
                [DAY, "24 h"],
              ].map(([v, l]) => (
                <Button key={l} variant={span === v ? "primary" : "ghost"} aria-pressed={span === v} onClick={() => setSpan(v as number)}>
                  {l}
                </Button>
              ))}
            </div>
          }
        >
          <div className="relative h-10 rounded-md bg-slate-200 dark:bg-slate-800" data-testid="timeline" role="list" aria-label="Recorded segments timeline">
            {blocks.map((b) => (
              <button
                key={b.seg.id}
                role="listitem"
                title={`${fmtTime(b.seg.start)} – ${fmtTime(b.seg.end)}`}
                aria-label={`Play segment from ${fmtTime(b.seg.start)}`}
                onClick={() => setPlaying(b.seg)}
                className="absolute inset-y-1 rounded-sm bg-sky-500 hover:bg-sky-400 focus:bg-amber-400"
                style={{ left: `${b.left}%`, width: `${b.width}%` }}
              />
            ))}
          </div>
          <div className="mt-1 flex justify-between text-[10px] text-slate-500">
            {hours.map((h, i) => (
              <span key={i}>{h.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}</span>
            ))}
          </div>
        </Card>
      )}
      {playing && (
        <Card
          title={`Playback · ${playing.camera} · ${fmtTime(playing.start)}`}
          actions={
            <Button variant="ghost" onClick={() => setPlaying(null)} aria-label="Close playback">
              <X className="size-4" />
            </Button>
          }
        >
          <VideoTile key={playing.id} gateway={gateway} camera={playing.camera} stream="main" mode="playback" rec={playing.id} className="aspect-video max-h-[70vh]" />
        </Card>
      )}
      {segs.loading && !segs.data && <Spinner />}
      {segs.data && (
        <Card title={`Segments (${segs.data.length})`}>
          <div className="max-h-96 overflow-y-auto">
            <table className="w-full text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  <th className="py-1">Start</th>
                  <th>Duration</th>
                  <th>Size</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {segs.data.map((s) => (
                  <tr key={s.id} className="border-t border-slate-200 dark:border-slate-800">
                    <td className="py-1">{fmtTime(s.start)}</td>
                    <td>{Math.max(0, Math.round((new Date(s.end).getTime() - new Date(s.start).getTime()) / 1000))} s</td>
                    <td>{fmtBytes(s.bytes)}</td>
                    <td className="text-right">
                      {playing?.id === s.id ? (
                        <Badge tone="info">playing</Badge>
                      ) : (
                        <Button variant="ghost" onClick={() => setPlaying(s)}>
                          Play
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  );
}
