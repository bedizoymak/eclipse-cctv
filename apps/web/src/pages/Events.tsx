import { useState } from "react";
import { Badge, Card, ErrorBox, PageHeader, Spinner, fmtTime, useAsync } from "../components/ui";
import { rpc } from "../lib/gateway";
import { useApp } from "../state";
import { NeedPairing } from "./common";

export function EventsPage() {
  const { gateway } = useApp();
  const [camera, setCamera] = useState("");
  const cams = useAsync(() => (gateway ? rpc.cameras(gateway) : Promise.resolve([])), [gateway]);
  const ev = useAsync(() => (gateway ? rpc.events(gateway, { camera: camera || undefined, limit: 500 }) : Promise.resolve([])), [gateway, camera], 15000);
  if (!gateway) return <NeedPairing />;
  const motion = (ev.data ?? []).filter((e) => e.kind.startsWith("motion")); // newest first
  return (
    <div className="space-y-4">
      <PageHeader title="Motion events">
        <label className="flex items-center gap-2 text-sm">
          Camera
          <select value={camera} onChange={(e) => setCamera(e.target.value)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 dark:border-slate-700 dark:bg-slate-900">
            <option value="">All cameras</option>
            {(cams.data ?? []).map((c) => (
              <option key={c.id} value={c.id}>
                {c.name || c.id}
              </option>
            ))}
          </select>
        </label>
      </PageHeader>
      <p className="text-sm text-slate-600 dark:text-slate-400">
        Motion is reported by the cameras over ONVIF PullPoint and delivered to this device end to end; the cloud never sees which camera saw motion.
      </p>
      <ErrorBox error={ev.error} />
      {ev.loading && !ev.data && <Spinner />}
      <Card title={`History (${motion.length})`}>
        {motion.length === 0 ? (
          <p className="text-sm text-slate-500">No motion events.</p>
        ) : (
          <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800" data-testid="motion-list">
            {motion.map((e, i) => (
              <li key={i} className="flex items-center justify-between gap-2 py-1.5">
                <span className="flex items-center gap-2">
                  <Badge tone={e.kind === "motion_start" ? "warn" : "neutral"}>{e.kind === "motion_start" ? "start" : "end"}</Badge>
                  {e.camera}
                </span>
                <span className="text-slate-500">{fmtTime(e.time)}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
