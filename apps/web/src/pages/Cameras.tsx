import { Info } from "lucide-react";
import { Badge, Card, ErrorBox, PageHeader, Spinner, useAsync, fmtAgo } from "../components/ui";
import { rpc } from "../lib/gateway";
import { useApp } from "../state";
import { NeedPairing } from "./common";

export function CamerasPage() {
  const { gateway } = useApp();
  const cams = useAsync(() => (gateway ? rpc.cameras(gateway) : Promise.resolve([])), [gateway], 15000);
  if (!gateway) return <NeedPairing />;
  const list = cams.data ?? [];
  const groups = [...new Set(list.map((c) => c.group || "Ungrouped"))];
  return (
    <div className="space-y-4">
      <PageHeader title="Cameras" />
      <Card
        title={
          <span className="inline-flex items-center gap-2">
            <Info className="size-4" /> Gateway-discovered cameras
          </span>
        }
      >
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Cameras are discovered and configured on the gateway itself (ONVIF/RTSP, LAN only). Adding cameras or changing which cameras a device may
          view is deliberately <strong>not</strong> possible from the web app: a compromised cloud-served page must not be able to grant access
          (security design F-01). Use the gateway CLI (<code className="font-mono">gateway inventory</code>, <code className="font-mono">gateway devices cameras</code>) on the gateway host.
          Camera credentials never leave the gateway.
        </p>
      </Card>
      <ErrorBox error={cams.error} />
      {cams.loading && !cams.data && <Spinner />}
      {groups.map((g) => (
        <Card key={g} title={g}>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-sm">
              <thead className="text-xs uppercase text-slate-500">
                <tr>
                  <th className="py-2 pr-3">Camera</th>
                  <th className="pr-3">Model</th>
                  <th className="pr-3">Status</th>
                  <th className="pr-3">Main</th>
                  <th className="pr-3">Sub</th>
                  <th className="pr-3">Recording</th>
                  <th className="pr-3">Motion</th>
                  <th>Last change</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {list
                  .filter((c) => (c.group || "Ungrouped") === g)
                  .map((c) => {
                    const st = (k: string) => {
                      const s = c.streams?.[k];
                      if (!s) return <span className="text-slate-500">idle</span>;
                      return (
                        <span className="font-mono text-xs">
                          {s.width ? `${s.width}×${s.height}` : s.state} {s.fps ? `${s.fps.toFixed(0)}fps` : ""} {s.bitrate_kbps ? `${s.bitrate_kbps.toFixed(0)}kb/s` : ""}
                        </span>
                      );
                    };
                    return (
                      <tr key={c.id}>
                        <td className="py-2 pr-3">
                          <div className="font-medium">{c.name || c.id}</div>
                          <div className="font-mono text-xs text-slate-500">{c.id}</div>
                        </td>
                        <td className="pr-3">
                          {[c.vendor, c.model].filter(Boolean).join(" ") || "—"} {c.synthetic && <Badge tone="info">synthetic</Badge>}
                        </td>
                        <td className="pr-3">
                          <Badge tone={c.health?.online ? "ok" : "bad"}>{c.health?.online ? "online" : "offline"}</Badge>
                          {c.health && c.health.online && <span className="ml-1 text-xs text-slate-500">{c.health.tcp_latency_ms} ms</span>}
                        </td>
                        <td className="pr-3">{st("main")}</td>
                        <td className="pr-3">{st("sub")}</td>
                        <td className="pr-3">{c.record ? <Badge tone={c.health?.recording ? "ok" : "warn"}>{c.health?.recording ? "active" : "configured"}</Badge> : "off"}</td>
                        <td className="pr-3">{c.motion_events ? (c.health?.motion_subscription ? <Badge tone="ok">{c.health.motion_subscription}</Badge> : <Badge>on</Badge>) : "off"}</td>
                        <td className="text-xs text-slate-500">{fmtAgo(c.health?.since)}</td>
                      </tr>
                    );
                  })}
              </tbody>
            </table>
          </div>
        </Card>
      ))}
    </div>
  );
}
