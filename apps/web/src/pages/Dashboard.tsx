import { Activity, Camera, CircleAlert, Server } from "lucide-react";
import { Badge, Card, ErrorBox, PageHeader, Stat, fmtAgo, fmtTime, short, useAsync } from "../components/ui";
import { rpc } from "../lib/gateway";
import { useApp } from "../state";
import { NeedPairing } from "./common";

export function DashboardPage() {
  const { gateway, gateways, pins, nav } = useApp();
  const info = useAsync(() => (gateway ? rpc.info(gateway) : Promise.resolve(null)), [gateway], 30000);
  const cams = useAsync(() => (gateway ? rpc.cameras(gateway) : Promise.resolve([])), [gateway], 30000);
  const events = useAsync(() => (gateway ? rpc.events(gateway, { limit: 200 }) : Promise.resolve([])), [gateway], 30000);
  const list = cams.data ?? [];
  const online = list.filter((c) => c.health?.online).length;
  const recording = list.filter((c) => c.health?.recording).length;
  const motion = (events.data ?? []).filter((e) => e.kind.startsWith("motion")).slice(0, 8); // gateway returns newest first
  const cg = gateways.find((g) => g.id === gateway);

  return (
    <div className="space-y-4">
      <PageHeader title="Dashboard" />
      {!gateway && <NeedPairing />}
      {gateway && (
        <>
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <Stat label="Cameras online" value={cams.data ? `${online}/${list.length}` : "…"} sub={list.length - online > 0 ? `${list.length - online} offline` : "all healthy"} />
            <Stat label="Recording" value={cams.data ? recording : "…"} sub="encrypted at rest (age, hybrid PQ)" />
            <Stat label="Gateway" value={info.data ? (info.data.cloud_connected ? "Online" : "Degraded") : cg?.online ? "Online" : "…"} sub={info.data ? `v${info.data.version} · up ${Math.round(info.data.uptime_s / 60)} min` : ""} />
            <Stat label="My role" value={info.data?.me.role ?? "…"} sub={info.data ? short(info.data.me.id, 14) : ""} />
          </div>
          <ErrorBox error={info.error || cams.error} />
          <div className="grid gap-4 lg:grid-cols-2">
            <Card
              title={
                <span className="inline-flex items-center gap-2">
                  <Camera className="size-4" /> Camera health
                </span>
              }
            >
              <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800">
                {list.map((c) => (
                  <li key={c.id} className="flex items-center justify-between gap-2 py-1.5">
                    <button className="truncate text-left hover:underline" onClick={() => nav("/cameras")}>
                      {c.name || c.id}
                    </button>
                    <span className="flex shrink-0 gap-1">
                      {c.synthetic && <Badge tone="info">synthetic</Badge>}
                      {c.health?.recording && <Badge tone="info">rec</Badge>}
                      <Badge tone={c.health?.online ? "ok" : "bad"}>{c.health?.online ? "online" : "offline"}</Badge>
                    </span>
                  </li>
                ))}
              </ul>
            </Card>
            <div className="space-y-4">
              <Card
                title={
                  <span className="inline-flex items-center gap-2">
                    <Activity className="size-4" /> Recent motion
                  </span>
                }
              >
                {motion.length === 0 ? (
                  <p className="text-sm text-slate-500">No motion events.</p>
                ) : (
                  <ul className="space-y-1 text-sm">
                    {motion.map((e, i) => (
                      <li key={i} className="flex justify-between gap-2">
                        <span>
                          {e.camera} <span className="text-slate-500">{e.kind.replace("_", " ")}</span>
                        </span>
                        <span className="text-slate-500">{fmtAgo(e.time)}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </Card>
              <Card
                title={
                  <span className="inline-flex items-center gap-2">
                    <Server className="size-4" /> Gateways
                  </span>
                }
              >
                <ul className="space-y-1 text-sm">
                  {gateways.map((g) => (
                    <li key={g.id} className="flex items-center justify-between gap-2">
                      <span className="truncate font-mono text-xs" title={g.id}>
                        {g.name || short(g.id, 16)}
                      </span>
                      <span className="flex gap-1">
                        {pins.some((p) => p.gatewayId === g.id) ? <Badge tone="info">paired</Badge> : <Badge>not paired</Badge>}
                        <Badge tone={g.online ? "ok" : "bad"}>{g.online ? "online" : `seen ${fmtAgo(g.last_seen)}`}</Badge>
                      </span>
                    </li>
                  ))}
                  {gateways.length === 0 && (
                    <li className="flex items-center gap-2 text-slate-500">
                      <CircleAlert className="size-4" /> No gateway enrolled in this account.
                    </li>
                  )}
                </ul>
                {info.data && <p className="mt-2 text-xs text-slate-500">Gateway clock: {fmtTime(info.data.time)}</p>}
              </Card>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
