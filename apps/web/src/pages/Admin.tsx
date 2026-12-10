import { useState } from "react";
import { CheckCircle2, ShieldCheck, ShieldX, Trash2 } from "lucide-react";
import { Badge, Button, Card, ErrorBox, PageHeader, Spinner, Stat, fmtAgo, fmtTime, short, useAsync } from "../components/ui";
import { cloud } from "../lib/api";
import { rpc } from "../lib/gateway";
import { useApp } from "../state";
import { AdminOnly, NeedPairing } from "./common";

export function GatewayPage() {
  const { gateway, pin } = useApp();
  const admin = pin?.role === "admin";
  const info = useAsync(() => (gateway ? rpc.info(gateway) : Promise.resolve(null)), [gateway], 10000);
  const stats = useAsync(() => (gateway && admin ? rpc.stats(gateway) : Promise.resolve(null)), [gateway, admin], 5000);
  const sessions = useAsync(() => (gateway && admin ? rpc.sessions(gateway) : Promise.resolve([])), [gateway, admin], 5000);
  if (!gateway) return <NeedPairing />;
  const sources = stats.data?.sources ?? [];
  return (
    <div className="space-y-4">
      <PageHeader title="Gateway status" />
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label="Cloud link" value={info.data ? (info.data.cloud_connected ? "Connected" : "Down") : "…"} sub="outbound only, no inbound ports" />
        <Stat label="Version" value={info.data?.version ?? "…"} sub={info.data ? `up ${Math.round(info.data.uptime_s / 60)} min` : ""} />
        <Stat label="Active sessions" value={stats.data?.sessions ?? (admin ? "…" : "—")} />
        <Stat label="Upstream streams" value={admin ? sources.length : "—"} sub="shared RTSP pulls, released when idle" />
      </div>
      <Card title="Identity">
        <dl className="grid gap-1 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="text-slate-500">Gateway ID</dt>
          <dd className="break-all font-mono text-xs">{gateway}</dd>
          <dt className="text-slate-500">Pinned key</dt>
          <dd className="break-all font-mono text-xs">{pin ? short(pin.spki, 48) : "—"}</dd>
          <dt className="text-slate-500">Paired</dt>
          <dd>{fmtTime(pin?.pairedAt)}</dd>
          <dt className="text-slate-500">My role</dt>
          <dd>{pin?.role}</dd>
        </dl>
      </Card>
      <ErrorBox error={info.error || stats.error} />
      {!admin ? (
        <AdminOnly />
      ) : (
        <>
          <Card title="Upstream camera streams">
            {stats.loading && !stats.data && <Spinner />}
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-sm">
                <thead className="text-xs uppercase text-slate-500">
                  <tr>
                    <th className="py-1">Camera/stream</th>
                    <th>State</th>
                    <th>Resolution</th>
                    <th>FPS</th>
                    <th>kb/s</th>
                    <th>Viewers</th>
                    <th>Dropped</th>
                    <th>Reconnects</th>
                  </tr>
                </thead>
                <tbody>
                  {sources.map((s) => (
                    <tr key={s.camera + s.stream} className="border-t border-slate-200 dark:border-slate-800">
                      <td className="py-1">
                        {s.camera}/{s.stream}
                      </td>
                      <td>
                        <Badge tone={s.state === "streaming" ? "ok" : s.state === "auth_failed" ? "bad" : "warn"}>{s.state}</Badge>
                      </td>
                      <td>{s.width ? `${s.width}×${s.height}` : "—"}</td>
                      <td>{s.fps.toFixed(1)}</td>
                      <td>{s.bitrate_kbps.toFixed(0)}</td>
                      <td>{s.subscribers}</td>
                      <td>{s.dropped_frames}</td>
                      <td>{s.reconnects}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
          <Card title="Sessions">
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-sm">
                <thead className="text-xs uppercase text-slate-500">
                  <tr>
                    <th className="py-1">Session</th>
                    <th>Device</th>
                    <th>Mode</th>
                    <th>Camera</th>
                    <th>State</th>
                    <th>Frames</th>
                    <th>First frame</th>
                  </tr>
                </thead>
                <tbody>
                  {(sessions.data ?? []).map((s) => (
                    <tr key={s.id} className="border-t border-slate-200 dark:border-slate-800">
                      <td className="py-1 font-mono text-xs">{s.id}</td>
                      <td className="font-mono text-xs" title={s.device}>
                        {short(s.device, 14)}
                      </td>
                      <td>{s.mode}</td>
                      <td>{s.camera ? `${s.camera}/${s.stream}` : "—"}</td>
                      <td>{s.state}</td>
                      <td>{s.frames}</td>
                      <td>{s.first_ms ? `${s.first_ms} ms` : "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </div>
  );
}

export function SecurityPage() {
  const { gateway, pin, me } = useApp();
  const admin = pin?.role === "admin";
  const owner = me?.user.role === "owner" && me.session_kind === "passkey";
  const gw = useAsync(() => (gateway && admin ? rpc.securityLog(gateway) : Promise.resolve([])), [gateway, admin], 15000);
  const audit = useAsync(() => (owner ? cloud.audit() : Promise.resolve(null)), [owner], 30000);
  return (
    <div className="space-y-4">
      <PageHeader title="Security log" />
      <Card title="Gateway security events (authoritative, delivered end to end)">
        {!gateway ? <NeedPairing /> : !admin ? <AdminOnly /> : null}
        <ErrorBox error={gw.error} />
        {admin && (
          <ul className="max-h-[28rem] divide-y divide-slate-200 overflow-y-auto text-sm dark:divide-slate-800" data-testid="gw-security">
            {(gw.data ?? []).map((e, i) => (
              <li key={i} className="grid gap-1 py-1.5 sm:grid-cols-[11rem_12rem_1fr]">
                <span className="text-slate-500">{fmtTime(e.time)}</span>
                <span className="font-medium">{e.action}</span>
                <span className="truncate font-mono text-xs text-slate-500" title={`${e.device ?? ""} ${e.detail ?? ""}`}>
                  {e.device ? short(e.device, 14) : ""} {e.detail}
                </span>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card
        title="Cloud audit log (hash-chained)"
        actions={audit.data && <Badge tone={audit.data.chain_ok ? "ok" : "bad"}>{audit.data.chain_ok ? `chain intact · ${audit.data.chain_length} entries` : `chain broken at #${audit.data.first_broken_id}`}</Badge>}
      >
        {!owner && <p className="text-sm text-slate-500">The cloud audit log is visible to the account owner only.</p>}
        <p className="mb-2 text-xs text-slate-500">The hash chain detects accidental or partial tampering; it cannot protect against a fully compromised cloud (see threat model).</p>
        <ErrorBox error={audit.error} />
        <ul className="max-h-[28rem] divide-y divide-slate-200 overflow-y-auto text-sm dark:divide-slate-800">
          {(audit.data?.entries ?? []).map((e) => (
            <li key={e.id} className="grid gap-1 py-1.5 sm:grid-cols-[11rem_14rem_1fr]">
              <span className="text-slate-500">{fmtTime(e.at)}</span>
              <span className="font-medium">{e.action}</span>
              <span className="truncate text-xs text-slate-500">
                {e.actor} {e.target && `→ ${short(e.target, 16)}`} {e.ip && `· ${e.ip}`}
              </span>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}

export function DevicesPage() {
  const { gateway, pin, device, me } = useApp();
  const admin = pin?.role === "admin";
  const cloudDevs = useAsync(() => cloud.devices(), []);
  const gwDevs = useAsync(() => (gateway && admin ? rpc.devices(gateway) : Promise.resolve([])), [gateway, admin]);
  const [receipts, setReceipts] = useState<Record<string, string>>({});
  const [err, setErr] = useState<unknown>(null);
  const [link, setLink] = useState<string>("");
  const [invite, setInvite] = useState<string>("");
  const [showRevoked, setShowRevoked] = useState(false);
  const revokedCount = (gwDevs.data ?? []).filter((d) => d.revoked && !receipts[d.id]).length;

  return (
    <div className="space-y-4">
      <PageHeader title="Devices">
        {me?.session_kind === "passkey" && (
          <Button
            onClick={async () => {
              setErr(null);
              try {
                const r = await cloud.createDeviceLink();
                setLink(r.code);
              } catch (e) {
                setErr(e);
              }
            }}
          >
            Link a phone / TV
          </Button>
        )}
        {me?.user.role === "owner" && me.session_kind === "passkey" && (
          <Button
            onClick={async () => {
              setErr(null);
              try {
                const r = await cloud.createInvite();
                setInvite(r.token);
              } catch (e) {
                setErr(e);
              }
            }}
          >
            Invite a user
          </Button>
        )}
      </PageHeader>
      <ErrorBox error={err} />
      {link && (
        <Card title="Device link code (valid 10 minutes, single use)">
          <code className="block break-all rounded bg-slate-100 p-2 font-mono text-sm dark:bg-slate-800">{link}</code>
          <p className="mt-2 text-xs text-slate-500">Enter this on the phone or TV app. The new device must still be paired with each gateway using a code shown on the gateway.</p>
        </Card>
      )}
      {invite && (
        <Card title="Invite token (valid 24 hours, single use)">
          <code className="block break-all rounded bg-slate-100 p-2 font-mono text-sm dark:bg-slate-800">{invite}</code>
        </Card>
      )}
      <Card title="This browser">
        <p className="break-all font-mono text-xs" data-testid="my-device-id">
          {device?.id}
        </p>
        <p className="mt-1 text-xs text-slate-500">Private key: non-extractable WebCrypto key stored in this browser only.</p>
      </Card>
      <Card title="Gateway access list (authoritative)">
        {!gateway ? (
          <NeedPairing />
        ) : !admin ? (
          <AdminOnly />
        ) : (
          <>
            <ErrorBox error={gwDevs.error} />
            {gwDevs.loading && !gwDevs.data && <Spinner />}
            <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800" data-testid="gw-devices">
              {(gwDevs.data ?? []).filter((d) => showRevoked || !d.revoked || receipts[d.id]).map((d) => (
                <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
                  <div className="min-w-0">
                    <div className="font-medium">
                      {d.name || "unnamed"} {d.id === device?.id && <Badge tone="info">this browser</Badge>}
                    </div>
                    <div className="truncate font-mono text-xs text-slate-500">{d.id}</div>
                    <div className="text-xs text-slate-500">
                      {d.role} · cameras: {d.cameras.join(", ")} · added {fmtAgo(d.added_at)} via {d.added_by}
                    </div>
                  </div>
                  <div className="flex items-center gap-2">
                    {d.revoked ? <Badge tone="bad">revoked</Badge> : d.suspended ? <Badge tone="warn">suspended by cloud</Badge> : <Badge tone="ok">active</Badge>}
                    {receipts[d.id] && (
                      <Badge tone="ok" title={receipts[d.id]}>
                        <CheckCircle2 className="size-3" /> confirmed by gateway
                      </Badge>
                    )}
                    {!d.revoked && d.id !== device?.id && (
                      <Button
                        variant="danger"
                        onClick={async () => {
                          if (!confirm(`Revoke ${d.name || d.id} on this gateway? This cannot be undone remotely.`)) return;
                          setErr(null);
                          try {
                            const r = await rpc.revoke(gateway, d.id);
                            setReceipts((x) => ({ ...x, [d.id]: `signed receipt, ACL version ${r.acl_version}, ${new Date(r.ts).toLocaleString()}` }));
                            gwDevs.reload();
                          } catch (e) {
                            setErr(e);
                          }
                        }}
                      >
                        <ShieldX className="size-4" /> Revoke
                      </Button>
                    )}
                  </div>
                </li>
              ))}
            </ul>
            {revokedCount > 0 && (
              <Button variant="ghost" className="mt-1" aria-expanded={showRevoked} onClick={() => setShowRevoked((v) => !v)}>
                {showRevoked ? "Hide" : "Show"} {revokedCount} revoked
              </Button>
            )}
            <p className="mt-2 text-xs text-slate-500">
              Revocation here is executed by the gateway and returns a receipt signed with the pinned gateway key. Granting access (pairing, camera
              allowlists) is only possible on the gateway host.
            </p>
          </>
        )}
      </Card>
      <Card title="Cloud-registered devices">
        <ErrorBox error={cloudDevs.error} />
        <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800" data-testid="cloud-devices">
          {(cloudDevs.data ?? []).map((d) => (
            <li key={d.id} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <div className="min-w-0">
                <div className="font-medium">
                  {d.name} <Badge>{d.kind}</Badge> {d.id === device?.id && <Badge tone="info">this browser</Badge>}
                </div>
                <div className="truncate font-mono text-xs text-slate-500">{d.id}</div>
                <div className="text-xs text-slate-500">
                  {d.owner} · added {fmtAgo(d.created_at)} · seen {fmtAgo(d.last_seen)}
                </div>
              </div>
              {d.revoked_at ? (
                <Badge tone="bad">revoked {fmtAgo(d.revoked_at)}</Badge>
              ) : (
                d.id !== device?.id && (
                  <Button
                    variant="ghost"
                    onClick={async () => {
                      if (!confirm(`Revoke ${d.name} in the cloud? Gateways are asked to suspend it (best effort).`)) return;
                      try {
                        await cloud.revokeDevice(d.id);
                        cloudDevs.reload();
                      } catch (e) {
                        setErr(e);
                      }
                    }}
                  >
                    <Trash2 className="size-4" /> Revoke
                  </Button>
                )
              )}
            </li>
          ))}
        </ul>
        <p className="mt-2 flex items-start gap-1 text-xs text-slate-500">
          <ShieldCheck className="mt-0.5 size-3 shrink-0" /> Cloud revocation blocks signaling and asks gateways to suspend the device, but is not
          confirmed by the gateway. Use the gateway access list above for a signed confirmation.
        </p>
      </Card>
    </div>
  );
}
