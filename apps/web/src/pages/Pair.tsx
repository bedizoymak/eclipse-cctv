import { useState } from "react";
import { Link2, ShieldCheck } from "lucide-react";
import { Badge, Button, Card, ErrorBox, Input, PageHeader, fmtTime, short } from "../components/ui";
import { pairWithCode } from "../lib/gateway";
import { removePin } from "../lib/keystore";
import { disposeAllControl } from "../lib/session";
import { browserName, useApp } from "../state";

export function PairPage() {
  const { pins, refreshPins, selectGateway, nav } = useApp();
  const [code, setCode] = useState("");
  const [name, setName] = useState(browserName());
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const [ok, setOk] = useState("");
  return (
    <div className="space-y-4">
      <PageHeader title="Pair a gateway" />
      <Card>
        <p className="mb-3 text-sm text-slate-600 dark:text-slate-400">
          On the gateway host run <code className="font-mono">gateway pair</code> and enter the code below. The code contains the gateway's
          fingerprint: the browser checks that the key returned through the cloud matches it, so a malicious cloud cannot substitute its own key.
        </p>
        <form
          className="space-y-3"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setErr(null);
            setOk("");
            try {
              const pin = await pairWithCode(code, name);
              await refreshPins();
              selectGateway(pin.gatewayId);
              setOk(`Paired with ${pin.gatewayId} as ${pin.role}`);
              setCode("");
            } catch (x) {
              setErr(x);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Input label="Pairing code" placeholder="EC1.gw_….…" value={code} onChange={(e) => setCode(e.target.value)} required autoComplete="off" spellCheck={false} className="font-mono" />
          <Input label="Device name shown on the gateway" value={name} onChange={(e) => setName(e.target.value)} maxLength={64} />
          <ErrorBox error={err} />
          {ok && (
            <div role="status" className="flex items-center gap-2 text-sm text-emerald-600 dark:text-emerald-400">
              <ShieldCheck className="size-4" /> {ok}
              <Button variant="ghost" onClick={() => nav("/live")}>
                Open live view
              </Button>
            </div>
          )}
          <Button type="submit" variant="primary" busy={busy}>
            <Link2 className="size-4" /> Pair
          </Button>
        </form>
      </Card>
      <Card title="Paired gateways (pinned keys)">
        {pins.length === 0 && <p className="text-sm text-slate-500">None.</p>}
        <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800">
          {pins.map((p) => (
            <li key={p.gatewayId} className="flex flex-wrap items-center justify-between gap-2 py-2">
              <div className="min-w-0">
                <div className="truncate font-mono text-xs">{p.gatewayId}</div>
                <div className="text-xs text-slate-500">
                  key {short(p.spki, 20)} · paired {fmtTime(p.pairedAt)}
                </div>
              </div>
              <span className="flex items-center gap-2">
                <Badge tone="info">{p.role}</Badge>
                <Button
                  variant="ghost"
                  onClick={async () => {
                    if (!confirm("Forget this gateway's pinned key in this browser? You will need a new pairing code.")) return;
                    disposeAllControl();
                    await removePin(p.gatewayId);
                    await refreshPins();
                  }}
                >
                  Forget
                </Button>
              </span>
            </li>
          ))}
        </ul>
      </Card>
    </div>
  );
}
