import { Link2 } from "lucide-react";
import { Button, Card } from "../components/ui";
import { useApp } from "../state";

export function NeedPairing() {
  const { nav } = useApp();
  return (
    <Card title="No paired gateway">
      <p className="mb-3 text-sm text-slate-600 dark:text-slate-400">
        This browser has not been paired with a gateway yet. Pairing pins the gateway's public key so that the cloud can never impersonate it.
      </p>
      <Button variant="primary" onClick={() => nav("/pair")}>
        <Link2 className="size-4" /> Pair a gateway
      </Button>
    </Card>
  );
}

export function AdminOnly() {
  return <p className="text-sm text-slate-500">Requires the admin role on this gateway.</p>;
}
