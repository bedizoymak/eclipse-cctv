import { useState } from "react";
import { KeyRound, ShieldCheck } from "lucide-react";
import { Button, ErrorBox, Input } from "../components/ui";
import { loginPasskey, passkeysSupported, registerPasskey } from "../lib/api";

function Shell({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <main className="flex min-h-full items-center justify-center p-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-6 shadow-lg dark:border-slate-800 dark:bg-slate-900">
        <div className="mb-6 flex items-center gap-3">
          <img src="/favicon.svg" alt="" className="size-10" />
          <div>
            <div className="text-lg font-semibold">Eclipse CCTV</div>
            <div className="text-sm text-slate-500 dark:text-slate-400">{title}</div>
          </div>
        </div>
        {!passkeysSupported() && <ErrorBox error="This browser does not support passkeys (WebAuthn)." />}
        {children}
      </div>
    </main>
  );
}

export function SetupPage({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [account, setAccount] = useState("Home");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  return (
    <Shell title="First-time setup">
      <p className="mb-4 text-sm text-slate-600 dark:text-slate-400">
        Enter the one-time setup token printed by the cloud server, then create the owner passkey. Eclipse has no passwords.
      </p>
      <form
        className="space-y-3"
        onSubmit={async (e) => {
          e.preventDefault();
          setBusy(true);
          setErr(null);
          try {
            await registerPasskey("setup", token, email, name || email, account);
            onDone();
          } catch (x) {
            setErr(x);
          } finally {
            setBusy(false);
          }
        }}
      >
        <Input label="Setup token" value={token} onChange={(e) => setToken(e.target.value)} required autoComplete="off" spellCheck={false} />
        <Input label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="username webauthn" />
        <Input label="Display name" value={name} onChange={(e) => setName(e.target.value)} />
        <Input label="Account name" value={account} onChange={(e) => setAccount(e.target.value)} />
        <ErrorBox error={err} />
        <Button type="submit" variant="primary" className="w-full" busy={busy}>
          <ShieldCheck className="size-4" /> Create owner passkey
        </Button>
      </form>
    </Shell>
  );
}

export function LoginPage({ onDone }: { onDone: () => void }) {
  const [mode, setMode] = useState<"login" | "invite">(location.hash.startsWith("#invite=") ? "invite" : "login");
  const [token, setToken] = useState(location.hash.startsWith("#invite=") ? decodeURIComponent(location.hash.slice(8)) : "");
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);

  if (mode === "invite") {
    return (
      <Shell title="Join with an invite">
        <form
          className="space-y-3"
          onSubmit={async (e) => {
            e.preventDefault();
            setBusy(true);
            setErr(null);
            try {
              await registerPasskey("invite", token, email, name || email);
              history.replaceState(null, "", "/");
              onDone();
            } catch (x) {
              setErr(x);
            } finally {
              setBusy(false);
            }
          }}
        >
          <Input label="Invite token" value={token} onChange={(e) => setToken(e.target.value)} required autoComplete="off" spellCheck={false} />
          <Input label="Email" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoComplete="username webauthn" />
          <Input label="Display name" value={name} onChange={(e) => setName(e.target.value)} />
          <ErrorBox error={err} />
          <Button type="submit" variant="primary" className="w-full" busy={busy}>
            <KeyRound className="size-4" /> Create passkey
          </Button>
          <Button type="button" variant="ghost" className="w-full" onClick={() => setMode("login")}>
            Back to sign in
          </Button>
        </form>
      </Shell>
    );
  }
  return (
    <Shell title="Sign in">
      <p className="mb-4 text-sm text-slate-600 dark:text-slate-400">Sign in with your passkey. User verification (biometrics or PIN) is required.</p>
      <ErrorBox error={err} />
      <div className="mt-3 space-y-2">
        <Button
          variant="primary"
          className="w-full"
          busy={busy}
          onClick={async () => {
            setBusy(true);
            setErr(null);
            try {
              await loginPasskey();
              onDone();
            } catch (x) {
              setErr(x);
            } finally {
              setBusy(false);
            }
          }}
        >
          <KeyRound className="size-4" /> Sign in with passkey
        </Button>
        <Button variant="ghost" className="w-full" onClick={() => setMode("invite")}>
          I have an invite
        </Button>
      </div>
    </Shell>
  );
}
