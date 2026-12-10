import { useCallback, useState } from "react";
import { Activity, Camera, Film, LayoutDashboard, Link2, LogOut, Menu, MonitorPlay, Server, Settings, Shield, Smartphone, X } from "lucide-react";
import { Spinner, cx, short } from "./components/ui";
import { AppProvider, useApp, useRoute, type AuthPhase } from "./state";
import { LoginPage, SetupPage } from "./pages/Auth";
import { DashboardPage } from "./pages/Dashboard";
import { LivePage } from "./pages/Live";
import { CamerasPage } from "./pages/Cameras";
import { RecordingsPage } from "./pages/Recordings";
import { EventsPage } from "./pages/Events";
import { DevicesPage, GatewayPage, SecurityPage } from "./pages/Admin";
import { PairPage } from "./pages/Pair";
import { SettingsPage } from "./pages/Settings";

const NAV = [
  { path: "/", label: "Dashboard", icon: LayoutDashboard, page: DashboardPage },
  { path: "/live", label: "Live", icon: MonitorPlay, page: LivePage },
  { path: "/cameras", label: "Cameras", icon: Camera, page: CamerasPage },
  { path: "/recordings", label: "Recordings", icon: Film, page: RecordingsPage },
  { path: "/events", label: "Motion", icon: Activity, page: EventsPage },
  { path: "/gateway", label: "Gateway", icon: Server, page: GatewayPage },
  { path: "/security", label: "Security log", icon: Shield, page: SecurityPage },
  { path: "/devices", label: "Devices", icon: Smartphone, page: DevicesPage },
  { path: "/pair", label: "Pair gateway", icon: Link2, page: PairPage },
  { path: "/settings", label: "Settings", icon: Settings, page: SettingsPage },
];

export function App() {
  const [phase, setPhase] = useState<AuthPhase>("loading");
  const [path, nav] = useRoute();
  const [key, setKey] = useState(0);
  const onPhase = useCallback((p: AuthPhase) => setPhase(p), []);
  const restart = () => {
    setPhase("loading");
    setKey((k) => k + 1);
  };
  return (
    <AppProvider key={key} onPhase={onPhase} nav={nav} path={path}>
      {phase === "loading" && (
        <div className="flex h-full items-center justify-center">
          <Spinner label="Starting" />
        </div>
      )}
      {phase === "setup" && <SetupPage onDone={restart} />}
      {phase === "login" && <LoginPage onDone={restart} />}
      {phase === "ready" && <Shell />}
    </AppProvider>
  );
}

function Shell() {
  const { path, nav, me, pins, gateway, selectGateway, logout, deviceError } = useApp();
  const [open, setOpen] = useState(false);
  const current = NAV.find((n) => n.path === path) ?? NAV[0];
  const Page = current.page;
  return (
    <div className="flex min-h-full">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-sky-600 focus:px-3 focus:py-2 focus:text-white">
        Skip to content
      </a>
      <aside
        className={cx(
          "fixed inset-y-0 left-0 z-40 w-60 shrink-0 border-r border-slate-200 bg-white p-3 transition-transform dark:border-slate-800 dark:bg-slate-900 lg:static lg:translate-x-0",
          open ? "translate-x-0" : "-translate-x-full",
        )}
        aria-label="Main navigation"
      >
        <div className="mb-4 flex items-center justify-between">
          <div className="flex items-center gap-2 font-semibold">
            <img src="/favicon.svg" alt="" className="size-7" /> Eclipse
          </div>
          <button className="rounded p-1 lg:hidden" onClick={() => setOpen(false)} aria-label="Close menu">
            <X className="size-5" />
          </button>
        </div>
        <nav className="space-y-0.5">
          {NAV.map((n) => (
            <a
              key={n.path}
              href={n.path}
              onClick={(e) => {
                e.preventDefault();
                nav(n.path);
                setOpen(false);
              }}
              aria-current={current.path === n.path ? "page" : undefined}
              className={cx(
                "flex items-center gap-2 rounded-lg px-3 py-2 text-sm",
                current.path === n.path ? "bg-sky-600 text-white" : "text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800",
              )}
            >
              <n.icon className="size-4" aria-hidden /> {n.label}
            </a>
          ))}
        </nav>
      </aside>
      {open && <div className="fixed inset-0 z-30 bg-black/40 lg:hidden" onClick={() => setOpen(false)} aria-hidden />}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-20 flex items-center gap-2 border-b border-slate-200 bg-white/90 px-3 py-2 backdrop-blur dark:border-slate-800 dark:bg-slate-950/90">
          <button className="rounded p-1.5 lg:hidden" onClick={() => setOpen(true)} aria-label="Open menu">
            <Menu className="size-5" />
          </button>
          {pins.length > 0 && (
            <label className="flex min-w-0 items-center gap-2 text-sm">
              <span className="hidden text-slate-500 sm:inline">Gateway</span>
              <select
                value={gateway}
                onChange={(e) => selectGateway(e.target.value)}
                className="min-w-0 max-w-[14rem] rounded-lg border border-slate-300 bg-white px-2 py-1 font-mono text-xs dark:border-slate-700 dark:bg-slate-900"
              >
                {pins.map((p) => (
                  <option key={p.gatewayId} value={p.gatewayId}>
                    {short(p.gatewayId, 18)}
                  </option>
                ))}
              </select>
            </label>
          )}
          <div className="ml-auto flex items-center gap-2 text-sm">
            <span className="hidden truncate text-slate-500 sm:inline">{me?.user.email}</span>
            <button onClick={logout} className="inline-flex items-center gap-1 rounded-lg px-2 py-1 hover:bg-slate-200 dark:hover:bg-slate-800" aria-label="Sign out">
              <LogOut className="size-4" /> <span className="hidden sm:inline">Sign out</span>
            </button>
          </div>
        </header>
        {deviceError && (
          <div className="border-b border-amber-300 bg-amber-50 px-4 py-2 text-sm text-amber-900 dark:border-amber-900 dark:bg-amber-950/50 dark:text-amber-200">
            This browser's device key is not active ({deviceError}). See Settings.
          </div>
        )}
        <main id="main" className="min-w-0 flex-1 p-3 sm:p-5">
          <Page />
        </main>
      </div>
    </div>
  );
}
