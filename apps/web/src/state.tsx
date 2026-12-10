import { createContext, useCallback, useContext, useEffect, useState, type ReactNode } from "react";
import { ApiError, cloud, syncClock, type CloudGateway, type Me } from "./lib/api";
import { listPins, loadOrCreateDevice, resetDevice, type DeviceIdentity, type Pin } from "./lib/keystore";
import { disposeAllControl } from "./lib/session";
import { getSettings, subscribeSettings, updateSettings, type Settings } from "./lib/settings";

// ---- tiny router (History API; the cloud serves index.html for unknown paths) ----
export function useRoute(): [string, (p: string) => void] {
  const [path, setPath] = useState(location.pathname);
  useEffect(() => {
    const on = () => setPath(location.pathname);
    addEventListener("popstate", on);
    return () => removeEventListener("popstate", on);
  }, []);
  const nav = useCallback((p: string) => {
    if (p !== location.pathname) history.pushState(null, "", p);
    setPath(p);
    window.scrollTo(0, 0);
  }, []);
  return [path, nav];
}

export function useSettings(): Settings {
  const [s, set] = useState(getSettings());
  useEffect(() => subscribeSettings(set), []);
  return s;
}

// ---- app state ----
interface AppState {
  me: Me | null;
  device: DeviceIdentity | null;
  deviceError: string;
  pins: Pin[];
  gateways: CloudGateway[];
  gateway: string; // selected gateway id
  pin: Pin | undefined;
  selectGateway: (id: string) => void;
  refresh: () => Promise<void>;
  refreshPins: () => Promise<void>;
  logout: () => Promise<void>;
  resetDeviceKey: () => Promise<void>;
  nav: (p: string) => void;
  path: string;
}

const Ctx = createContext<AppState | null>(null);
export const useApp = () => useContext(Ctx)!;

export type AuthPhase = "loading" | "setup" | "login" | "ready";

export function AppProvider({ children, onPhase, nav, path }: { children: ReactNode; onPhase: (p: AuthPhase) => void; nav: (p: string) => void; path: string }) {
  const [me, setMe] = useState<Me | null>(null);
  const [device, setDevice] = useState<DeviceIdentity | null>(null);
  const [deviceError, setDeviceError] = useState("");
  const [pins, setPins] = useState<Pin[]>([]);
  const [gateways, setGateways] = useState<CloudGateway[]>([]);
  const settings = useSettings();

  const refreshPins = useCallback(async () => setPins(await listPins()), []);

  const refresh = useCallback(async () => {
    await syncClock();
    try {
      const st = await cloud.setupStatus();
      if (st.needs_setup) return onPhase("setup");
    } catch {
      /* fall through to /me */
    }
    let m: Me;
    try {
      m = await cloud.me();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) return onPhase("login");
      throw e;
    }
    setMe(m);
    const dev = await loadOrCreateDevice();
    setDevice(dev);
    // Register this browser's public key with the account (idempotent for the same user).
    try {
      await cloud.registerDevice(dev.spkiB64, browserName());
      setDeviceError("");
    } catch (e) {
      setDeviceError((e as Error).message);
    }
    setPins(await listPins());
    setGateways(await cloud.gateways().catch(() => []));
    onPhase("ready");
  }, [onPhase]);

  useEffect(() => {
    refresh().catch(() => onPhase("login"));
  }, [refresh, onPhase]);

  const paired = pins.map((p) => p.gatewayId);
  const gateway = paired.includes(settings.gateway) ? settings.gateway : (paired[0] ?? "");

  const value: AppState = {
    me,
    device,
    deviceError,
    pins,
    gateways,
    gateway,
    pin: pins.find((p) => p.gatewayId === gateway),
    selectGateway: (id) => updateSettings({ gateway: id }),
    refresh,
    refreshPins,
    async logout() {
      disposeAllControl();
      await cloud.logout().catch(() => undefined);
      setMe(null);
      onPhase("login");
    },
    async resetDeviceKey() {
      disposeAllControl();
      await resetDevice();
      await refresh();
    },
    nav,
    path,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function browserName(): string {
  const ua = navigator.userAgent;
  const b = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox" : /Safari\//.test(ua) ? "Safari" : "Browser";
  const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
  return `${b}${os ? " on " + os : ""}`;
}
