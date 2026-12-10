// Local UI settings (localStorage). Contains no secrets.
export interface Settings {
  theme: "dark" | "light";
  relayOnly: boolean; // force TURN relay (hides local IP addresses from the gateway path; media stays E2E encrypted)
  layout: number;
  autoSubStream: boolean;
  gateway: string;
}

const KEY = "eclipse.settings.v1";
const defaults: Settings = { theme: "dark", relayOnly: false, layout: 4, autoSubStream: true, gateway: "" };

let current: Settings = load();
const listeners = new Set<(s: Settings) => void>();

function load(): Settings {
  try {
    const raw = typeof localStorage !== "undefined" ? localStorage.getItem(KEY) : null;
    return raw ? { ...defaults, ...JSON.parse(raw) } : { ...defaults };
  } catch {
    return { ...defaults };
  }
}

export const getSettings = () => current;

export function updateSettings(p: Partial<Settings>) {
  current = { ...current, ...p };
  try {
    localStorage.setItem(KEY, JSON.stringify(current));
  } catch {
    /* storage unavailable */
  }
  applyTheme();
  for (const l of listeners) l(current);
}

export function subscribeSettings(fn: (s: Settings) => void) {
  listeners.add(fn);
  return () => {
    listeners.delete(fn);
  };
}

export function applyTheme() {
  if (typeof document === "undefined") return;
  document.documentElement.classList.toggle("dark", current.theme === "dark");
  document.documentElement.style.colorScheme = current.theme;
}
