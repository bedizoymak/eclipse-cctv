import { Moon, Sun } from "lucide-react";
import { Button, Card, PageHeader } from "../components/ui";
import { updateSettings } from "../lib/settings";
import { useApp, useSettings } from "../state";

export function SettingsPage() {
  const s = useSettings();
  const { me, deviceError, resetDeviceKey } = useApp();
  return (
    <div className="space-y-4">
      <PageHeader title="Settings" />
      <Card title="Appearance">
        <div className="flex gap-2" role="group" aria-label="Theme">
          <Button variant={s.theme === "dark" ? "primary" : "secondary"} aria-pressed={s.theme === "dark"} onClick={() => updateSettings({ theme: "dark" })}>
            <Moon className="size-4" /> Dark
          </Button>
          <Button variant={s.theme === "light" ? "primary" : "secondary"} aria-pressed={s.theme === "light"} onClick={() => updateSettings({ theme: "light" })}>
            <Sun className="size-4" /> Light
          </Button>
        </div>
      </Card>
      <Card title="Video">
        <label className="flex items-center gap-2 text-sm">
          <input type="checkbox" checked={s.autoSubStream} onChange={(e) => updateSettings({ autoSubStream: e.target.checked })} />
          Use sub-streams automatically in multi-camera grids (main stream in single view and fullscreen)
        </label>
        <label className="mt-2 flex items-center gap-2 text-sm">
          <input type="checkbox" checked={s.relayOnly} onChange={(e) => updateSettings({ relayOnly: e.target.checked })} />
          Always relay through TURN (hides this device's IP addresses; video stays end-to-end encrypted)
        </label>
      </Card>
      <Card title="Account">
        <p className="text-sm">
          {me?.user.email} · {me?.user.role}
        </p>
        {deviceError && (
          <div className="mt-3 space-y-2 text-sm">
            <p className="text-rose-600 dark:text-rose-400">This browser's device key could not be registered: {deviceError}</p>
            <Button
              variant="danger"
              onClick={async () => {
                if (confirm("Create a new device key for this browser? All gateway pairings in this browser are removed and must be redone on the gateway.")) await resetDeviceKey();
              }}
            >
              Create new device key
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
}
