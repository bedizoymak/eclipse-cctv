import { useMemo, useState } from "react";
import { ChevronLeft, ChevronRight } from "lucide-react";
import { VideoTile } from "../components/VideoTile";
import { Button, ErrorBox, PageHeader, Spinner, cx, useAsync } from "../components/ui";
import { rpc } from "../lib/gateway";
import { LAYOUTS, gridShape, mobileCols, openableTiles, pageCameras, pageCount, pickStream } from "../lib/layout";
import { updateSettings } from "../lib/settings";
import { useApp, useSettings } from "../state";
import { NeedPairing } from "./common";

export function LivePage() {
  const { gateway } = useApp();
  const settings = useSettings();
  const [override, setOverride] = useState<"auto" | "main" | "sub">("auto");
  const [page, setPage] = useState(0);
  const [fsCam, setFsCam] = useState<string | null>(null);
  const cams = useAsync(() => (gateway ? rpc.cameras(gateway) : Promise.resolve([])), [gateway]);
  const layout = settings.layout;
  const list = cams.data ?? [];
  const pages = pageCount(list.length, layout);
  const p = Math.min(page, pages - 1);
  const visible = pageCameras(list, layout, p).slice(0, openableTiles(layout));
  const shape = gridShape(layout);
  const wide = typeof window !== "undefined" && window.matchMedia?.("(min-width: 768px)").matches;
  const cols = wide ? shape.cols : mobileCols(layout);
  const gridStyle = useMemo(() => ({ gridTemplateColumns: `repeat(${cols}, minmax(0, 1fr))` }), [cols]);

  if (!gateway) return <NeedPairing />;
  return (
    <div>
      <PageHeader title="Live view">
        <div role="group" aria-label="Grid layout" className="flex overflow-hidden rounded-lg border border-slate-300 dark:border-slate-700">
          {LAYOUTS.map((l) => (
            <button
              key={l}
              onClick={() => {
                updateSettings({ layout: l });
                setPage(0);
              }}
              aria-pressed={layout === l}
              className={cx("px-3 py-1.5 text-sm", layout === l ? "bg-sky-600 text-white" : "hover:bg-slate-200 dark:hover:bg-slate-800")}
            >
              {l}
            </button>
          ))}
        </div>
        <label className="flex items-center gap-2 text-sm">
          Stream
          <select value={override} onChange={(e) => setOverride(e.target.value as typeof override)} className="rounded-lg border border-slate-300 bg-white px-2 py-1.5 dark:border-slate-700 dark:bg-slate-900">
            <option value="auto">Auto ({layout === 1 ? "main" : "sub"})</option>
            <option value="main">Main</option>
            <option value="sub">Sub</option>
          </select>
        </label>
        {pages > 1 && (
          <div className="flex items-center gap-1 text-sm">
            <Button variant="ghost" aria-label="Previous page" onClick={() => setPage(Math.max(0, p - 1))} disabled={p === 0}>
              <ChevronLeft className="size-4" />
            </Button>
            {p + 1}/{pages}
            <Button variant="ghost" aria-label="Next page" onClick={() => setPage(Math.min(pages - 1, p + 1))} disabled={p >= pages - 1}>
              <ChevronRight className="size-4" />
            </Button>
          </div>
        )}
      </PageHeader>
      <ErrorBox error={cams.error} />
      {cams.loading && !cams.data && <Spinner label="Connecting to gateway" />}
      {cams.data && list.length === 0 && <p className="text-sm text-slate-500">No cameras are visible to this device.</p>}
      <div className="grid gap-1.5" style={gridStyle} data-testid="live-grid" data-layout={layout}>
        {visible.map((c, i) => (
          <VideoTile
            key={c.id}
            gateway={gateway}
            camera={c.id}
            label={c.name || c.id}
            stream={pickStream(layout, fsCam === c.id, override, settings.autoSubStream)}
            delayMs={i * 80}
            onFullscreenChange={(f) => setFsCam((cur) => (f ? c.id : cur === c.id ? null : cur))}
            className="aspect-video"
          />
        ))}
      </div>
      {layout > openableTiles(layout) && (
        <p className="mt-2 text-xs text-slate-500">The gateway allows {openableTiles(layout)} concurrent video sessions per device (one is reserved for control).</p>
      )}
    </div>
  );
}
