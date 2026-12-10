// Live-view grid layouts and stream selection.
import type { StreamKind } from "./protocol";

export const LAYOUTS = [1, 4, 9, 16, 18, 25] as const;
export type Layout = (typeof LAYOUTS)[number];

/** Columns × rows for a layout on a wide screen. */
export function gridShape(layout: number): { cols: number; rows: number } {
  switch (layout) {
    case 1:
      return { cols: 1, rows: 1 };
    case 4:
      return { cols: 2, rows: 2 };
    case 9:
      return { cols: 3, rows: 3 };
    case 16:
      return { cols: 4, rows: 4 };
    case 18:
      return { cols: 6, rows: 3 };
    case 25:
      return { cols: 5, rows: 5 };
    default: {
      const c = Math.ceil(Math.sqrt(Math.max(1, layout)));
      return { cols: c, rows: Math.ceil(layout / c) };
    }
  }
}

/** Columns on narrow (phone) screens: never more than 2, 1 for single view. */
export function mobileCols(layout: number): number {
  return layout <= 1 ? 1 : 2;
}

/**
 * Stream choice: grids use the low-bandwidth sub stream; a single view or a fullscreen tile uses
 * the main stream. A manual override wins.
 */
export function pickStream(layout: number, fullscreen: boolean, override: StreamKind | "auto", autoSub = true): StreamKind {
  if (override !== "auto") return override;
  if (fullscreen || layout === 1) return "main";
  return autoSub ? "sub" : "main";
}

/** Cameras shown on a page of the grid. */
export function pageCameras<T>(cams: T[], layout: number, page: number): T[] {
  const start = page * layout;
  return cams.slice(start, start + layout);
}

export function pageCount(n: number, layout: number): number {
  return Math.max(1, Math.ceil(n / layout));
}

/** Gateway limits (services/internal/gateway/rtc.go): sessions per device incl. the control session. */
export const MAX_SESSIONS_PER_DEVICE = 32;
export const MAX_MAIN_PER_DEVICE = 4;

/** Tiles that can actually be opened for a layout, keeping one session for the control channel. */
export function openableTiles(layout: number): number {
  return Math.min(layout, MAX_SESSIONS_PER_DEVICE - 1);
}
