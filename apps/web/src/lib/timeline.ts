import type { Segment } from "./gateway";

export const DAY_MS = 864e5;

/** Positions (in % of the span) of recorded segments on a timeline ending at `end`. */
export function timelineBlocks(segs: Pick<Segment, "id" | "start" | "end">[], end: number, span = DAY_MS) {
  const start = end - span;
  return segs
    .map((s) => {
      const a = Math.max(start, new Date(s.start).getTime());
      const b = Math.min(end, Math.max(new Date(s.end).getTime(), a + 1000));
      return { seg: s, left: ((a - start) / span) * 100, width: Math.max(0.15, ((b - a) / span) * 100) };
    })
    .filter((x) => x.left < 100 && x.left + x.width > 0 && new Date(x.seg.end).getTime() >= start);
}
