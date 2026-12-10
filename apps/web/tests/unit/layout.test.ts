import { describe, expect, it } from "vitest";
import { LAYOUTS, gridShape, mobileCols, openableTiles, pageCameras, pageCount, pickStream } from "../../src/lib/layout";
import { timelineBlocks, DAY_MS } from "../../src/lib/timeline";
import { _test } from "../../src/lib/api";
import { b64url } from "../../src/lib/encoding";

describe("grid layouts", () => {
  it("supports 1/4/9/16/18/25 with enough cells", () => {
    expect([...LAYOUTS]).toEqual([1, 4, 9, 16, 18, 25]);
    for (const l of LAYOUTS) {
      const { cols, rows } = gridShape(l);
      expect(cols * rows).toBeGreaterThanOrEqual(l);
      expect(cols * rows - l).toBeLessThan(cols); // no empty row
    }
    expect(gridShape(18)).toEqual({ cols: 6, rows: 3 });
  });
  it("uses at most 2 columns on phones", () => {
    expect(mobileCols(1)).toBe(1);
    for (const l of [4, 9, 16, 18, 25]) expect(mobileCols(l)).toBe(2);
  });
  it("picks sub streams for grids and main for single view / fullscreen; manual override wins", () => {
    expect(pickStream(1, false, "auto")).toBe("main");
    expect(pickStream(4, false, "auto")).toBe("sub");
    expect(pickStream(25, true, "auto")).toBe("main");
    expect(pickStream(9, false, "main")).toBe("main");
    expect(pickStream(1, true, "sub")).toBe("sub");
    expect(pickStream(4, false, "auto", false)).toBe("main");
  });
  it("paginates cameras", () => {
    const cams = Array.from({ length: 20 }, (_, i) => i);
    expect(pageCount(20, 9)).toBe(3);
    expect(pageCameras(cams, 9, 2)).toEqual([18, 19]);
    expect(pageCount(0, 4)).toBe(1);
  });
  it("respects the gateway per-device session limit (control session reserved)", () => {
    expect(openableTiles(18)).toBe(18);
    expect(openableTiles(25)).toBe(25);
  });
});

describe("recording timeline", () => {
  it("maps segments into the last 24 h", () => {
    const end = Date.UTC(2026, 11, 10, 12, 0, 0);
    const segs = [
      { id: "a", start: new Date(end - DAY_MS / 2).toISOString(), end: new Date(end - DAY_MS / 2 + 30_000).toISOString() },
      { id: "old", start: new Date(end - 2 * DAY_MS).toISOString(), end: new Date(end - 2 * DAY_MS + 30_000).toISOString() },
      { id: "edge", start: new Date(end - DAY_MS - 10_000).toISOString(), end: new Date(end - DAY_MS + 20_000).toISOString() },
    ];
    const b = timelineBlocks(segs, end);
    expect(b.map((x) => x.seg.id).sort()).toEqual(["a", "edge"]);
    const a = b.find((x) => x.seg.id === "a")!;
    expect(a.left).toBeCloseTo(50, 5);
    expect(a.width).toBeGreaterThanOrEqual(0.15);
    expect(b.find((x) => x.seg.id === "edge")!.left).toBe(0);
  });
});

describe("webauthn option conversion", () => {
  it("decodes base64url binary fields of go-webauthn options", () => {
    const challenge = new Uint8Array([1, 2, 3, 250]);
    const uid = new Uint8Array(32).fill(7);
    const c = _test.toCreationOptions({
      publicKey: {
        challenge: b64url(challenge),
        rp: { name: "Eclipse CCTV", id: "localhost" },
        user: { id: b64url(uid), name: "a@b", displayName: "A" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        excludeCredentials: [{ type: "public-key", id: b64url(new Uint8Array([9])) }],
      },
    });
    expect(Array.from(c.challenge as Uint8Array)).toEqual(Array.from(challenge));
    expect((c.user.id as Uint8Array).length).toBe(32);
    expect(Array.from(c.excludeCredentials![0].id as Uint8Array)).toEqual([9]);
    const r = _test.toRequestOptions({ publicKey: { challenge: b64url(challenge), rpId: "localhost", userVerification: "required" } });
    expect(Array.from(r.challenge as Uint8Array)).toEqual(Array.from(challenge));
    expect(r.allowCredentials).toEqual([]);
  });
});
