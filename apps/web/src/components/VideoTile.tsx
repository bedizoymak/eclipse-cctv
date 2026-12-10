import { useEffect, useRef, useState } from "react";
import { Maximize2, Minimize2, ShieldCheck, ShieldAlert, RefreshCw } from "lucide-react";
import { isFatal, openSession, type Session } from "../lib/session";
import type { StreamKind } from "../lib/protocol";
import { cx } from "./ui";

export type TileState = "connecting" | "verifying" | "live" | "reconnecting" | "error" | "ended";

interface Props {
  gateway: string;
  camera: string;
  label?: string;
  stream: StreamKind;
  mode?: "live" | "playback";
  rec?: string;
  delayMs?: number;
  onFullscreenChange?: (fs: boolean) => void;
  className?: string;
}

/**
 * One end-to-end WebRTC session per tile. The session is released on unmount (signed close),
 * reopened with exponential backoff on failure, and only shows "E2E verified" once the signed
 * answer was verified against the pinned gateway key AND the DTLS transport is connected.
 */
export function VideoTile({ gateway, camera, label, stream, mode = "live", rec, delayMs = 0, onFullscreenChange, className }: Props) {
  const box = useRef<HTMLDivElement>(null);
  const video = useRef<HTMLVideoElement>(null);
  const [state, setState] = useState<TileState>("connecting");
  const [err, setErr] = useState("");
  const [e2e, setE2E] = useState(false);
  const [info, setInfo] = useState<{ res: string; fps: number; kbps: number; pair: string }>({ res: "", fps: 0, kbps: 0, pair: "" });
  const [fs, setFs] = useState(false);
  const [retry, setRetry] = useState(0);

  useEffect(() => {
    const ac = new AbortController();
    let session: Session | null = null;
    let backoff = 1000;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let statsTimer: ReturnType<typeof setInterval> | undefined;
    let stopped = false;

    const schedule = (fatal: boolean) => {
      if (stopped) return;
      const wait = fatal ? 30000 : backoff;
      backoff = Math.min(backoff * 2, 30000);
      setState(fatal ? "error" : "reconnecting");
      timer = setTimeout(start, wait + Math.random() * 300);
    };

    const start = async () => {
      if (stopped) return;
      setE2E(false);
      setState((s) => (s === "reconnecting" ? s : "connecting"));
      try {
        const s = await openSession({ gateway, mode, camera, stream, rec, signal: ac.signal }, (ms) => {
          if (video.current) video.current.srcObject = ms;
        });
        if (stopped) {
          void s.close();
          return;
        }
        session = s;
        setState("verifying");
        let lastBytes = 0;
        let lastFrames = 0;
        let lastT = performance.now();
        const onConn = () => {
          const st = s.pc.connectionState;
          if (st === "connected") {
            setE2E(s.e2eVerified);
            setErr("");
            backoff = 1000;
            void s.selectedPair().then((pair) => setInfo((i) => ({ ...i, pair })));
          } else if (st === "failed" || st === "closed") {
            setE2E(false);
            if (session === s && !stopped) {
              session = null;
              void s.close();
              if (mode === "playback") setState("ended");
              else schedule(false);
            }
          }
        };
        s.pc.addEventListener("connectionstatechange", onConn);
        onConn();
        statsTimer && clearInterval(statsTimer);
        statsTimer = setInterval(async () => {
          if (!session) return;
          const stats = await session.pc.getStats().catch(() => null);
          stats?.forEach((r) => {
            if (r.type === "inbound-rtp" && r.kind === "video") {
              const t = performance.now();
              const dt = (t - lastT) / 1000;
              const kbps = dt > 0 ? ((r.bytesReceived - lastBytes) * 8) / 1000 / dt : 0;
              const fps = dt > 0 ? (r.framesDecoded - lastFrames) / dt : 0;
              lastBytes = r.bytesReceived;
              lastFrames = r.framesDecoded;
              lastT = t;
              setInfo((i) => ({ ...i, res: r.frameWidth ? `${r.frameWidth}×${r.frameHeight}` : "", fps: Math.round(fps), kbps: Math.round(kbps) }));
              if (r.framesDecoded > 0) setState("live");
            }
          });
        }, 2000);
      } catch (e) {
        if (stopped || (e as Error).name === "AbortError") return;
        setErr((e as Error).message);
        schedule(isFatal(e));
      }
    };

    timer = setTimeout(start, delayMs);
    return () => {
      stopped = true;
      ac.abort();
      clearTimeout(timer);
      clearInterval(statsTimer);
      if (session) void session.close();
      session = null;
    };
  }, [gateway, camera, stream, mode, rec, delayMs, retry]);

  useEffect(() => {
    const on = () => {
      const now = document.fullscreenElement === box.current;
      setFs(now);
      onFullscreenChange?.(now);
    };
    document.addEventListener("fullscreenchange", on);
    return () => document.removeEventListener("fullscreenchange", on);
  }, [onFullscreenChange]);

  const toggleFs = async () => {
    if (document.fullscreenElement) await document.exitFullscreen().catch(() => undefined);
    else await box.current?.requestFullscreen().catch(() => undefined);
  };

  const tone = state === "live" ? "bg-emerald-500" : state === "error" ? "bg-rose-500" : state === "ended" ? "bg-slate-500" : "bg-amber-500";
  return (
    <div
      ref={box}
      data-testid={`tile-${camera}`}
      data-state={state}
      data-e2e={e2e ? "1" : "0"}
      className={cx("tile @container group relative overflow-hidden rounded-lg bg-black", className)}
      onDoubleClick={toggleFs}
    >
      <video ref={video} className="size-full object-contain" autoPlay muted playsInline aria-label={`${label ?? camera} ${mode} video`} />
      <div className="pointer-events-none absolute inset-x-0 top-0 flex items-center gap-2 bg-gradient-to-b from-black/70 to-transparent p-2 text-xs text-white">
        <span className={cx("size-2 rounded-full", tone)} aria-hidden />
        <span className="truncate font-medium">{label ?? camera}</span>
        <span className="hidden rounded bg-white/15 px-1 uppercase @[16rem]:inline">{mode === "playback" ? "rec" : stream}</span>
        {e2e ? (
          <span className="ml-auto inline-flex items-center gap-1 rounded bg-emerald-600/80 px-1" title="Answer signed by the pinned gateway key; DTLS connected">
            <ShieldCheck className="size-3" /> <span className="hidden @[14rem]:inline">E2E verified</span>
          </span>
        ) : (
          <span className="ml-auto inline-flex items-center gap-1 rounded bg-white/15 px-1">
            <ShieldAlert className="size-3" /> <span className="hidden @[14rem]:inline">{state}</span>
          </span>
        )}
      </div>
      <div className="pointer-events-none absolute inset-x-0 bottom-0 hidden items-center gap-2 bg-gradient-to-t @[20rem]:flex from-black/70 to-transparent p-2 font-mono text-[10px] text-white/80">
        {info.res && <span>{info.res}</span>}
        {state === "live" && (
          <span>
            {info.fps} fps · {info.kbps} kb/s
          </span>
        )}
        {info.pair && <span title="ICE candidate pair (local/remote)">{info.pair}</span>}
      </div>
      {(state === "error" || state === "reconnecting") && (
        <div className="absolute inset-0 flex flex-col items-center justify-center gap-2 p-3 text-center text-xs text-white/90">
          <span>{err || "connection lost"}</span>
          <button className="pointer-events-auto inline-flex items-center gap-1 rounded bg-white/20 px-2 py-1 hover:bg-white/30" onClick={() => setRetry((r) => r + 1)}>
            <RefreshCw className="size-3" /> Retry now
          </button>
        </div>
      )}
      <button
        onClick={toggleFs}
        className="absolute bottom-2 right-2 rounded bg-black/50 p-1.5 text-white opacity-70 transition hover:opacity-100 focus:opacity-100 group-hover:opacity-100"
        aria-label={fs ? "Exit fullscreen" : "Fullscreen"}
        title={fs ? "Exit fullscreen" : "Fullscreen (main stream)"}
      >
        {fs ? <Minimize2 className="size-4" /> : <Maximize2 className="size-4" />}
      </button>
    </div>
  );
}
