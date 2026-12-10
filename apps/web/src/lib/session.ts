// End-to-end sessions with a gateway (mirror of services/internal/client Open/Close/RPC).
// Flow: create PeerConnection → full ICE gathering (non-trickle) → signed offer → cloud relays
// unchanged → signed answer verified against the PINNED gateway key, bound to our offer nonce,
// fresh → setRemoteDescription. The DTLS fingerprint inside the signed answer authenticates the
// media path end to end, so the cloud and TURN relays only ever see ciphertext.
import { ApiError, cloud, now } from "./api";
import { gatewayKey, loadOrCreateDevice } from "./keystore";
import { T, newNonce, seal, verifyAnswer, type Mode, type SessionOffer, type StreamKind } from "./protocol";
import { getSettings } from "./settings";

export interface OpenOptions {
  gateway: string;
  mode: Mode;
  camera?: string;
  stream?: StreamKind;
  rec?: string;
  signal?: AbortSignal;
}

export class Session {
  verified = false; // answer signature + binding verified
  closed = false;
  dc: RTCDataChannel | null = null;
  id = "";
  private onClosedCbs: Array<() => void> = [];

  constructor(public pc: RTCPeerConnection, public gateway: string, public mode: Mode) {}

  get connected() {
    return this.pc.connectionState === "connected";
  }

  /** "E2E verified": signed answer verified AND DTLS transport connected (fingerprint pinned by signature). */
  get e2eVerified() {
    return this.verified && this.connected;
  }

  onClosed(cb: () => void) {
    this.onClosedCbs.push(cb);
  }

  async selectedPair(): Promise<string> {
    try {
      const stats = await this.pc.getStats();
      let pairId = "";
      stats.forEach((s) => {
        if (s.type === "transport" && s.selectedCandidatePairId) pairId = s.selectedCandidatePairId;
      });
      const pair = pairId ? stats.get(pairId) : undefined;
      if (!pair) return "";
      const l = stats.get(pair.localCandidateId);
      const r = stats.get(pair.remoteCandidateId);
      return `${l?.candidateType ?? "?"}/${r?.candidateType ?? "?"}`;
    } catch {
      return "";
    }
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    try {
      if (this.id) {
        const dev = await loadOrCreateDevice();
        const env = await seal(dev.privateKey, { type: T.close, gw: this.gateway, dev: dev.id, ts: now(), nonce: newNonce(), sid: this.id });
        await cloud.signal(this.gateway, "close", env).catch(() => undefined);
      }
    } finally {
      this.pc.close();
      for (const cb of this.onClosedCbs) cb();
    }
  }
}

export class VerificationError extends Error {
  constructor(msg: string) {
    super(msg);
    this.name = "VerificationError";
  }
}

function waitGathering(pc: RTCPeerConnection, ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (pc.iceGatheringState === "complete") return resolve();
    const done = () => {
      clearTimeout(t);
      pc.removeEventListener("icegatheringstatechange", check);
      resolve();
    };
    const check = () => pc.iceGatheringState === "complete" && done();
    const t = setTimeout(done, ms);
    pc.addEventListener("icegatheringstatechange", check);
    signal?.addEventListener("abort", () => {
      clearTimeout(t);
      reject(new DOMException("aborted", "AbortError"));
    });
  });
}

export async function openSession(o: OpenOptions, onTrack?: (s: MediaStream) => void): Promise<Session> {
  const [dev, gpub, ice] = await Promise.all([loadOrCreateDevice(), gatewayKey(o.gateway), cloud.ice()]);
  const settings = getSettings();
  const pc = new RTCPeerConnection({
    iceServers: ice.ice_servers.map((s) => ({ urls: s.urls, username: s.username, credential: s.credential })),
    iceTransportPolicy: settings.relayOnly ? "relay" : "all",
    bundlePolicy: "max-bundle",
  });
  const s = new Session(pc, o.gateway, o.mode);
  if (debugEnabled()) {
    pc.addEventListener("iceconnectionstatechange", () => console.info(`[eclipse] ${o.mode} ${o.camera ?? ""} ice=${pc.iceConnectionState}`));
    pc.addEventListener("connectionstatechange", () => console.info(`[eclipse] ${o.mode} ${o.camera ?? ""} pc=${pc.connectionState}`));
    pc.addEventListener("icecandidateerror", (e) => console.info(`[eclipse] candidate error ${(e as RTCPeerConnectionIceErrorEvent).errorCode} ${(e as RTCPeerConnectionIceErrorEvent).url}`));
  }
  try {
    if (o.mode === "control") {
      s.dc = pc.createDataChannel("rpc", { ordered: true });
    } else {
      const tr = pc.addTransceiver("video", { direction: "recvonly" });
      // Gateways never transcode and only send H.264; offering only H.264 keeps the signed SDP small.
      const caps = RTCRtpReceiver.getCapabilities?.("video");
      if (caps && typeof tr.setCodecPreferences === "function") {
        const h264 = caps.codecs.filter((c) => /h264/i.test(c.mimeType) || /rtx/i.test(c.mimeType));
        if (h264.some((c) => /h264/i.test(c.mimeType))) tr.setCodecPreferences(h264);
      }
      pc.ontrack = (ev) => onTrack?.(ev.streams[0] ?? new MediaStream([ev.track]));
    }
    await pc.setLocalDescription(await pc.createOffer());
    await waitGathering(pc, 8000, o.signal);
    const offer: SessionOffer = {
      type: T.offer,
      gw: o.gateway,
      dev: dev.id,
      ts: now(),
      nonce: newNonce(),
      mode: o.mode,
      sdp: pc.localDescription!.sdp,
    };
    if (o.camera) offer.cam = o.camera;
    if (o.stream) offer.stream = o.stream;
    if (o.rec) offer.rec = o.rec;
    const env = await seal(dev.privateKey, offer);
    const res = await cloud.signal(o.gateway, "signal", env, o.signal);
    if (!res.env) throw new VerificationError("gateway returned no answer");
    let ans;
    try {
      ans = await verifyAnswer(gpub, res.env, offer, now()); // verify BEFORE use
    } catch (e) {
      throw new VerificationError("answer rejected: " + (e as Error).message);
    }
    if (debugEnabled()) {
      const cand = (sdp: string) => sdp.split(/\r?\n/).filter((l) => l.startsWith("a=candidate")).map((l) => l.trim().split(" ").slice(4, 8).join(" "));
      console.info(`[eclipse] offer candidates: ${cand(offer.sdp).join(" | ")}`);
      console.info(`[eclipse] answer candidates: ${cand(ans.sdp).join(" | ")}`);
    }
    await pc.setRemoteDescription({ type: "answer", sdp: ans.sdp });
    s.id = ans.sid;
    s.verified = true;
    return s;
  } catch (e) {
    pc.close();
    throw e;
  }
}

/** Verbose connection logging, enabled only with localStorage["eclipse.debug"] = "1". */
function debugEnabled(): boolean {
  try {
    return localStorage.getItem("eclipse.debug") === "1";
  } catch {
    return false;
  }
}

export function isFatal(e: unknown): boolean {
  // Authorization / verification failures should not be retried aggressively.
  if (e instanceof VerificationError) return true;
  return e instanceof ApiError && (e.status === 401 || e.status === 403 || e.status === 404);
}

// ---- control channel (JSON-RPC over the E2E data channel) ----

type Pending = { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> };

export class ControlChannel {
  private session: Session | null = null;
  private opening: Promise<Session> | null = null;
  private seq = 0;
  private pending = new Map<number, Pending>();
  private backoff = 1000;
  private disposed = false;
  private listeners = new Set<(state: string) => void>();
  state: "idle" | "connecting" | "open" | "error" = "idle";
  lastError = "";

  constructor(public gateway: string) {}

  subscribe(fn: (state: string) => void) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }

  private setState(st: ControlChannel["state"], err = "") {
    this.state = st;
    this.lastError = err;
    for (const l of this.listeners) l(st);
  }

  private connect(): Promise<Session> {
    if (this.session && !this.session.closed && this.session.dc?.readyState === "open") return Promise.resolve(this.session);
    if (this.opening) return this.opening;
    this.setState("connecting");
    let attempt: Session | null = null;
    this.opening = (async () => {
      try {
        const s = await openSession({ gateway: this.gateway, mode: "control" });
        attempt = s;
        const dc = s.dc!;
        await new Promise<void>((resolve, reject) => {
          if (dc.readyState === "open") return resolve();
          const t = setTimeout(() => reject(new Error("control channel open timeout")), 15000);
          dc.onopen = () => {
            clearTimeout(t);
            resolve();
          };
          s.pc.addEventListener("connectionstatechange", () => {
            if (s.pc.connectionState === "failed") {
              clearTimeout(t);
              reject(new Error("control connection failed"));
            }
          });
        });
        dc.binaryType = "arraybuffer";
        dc.onmessage = (ev) => void this.onMessage(ev.data);
        const drop = () => this.dropSession(s, "control channel closed");
        dc.onclose = drop;
        s.pc.addEventListener("connectionstatechange", () => {
          if (["failed", "closed", "disconnected"].includes(s.pc.connectionState)) drop();
        });
        this.session = s;
        this.backoff = 1000;
        this.setState("open");
        return s;
      } catch (e) {
        if (attempt && this.session !== attempt) void attempt.close();
        this.setState("error", (e as Error).message);
        throw e;
      } finally {
        this.opening = null;
      }
    })();
    return this.opening;
  }

  private dropSession(s: Session, reason: string) {
    if (this.session !== s) return;
    this.session = null;
    void s.close();
    for (const [, p] of this.pending) {
      clearTimeout(p.timer);
      p.reject(new Error(reason));
    }
    this.pending.clear();
    if (!this.disposed) this.setState("error", reason);
  }

  private async onMessage(data: unknown) {
    // The gateway (Pion) sends replies as binary messages; accept text too.
    let text: string;
    if (typeof data === "string") text = data;
    else if (data instanceof ArrayBuffer) text = new TextDecoder().decode(data);
    else if (data instanceof Blob) text = await data.text();
    else return;
    let msg: { id: number; result?: unknown; error?: string };
    try {
      msg = JSON.parse(text);
    } catch {
      return;
    }
    const p = this.pending.get(msg.id);
    if (!p) return;
    this.pending.delete(msg.id);
    clearTimeout(p.timer);
    if (msg.error) p.reject(new Error(msg.error));
    else p.resolve(msg.result ?? null);
  }

  /** Calls a gateway method; reconnects with exponential backoff on transport failure. */
  async call<T>(method: string, params: Record<string, unknown> = {}, attempts = 3): Promise<T> {
    let lastErr: unknown;
    for (let i = 0; i < attempts && !this.disposed; i++) {
      try {
        const s = await this.connect();
        const id = ++this.seq;
        return await new Promise<T>((resolve, reject) => {
          const timer = setTimeout(() => {
            this.pending.delete(id);
            reject(new Error("rpc timeout"));
          }, 15000);
          this.pending.set(id, { resolve: resolve as (v: unknown) => void, reject, timer });
          s.dc!.send(JSON.stringify({ id, method, params }));
        });
      } catch (e) {
        lastErr = e;
        if (isFatal(e) || (e instanceof Error && /forbidden|unknown method|bad params/.test(e.message))) throw e;
        await new Promise((r) => setTimeout(r, this.backoff + Math.random() * 250));
        this.backoff = Math.min(this.backoff * 2, 30000);
      }
    }
    throw lastErr instanceof Error ? lastErr : new Error("rpc failed");
  }

  dispose() {
    this.disposed = true;
    if (this.session) void this.session.close();
    this.session = null;
  }
}

const channels = new Map<string, ControlChannel>();

export function control(gateway: string): ControlChannel {
  let c = channels.get(gateway);
  if (!c) {
    c = new ControlChannel(gateway);
    channels.set(gateway, c);
  }
  return c;
}

export function disposeAllControl() {
  for (const c of channels.values()) c.dispose();
  channels.clear();
}
