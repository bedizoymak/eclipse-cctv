// E2E sessions (port of apps/web/src/lib/session.ts): non-trickle signed offer, answer verified
// against the PINNED gateway key, bound to our nonce and fresh, before setRemoteDescription.
import { b64url } from "./encoding.js";
import { cloud, now } from "./api.js";
import { T, VerificationError, newNonce, pairProof, parsePairingCode, seal, verifyAnswer, verifyPairResult } from "./protocol.js";
import { gatewayKey, loadOrCreateDevice, savePin } from "./store.js";

function waitGathering(pc, ms) {
  return new Promise((resolve) => {
    if (pc.iceGatheringState === "complete") return resolve();
    const done = () => {
      clearTimeout(t);
      pc.removeEventListener("icegatheringstatechange", check);
      resolve();
    };
    const check = () => {
      if (pc.iceGatheringState === "complete") done();
    };
    const t = setTimeout(done, ms);
    pc.addEventListener("icegatheringstatechange", check);
  });
}

export class Session {
  constructor(pc, gateway, mode) {
    this.pc = pc;
    this.gateway = gateway;
    this.mode = mode;
    this.id = "";
    this.verified = false;
    this.closed = false;
    this.dc = null;
  }
  get e2eVerified() {
    return this.verified && this.pc.connectionState === "connected";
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
    } catch (e) {
      /* best effort */
    } finally {
      this.pc.close();
    }
  }
}

export async function openSession(o, onTrack) {
  const res = await Promise.all([loadOrCreateDevice(), gatewayKey(o.gateway), cloud.ice()]);
  const dev = res[0];
  const gpub = res[1];
  const ice = res[2];
  const pc = new RTCPeerConnection({
    iceServers: ice.ice_servers.map((s) => ({ urls: s.urls, username: s.username, credential: s.credential })),
    iceTransportPolicy: o.relayOnly ? "relay" : "all",
    bundlePolicy: "max-bundle",
  });
  const s = new Session(pc, o.gateway, o.mode);
  try {
    if (o.mode === "control") {
      s.dc = pc.createDataChannel("rpc", { ordered: true });
    } else {
      pc.addTransceiver("video", { direction: "recvonly" });
      pc.ontrack = (ev) => onTrack && onTrack(ev.streams[0] || new MediaStream([ev.track]));
    }
    await pc.setLocalDescription(await pc.createOffer());
    await waitGathering(pc, 8000);
    const offer = { type: T.offer, gw: o.gateway, dev: dev.id, ts: now(), nonce: newNonce(), mode: o.mode, sdp: pc.localDescription.sdp };
    if (o.camera) offer.cam = o.camera;
    if (o.stream) offer.stream = o.stream;
    const r = await cloud.signal(o.gateway, "signal", await seal(dev.privateKey, offer));
    if (!r || !r.env) throw new VerificationError("gateway returned no answer");
    const ans = await verifyAnswer(gpub, r.env, offer, now()); // verify BEFORE use
    await pc.setRemoteDescription({ type: "answer", sdp: ans.sdp });
    s.id = ans.sid;
    s.verified = true;
    return s;
  } catch (e) {
    pc.close();
    throw e;
  }
}

/** JSON-RPC over the E2E data channel (one per gateway, reopened on failure). */
export class Control {
  constructor(gateway) {
    this.gateway = gateway;
    this.session = null;
    this.seq = 0;
    this.pending = new Map();
  }
  async connect() {
    if (this.session && !this.session.closed && this.session.dc.readyState === "open") return this.session;
    const s = await openSession({ gateway: this.gateway, mode: "control" });
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error("control channel open timeout")), 15000);
      s.dc.onopen = () => {
        clearTimeout(t);
        resolve();
      };
    });
    s.dc.onmessage = (ev) => {
      let m;
      try {
        m = JSON.parse(ev.data);
      } catch (e) {
        return;
      }
      const p = this.pending.get(m.id);
      if (!p) return;
      this.pending.delete(m.id);
      if (m.error) p.reject(new Error(m.error));
      else p.resolve(m.result === undefined ? null : m.result);
    };
    s.dc.onclose = () => {
      if (this.session === s) this.session = null;
    };
    this.session = s;
    return s;
  }
  async call(method, params) {
    const s = await this.connect();
    const id = ++this.seq;
    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error("rpc timeout"));
      }, 15000);
      this.pending.set(id, {
        resolve: (v) => {
          clearTimeout(t);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(t);
          reject(e);
        },
      });
      s.dc.send(JSON.stringify({ id, method, params: params || {} }));
    });
  }
}

/** Pairing with an EC1 code (client.Pair semantics). */
export async function pair(code, name) {
  const pc = parsePairingCode(code);
  const dev = await loadOrCreateDevice();
  const req = { type: T.pairRequest, gw: pc.gatewayId, dev: dev.id, ts: now(), nonce: newNonce(), spki: dev.spkiB64, name };
  req.proof = b64url(await pairProof(pc.secret, pc.gatewayId, dev.id, dev.spki, req.nonce));
  const r = await cloud.signal(pc.gatewayId, "pair", await seal(dev.privateKey, req));
  const v = await verifyPairResult(r.env, pc, req);
  await savePin({ gatewayId: pc.gatewayId, spki: b64url(v.gatewaySPKI), role: v.result.role, cameras: v.result.cameras || [], pairedAt: Date.now() });
  return v.result;
}
