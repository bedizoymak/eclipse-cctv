// Pairing and typed gateway RPCs.
import { cloud, now } from "./api";
import { b64url } from "./encoding";
import { gatewayKey, loadOrCreateDevice, savePin, forgetGatewayKey, type Pin } from "./keystore";
import { T, newNonce, pairProof, parsePairingCode, seal, verifyPairResult, verifyRevokeReceipt, type Envelope, type PairRequest } from "./protocol";
import { control } from "./session";

export async function pairWithCode(code: string, deviceName: string): Promise<Pin> {
  const pc = parsePairingCode(code);
  const dev = await loadOrCreateDevice();
  const req: PairRequest = {
    type: T.pairRequest,
    gw: pc.gatewayId,
    dev: dev.id,
    ts: now(),
    nonce: newNonce(),
    spki: dev.spkiB64,
    name: deviceName.slice(0, 64),
    proof: "",
  };
  req.proof = b64url(await pairProof(pc.secret, pc.gatewayId, dev.id, dev.spki, req.nonce));
  const env = await seal(dev.privateKey, req);
  const res = await cloud.signal(pc.gatewayId, "pair", env);
  if (!res.env) throw new Error("gateway returned no pairing result");
  const { result } = await verifyPairResult(res.env, pc, req);
  const pin: Pin = { gatewayId: pc.gatewayId, spki: result.gw_spki, role: result.role, cameras: result.cameras ?? [], pairedAt: Date.now() };
  forgetGatewayKey(pc.gatewayId);
  await savePin(pin);
  return pin;
}

export interface CameraHealth {
  online: boolean;
  rtsp_open: boolean;
  onvif_open: boolean;
  tcp_latency_ms: number;
  checked_at: string;
  since: string;
  recording: boolean;
  motion_subscription?: string;
  last_motion?: string;
}
export interface StreamStats {
  camera: string;
  stream: string;
  state: string;
  codec?: string;
  width?: number;
  height?: number;
  fps: number;
  bitrate_kbps: number;
  subscribers: number;
  frames: number;
  keyframes: number;
  dropped_frames: number;
  rtp_lost: number;
  reconnects: number;
  connect_ms: number;
  last_frame?: string;
}
export interface CameraView {
  id: string;
  name: string;
  vendor?: string;
  model?: string;
  group?: string;
  synthetic: boolean;
  record: boolean;
  motion_events: boolean;
  health?: CameraHealth;
  streams?: Record<string, StreamStats>;
}
export interface GatewayInfo {
  gateway_id: string;
  version: string;
  uptime_s: number;
  time: string;
  cloud_connected: boolean;
  me: { id: string; name: string; role: string; cameras: string[] };
}
export interface GwEvent {
  time: string;
  kind: string;
  camera?: string;
  action?: string;
  device?: string;
  detail?: string;
}
export interface Segment {
  id: string;
  camera: string;
  start: string;
  end: string;
  bytes: number;
}
export interface GwDevice {
  id: string;
  spki: string;
  name: string;
  role: string;
  cameras: string[];
  added_at: string;
  added_by: string;
  revoked: boolean;
  revoked_at?: string;
  suspended: boolean;
  last_seen?: string;
}
export interface GwSession {
  id: string;
  device: string;
  camera: string;
  stream: string;
  mode: string;
  created: string;
  state: string;
  frames: number;
  bytes: number;
  first_ms: number;
}

export const rpc = {
  info: (gw: string) => control(gw).call<GatewayInfo>("gateway.info"),
  cameras: (gw: string) => control(gw).call<CameraView[] | null>("cameras.list").then((r) => r ?? []),
  events: (gw: string, p: { camera?: string; since?: number; limit?: number } = {}) => control(gw).call<GwEvent[] | null>("events.list", p).then((r) => r ?? []),
  recordings: (gw: string, camera: string) => control(gw).call<Segment[] | null>("recordings.list", { camera }).then((r) => r ?? []),
  securityLog: (gw: string) => control(gw).call<GwEvent[] | null>("security.log").then((r) => r ?? []),
  devices: (gw: string) => control(gw).call<GwDevice[] | null>("devices.list").then((r) => r ?? []),
  sessions: (gw: string) => control(gw).call<GwSession[] | null>("sessions.list").then((r) => r ?? []),
  stats: (gw: string) => control(gw).call<{ sources: StreamStats[] | null; sessions: number }>("stats.system"),
  /** Revokes a device on the gateway and verifies the gateway-signed receipt. */
  async revoke(gw: string, id: string) {
    const r = await control(gw).call<{ revoked: string; receipt: Envelope }>("devices.revoke", { id });
    const dev = await loadOrCreateDevice();
    const receipt = await verifyRevokeReceipt(await gatewayKey(gw), r.receipt, gw, id, dev.id);
    return receipt;
  },
};
