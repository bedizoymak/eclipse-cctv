// Eclipse wire protocol for the browser (mirror of services/internal/proto).
// Cryptography is WebCrypto only: ECDSA P-256/SHA-256 with IEEE P1363 (r||s) signatures,
// HMAC-SHA256 for pairing proofs, SHA-256 for self-certifying identifiers. No custom primitives.
import { b64url, base32, bytesEqual, concat, fromUtf8, randomB64, unb64url, unbase32, utf8 } from "./encoding";

export const PREFIX_GATEWAY = "gw_";
export const PREFIX_DEVICE = "dev_";
const ID_HASH_CHARS = 32;
export const SIG_DOMAIN = "eclipse-env-v1\n";
export const MAX_CLOCK_SKEW_MS = 60_000;

export const T = {
  offer: "session.offer",
  answer: "session.answer",
  close: "session.close",
  pairRequest: "pair.request",
  pairResult: "pair.result",
  revokeReceipt: "revoke.receipt",
} as const;

export type Mode = "live" | "playback" | "control";
export type StreamKind = "main" | "sub";

export interface Envelope {
  payload: string;
  sig: string;
}

export interface Header {
  type: string;
  gw: string;
  dev: string;
  ts: number;
  nonce: string;
}

export interface SessionOffer extends Header {
  cam?: string;
  stream?: string;
  mode: Mode;
  rec?: string;
  sdp: string;
}

export interface SessionAnswer extends Header {
  sid: string;
  req_nonce: string;
  sdp: string;
  error?: string;
}

export interface PairRequest extends Header {
  spki: string;
  name: string;
  proof: string;
}

export interface PairResult extends Header {
  gw_spki: string;
  role: string;
  cameras: string[] | null;
  req_nonce: string;
  error?: string;
}

const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;

export async function sha256(data: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

/** IDFromSPKI: prefix + lower(base32(SHA-256(spki)))[:32]. */
export async function idFromSPKI(prefix: string, spki: Uint8Array<ArrayBuffer>): Promise<string> {
  return prefix + base32(await sha256(spki)).toLowerCase().slice(0, ID_HASH_CHARS);
}

export async function verifyIdMatchesSPKI(prefix: string, id: string, spki: Uint8Array<ArrayBuffer>): Promise<boolean> {
  return (await idFromSPKI(prefix, spki)) === id;
}

export async function importVerifyKey(spki: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  return crypto.subtle.importKey("spki", spki, ECDSA, false, ["verify"]);
}

/** Generates a NON-EXTRACTABLE device key pair (the private key can never leave WebCrypto). */
export async function generateDeviceKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(ECDSA, false, ["sign", "verify"]);
}

export async function exportSPKI(pub: CryptoKey): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.exportKey("spki", pub));
}

export async function signP1363(key: CryptoKey, msg: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  return new Uint8Array(await crypto.subtle.sign(SIGN, key, msg));
}

export async function verifyP1363(pub: CryptoKey, msg: Uint8Array<ArrayBuffer>, sig: Uint8Array<ArrayBuffer>): Promise<boolean> {
  if (sig.length !== 64) return false;
  return crypto.subtle.verify(SIGN, pub, sig, msg);
}

/** Seal: signature over SIG_DOMAIN || payload-bytes; both base64url without padding. */
export async function seal(key: CryptoKey, payload: object): Promise<Envelope> {
  const raw = utf8(JSON.stringify(payload));
  const sig = await signP1363(key, concat(utf8(SIG_DOMAIN), raw));
  return { payload: b64url(raw), sig: b64url(sig) };
}

export class SignatureError extends Error {
  constructor(msg = "envelope: bad signature") {
    super(msg);
    this.name = "SignatureError";
  }
}

/** Open verifies the envelope BEFORE any parsing and returns the raw payload bytes. */
export async function open(pub: CryptoKey, env: Envelope | null | undefined): Promise<Uint8Array<ArrayBuffer>> {
  if (!env || typeof env.payload !== "string" || typeof env.sig !== "string") throw new SignatureError("envelope: missing");
  if (env.payload.length > 256 * 1024) throw new SignatureError("envelope: payload too large");
  const raw = unb64url(env.payload);
  const sig = unb64url(env.sig);
  if (!(await verifyP1363(pub, concat(utf8(SIG_DOMAIN), raw), sig))) throw new SignatureError();
  return raw;
}

export async function openJSON<T>(pub: CryptoKey, env: Envelope | null | undefined): Promise<T> {
  return JSON.parse(fromUtf8(await open(pub, env))) as T;
}

/** Unauthenticated peek (only to locate a key; callers must verify). */
export function peekPayload<T>(env: Envelope): T {
  return JSON.parse(fromUtf8(unb64url(env.payload))) as T;
}

export function checkFresh(h: Pick<Header, "ts" | "nonce">, nowMs: number): string | null {
  if (typeof h.ts !== "number" || Math.abs(nowMs - h.ts) > MAX_CLOCK_SKEW_MS) return "stale or future timestamp";
  if (typeof h.nonce !== "string" || h.nonce.length < 16 || h.nonce.length > 64) return "invalid nonce";
  return null;
}

export const newNonce = () => randomB64(16);

// ---- pairing ----

export interface PairingCode {
  gatewayId: string;
  secret: Uint8Array<ArrayBuffer>;
}

export function parsePairingCode(input: string): PairingCode {
  const s = input.trim();
  if (!s.startsWith("EC1.")) throw new Error("pairing code: bad prefix");
  const parts = s.slice(4).split(".");
  if (parts.length !== 2 || !parts[0].startsWith(PREFIX_GATEWAY) || parts[0].length !== PREFIX_GATEWAY.length + ID_HASH_CHARS)
    throw new Error("pairing code: bad format");
  let secret: Uint8Array;
  try {
    secret = unbase32(parts[1]);
  } catch {
    throw new Error("pairing code: bad secret");
  }
  if (secret.length !== 16) throw new Error("pairing code: bad secret");
  return { gatewayId: parts[0], secret: new Uint8Array(secret) };
}

/** PairProof = HMAC-SHA256(secret, "eclipse-pair-v1\n" | gw "\n" dev "\n" | spki | "\n" nonce). */
export async function pairProof(secret: Uint8Array<ArrayBuffer>, gatewayId: string, deviceId: string, spki: Uint8Array, nonce: string): Promise<Uint8Array<ArrayBuffer>> {
  const k = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = concat(utf8("eclipse-pair-v1\n"), utf8(gatewayId + "\n" + deviceId + "\n"), spki, utf8("\n" + nonce));
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
}

/** DeviceAuthMessage: "eclipse-dev-auth-v1\n" + nonce + "\n" + deviceId + "\n" + ts. */
export function deviceAuthMessage(nonce: string, deviceId: string, ts: number): Uint8Array<ArrayBuffer> {
  return utf8(`eclipse-dev-auth-v1\n${nonce}\n${deviceId}\n${Math.trunc(ts)}`);
}

/**
 * Verifies a PairResult exactly like the Go client: the gateway SPKI must hash to the gateway id
 * from the (out-of-band) pairing code, the envelope must be signed by that key, and the result
 * must be bound to our request nonce and device id.
 */
export async function verifyPairResult(env: Envelope, code: PairingCode, req: PairRequest): Promise<{ result: PairResult; gatewaySPKI: Uint8Array<ArrayBuffer> }> {
  const unverified = peekPayload<PairResult>(env);
  if (unverified.error) throw new Error("pairing rejected: " + unverified.error);
  const gspki = unb64url(unverified.gw_spki ?? "");
  if (!(await verifyIdMatchesSPKI(PREFIX_GATEWAY, code.gatewayId, gspki)))
    throw new Error("pairing: gateway key does not match pairing code (possible MITM)");
  const pub = await importVerifyKey(gspki);
  const raw = await open(pub, env).catch(() => {
    throw new Error("pairing: bad gateway signature");
  });
  const result = JSON.parse(fromUtf8(raw)) as PairResult;
  if (result.type !== T.pairResult || result.req_nonce !== req.nonce || result.dev !== req.dev || result.gw !== code.gatewayId)
    throw new Error("pairing: result not bound to request");
  return { result, gatewaySPKI: gspki };
}

/** Verifies a signed session answer against the pinned gateway key and the offer. */
export async function verifyAnswer(pub: CryptoKey, env: Envelope, offer: SessionOffer, nowMs: number): Promise<SessionAnswer> {
  const ans = await openJSON<SessionAnswer>(pub, env);
  if (ans.type !== T.answer || ans.req_nonce !== offer.nonce || ans.gw !== offer.gw || ans.dev !== offer.dev)
    throw new SignatureError("answer not bound to this offer");
  const stale = checkFresh(ans, nowMs);
  if (stale) throw new SignatureError(stale);
  return ans;
}

export interface RevokeReceipt {
  type: string;
  gw: string;
  revoked: string;
  by: string;
  ts: number;
  acl_version: number;
}

export async function verifyRevokeReceipt(pub: CryptoKey, env: Envelope, gw: string, revoked: string, by: string): Promise<RevokeReceipt> {
  const r = await openJSON<RevokeReceipt>(pub, env);
  if (r.type !== T.revokeReceipt || r.gw !== gw || r.revoked !== revoked || r.by !== by) throw new SignatureError("receipt does not match request");
  return r;
}

export { bytesEqual };
