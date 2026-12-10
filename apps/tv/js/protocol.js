// Eclipse wire protocol for the TV (port of apps/web/src/lib/protocol.ts; mirror of
// services/internal/proto). WebCrypto only: ECDSA P-256/SHA-256 (P1363), HMAC-SHA256, SHA-256.
import { b64url, base32, concat, fromUtf8, randomB64, unb64url, unbase32, utf8 } from "./encoding.js";

export const PREFIX_GATEWAY = "gw_";
export const PREFIX_DEVICE = "dev_";
const ID_HASH_CHARS = 32;
export const SIG_DOMAIN = "eclipse-env-v1\n";
export const MAX_CLOCK_SKEW_MS = 60000;
export const T = {
  offer: "session.offer",
  answer: "session.answer",
  close: "session.close",
  pairRequest: "pair.request",
  pairResult: "pair.result",
};

const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
const SIGN = { name: "ECDSA", hash: "SHA-256" };

export async function sha256(data) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data));
}

export async function idFromSPKI(prefix, spki) {
  return prefix + base32(await sha256(spki)).toLowerCase().slice(0, ID_HASH_CHARS);
}

export async function verifyIdMatchesSPKI(prefix, id, spki) {
  return (await idFromSPKI(prefix, spki)) === id;
}

export function importVerifyKey(spki) {
  return crypto.subtle.importKey("spki", spki, ECDSA, false, ["verify"]);
}

/** NON-EXTRACTABLE device key pair: the private key can never leave WebCrypto. */
export function generateDeviceKey() {
  return crypto.subtle.generateKey(ECDSA, false, ["sign", "verify"]);
}

export async function exportSPKI(pub) {
  return new Uint8Array(await crypto.subtle.exportKey("spki", pub));
}

export async function signP1363(key, msg) {
  return new Uint8Array(await crypto.subtle.sign(SIGN, key, msg));
}

export function verifyP1363(pub, msg, sig) {
  if (sig.length !== 64) return Promise.resolve(false);
  return crypto.subtle.verify(SIGN, pub, sig, msg);
}

export async function seal(key, payload) {
  const raw = utf8(JSON.stringify(payload));
  const sig = await signP1363(key, concat(utf8(SIG_DOMAIN), raw));
  return { payload: b64url(raw), sig: b64url(sig) };
}

export class VerificationError extends Error {
  constructor(msg) {
    super(msg);
    this.name = "VerificationError";
  }
}

/** Verifies BEFORE any parsing; returns the parsed payload. */
export async function openJSON(pub, env) {
  if (!env || typeof env.payload !== "string" || typeof env.sig !== "string") throw new VerificationError("envelope: missing");
  if (env.payload.length > 256 * 1024) throw new VerificationError("envelope: payload too large");
  const raw = unb64url(env.payload);
  const sig = unb64url(env.sig);
  if (!(await verifyP1363(pub, concat(utf8(SIG_DOMAIN), raw), sig))) throw new VerificationError("envelope: bad signature");
  return JSON.parse(fromUtf8(raw));
}

export function peekPayload(env) {
  return JSON.parse(fromUtf8(unb64url(env.payload)));
}

export function checkFresh(h, nowMs) {
  if (typeof h.ts !== "number" || Math.abs(nowMs - h.ts) > MAX_CLOCK_SKEW_MS) return "stale or future timestamp";
  if (typeof h.nonce !== "string" || h.nonce.length < 16 || h.nonce.length > 64) return "invalid nonce";
  return null;
}

export const newNonce = () => randomB64(16);

export function parsePairingCode(input) {
  const s = String(input).trim();
  if (s.indexOf("EC1.") !== 0) throw new Error("pairing code: bad prefix");
  const parts = s.slice(4).split(".");
  if (parts.length !== 2 || parts[0].indexOf(PREFIX_GATEWAY) !== 0 || parts[0].length !== PREFIX_GATEWAY.length + ID_HASH_CHARS)
    throw new Error("pairing code: bad format");
  let secret;
  try {
    secret = unbase32(parts[1]);
  } catch (e) {
    throw new Error("pairing code: bad secret");
  }
  if (secret.length !== 16) throw new Error("pairing code: bad secret");
  return { gatewayId: parts[0], secret };
}

export async function pairProof(secret, gatewayId, deviceId, spki, nonce) {
  const k = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const msg = concat(utf8("eclipse-pair-v1\n"), utf8(gatewayId + "\n" + deviceId + "\n"), spki, utf8("\n" + nonce));
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, msg));
}

export function deviceAuthMessage(nonce, deviceId, ts) {
  return utf8("eclipse-dev-auth-v1\n" + nonce + "\n" + deviceId + "\n" + Math.trunc(ts));
}

/** Same rules as client.Pair: SPKI hashes to the code's gw id, signature, binding. */
export async function verifyPairResult(env, code, req) {
  const unverified = peekPayload(env);
  if (typeof unverified.gw_spki !== "string") throw new VerificationError("pairing rejected: " + (unverified.error || "no gateway key"));
  const gspki = unb64url(unverified.gw_spki);
  if (!(await verifyIdMatchesSPKI(PREFIX_GATEWAY, code.gatewayId, gspki)))
    throw new VerificationError("pairing: gateway key does not match pairing code (possible MITM)");
  let result;
  try {
    result = await openJSON(await importVerifyKey(gspki), env);
  } catch (e) {
    throw new VerificationError("pairing: bad gateway signature");
  }
  if (result.type !== T.pairResult || result.req_nonce !== req.nonce || result.dev !== req.dev || result.gw !== code.gatewayId)
    throw new VerificationError("pairing: result not bound to request");
  return { result, gatewaySPKI: gspki };
}

export async function verifyAnswer(pub, env, offer, nowMs) {
  const ans = await openJSON(pub, env);
  if (ans.type !== T.answer || ans.req_nonce !== offer.nonce || ans.gw !== offer.gw || ans.dev !== offer.dev)
    throw new VerificationError("answer not bound to this offer");
  const stale = checkFresh(ans, nowMs);
  if (stale) throw new VerificationError(stale);
  return ans;
}
