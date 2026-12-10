// Cloud API for the TV: absolute cloud URL, Bearer device session (no cookies).
import { b64url } from "./encoding.js";
import { deviceAuthMessage } from "./protocol.js";
import { getSetting, loadOrCreateDevice, setSetting, wipeAll } from "./store.js";

export class ApiError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export class RevokedError extends Error {
  constructor() {
    super("this TV was revoked or signed out");
  }
}

let base = "";
let token = "";
let clockOffset = 0;

export async function init() {
  base = (await getSetting("cloud")) || "";
  token = (await getSetting("token")) || "";
  return Boolean(base && token);
}

export const now = () => Math.round(Date.now() + clockOffset);

async function raw(method, path, body, signal) {
  if (!/^https:\/\//.test(base) && !/^http:\/\/(localhost|127\.|10\.|192\.168\.)/.test(base)) throw new ApiError(0, "cloud URL must use https");
  const headers = { "Content-Type": "application/json" };
  if (token) headers.Authorization = "Bearer " + token;
  const res = await fetch(base + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    credentials: "omit",
    cache: "no-store",
    signal,
  });
  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch (e) {
    data = null;
  }
  if (!res.ok) throw new ApiError(res.status, (data && data.error) || "HTTP " + res.status);
  return data;
}

export async function syncClock() {
  try {
    const t0 = performance.now();
    const r = await raw("GET", "/api/time");
    const off = r.now_ms + (performance.now() - t0) / 2 - Date.now();
    clockOffset = Math.abs(off) < 1000 ? 0 : off;
  } catch (e) {
    clockOffset = 0;
  }
}

/** One-time link code from the web app (Devices → Link a device); kind "tv". */
export async function link(cloudUrl, code, name) {
  base = cloudUrl.replace(/\/+$/, "");
  token = "";
  await syncClock();
  const dev = await loadOrCreateDevice();
  const ts = now();
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, dev.privateKey, deviceAuthMessage(code.trim(), dev.id, ts)));
  const r = await raw("POST", "/api/device-links/redeem", { spki: dev.spkiB64, name, kind: "tv", code: code.trim(), ts, sig: b64url(sig) });
  token = r.token;
  await setSetting("cloud", base);
  await setSetting("token", token);
}

export async function login() {
  const dev = await loadOrCreateDevice();
  const ch = await raw("POST", "/api/device-auth/challenge", {});
  const ts = now();
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, dev.privateKey, deviceAuthMessage(ch.nonce, dev.id, ts)));
  try {
    token = "";
    const r = await raw("POST", "/api/device-auth/verify", { device_id: dev.id, nonce: ch.nonce, ts, sig: b64url(sig) });
    token = r.token;
    await setSetting("token", token);
  } catch (e) {
    if (e instanceof ApiError && e.status === 403 && e.message === "unknown device") {
      await wipeAll();
      throw new RevokedError();
    }
    throw e;
  }
}

/** Authenticated call: 401 → one re-login (device sessions last 30 min) → revoked. */
export async function api(method, path, body, signal) {
  try {
    return await raw(method, path, body, signal);
  } catch (e) {
    if (!(e instanceof ApiError) || e.status !== 401) throw e;
    await login();
    try {
      return await raw(method, path, body, signal);
    } catch (e2) {
      if (e2 instanceof ApiError && e2.status === 401) {
        await wipeAll();
        throw new RevokedError();
      }
      throw e2;
    }
  }
}

export const cloud = {
  gateways: () => api("GET", "/api/gateways"),
  ice: () => api("GET", "/api/ice"),
  signal: (gw, kind, env, signal) => api("POST", "/api/gateways/" + encodeURIComponent(gw) + "/" + kind, { env }, signal),
};
