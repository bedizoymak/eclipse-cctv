// IndexedDB persistence: non-extractable device CryptoKey (structured clone), pinned gateway keys,
// and settings (cloud URL, device session token). TVs have no hardware keystore API for web apps,
// so the device key is a WebCrypto non-extractable key - see README "Security notes".
import { b64url, unb64url } from "./encoding.js";
import { PREFIX_DEVICE, PREFIX_GATEWAY, exportSPKI, generateDeviceKey, idFromSPKI, importVerifyKey, verifyIdMatchesSPKI } from "./protocol.js";

function db() {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open("eclipse-tv", 1);
    r.onupgradeneeded = () => {
      const d = r.result;
      for (const s of ["keys", "pins", "settings"]) if (!d.objectStoreNames.contains(s)) d.createObjectStore(s);
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function tx(store, mode, fn) {
  const d = await db();
  return new Promise((resolve, reject) => {
    const t = d.transaction(store, mode);
    const req = fn(t.objectStore(store));
    t.oncomplete = () => {
      d.close();
      resolve(req.result);
    };
    t.onerror = () => reject(t.error);
    t.onabort = () => reject(t.error);
  });
}

let cached = null;

export function loadOrCreateDevice() {
  if (!cached) {
    cached = (async () => {
      let rec = await tx("keys", "readonly", (s) => s.get("device"));
      if (!rec || rec.pair.privateKey.extractable) {
        rec = { pair: await generateDeviceKey(), created: Date.now() };
        await tx("keys", "readwrite", (s) => s.put(rec, "device"));
      }
      const spki = await exportSPKI(rec.pair.publicKey);
      return { id: await idFromSPKI(PREFIX_DEVICE, spki), spki, spkiB64: b64url(spki), privateKey: rec.pair.privateKey };
    })();
    cached.catch(() => (cached = null));
  }
  return cached;
}

/** Revocation: drop the key, pins and session. A new key is generated on next link. */
export async function wipeAll() {
  await tx("keys", "readwrite", (s) => s.clear());
  await tx("pins", "readwrite", (s) => s.clear());
  await tx("settings", "readwrite", (s) => s.clear());
  cached = null;
  keyCache.clear();
}

export const getSetting = (k) => tx("settings", "readonly", (s) => s.get(k));
export const setSetting = (k, v) => tx("settings", "readwrite", (s) => s.put(v, k));

export const listPins = () => tx("pins", "readonly", (s) => s.getAll());
export const savePin = (p) => tx("pins", "readwrite", (s) => s.put(p, p.gatewayId));

const keyCache = new Map();

export function gatewayKey(gatewayId) {
  let k = keyCache.get(gatewayId);
  if (!k) {
    k = (async () => {
      const p = await tx("pins", "readonly", (s) => s.get(gatewayId));
      if (!p) throw new Error("gateway not paired (no pinned key)");
      const spki = unb64url(p.spki);
      if (!(await verifyIdMatchesSPKI(PREFIX_GATEWAY, gatewayId, spki))) throw new Error("pinned key does not match gateway id");
      return importVerifyKey(spki);
    })();
    keyCache.set(gatewayId, k);
    k.catch(() => keyCache.delete(gatewayId));
  }
  return k;
}
