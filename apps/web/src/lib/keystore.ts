// IndexedDB persistence for the device key (non-extractable CryptoKey objects, stored via
// structured clone) and the pinned gateway keys. Nothing here is ever sent to the cloud
// except the public SPKI.
import { b64url, unb64url } from "./encoding";
import { PREFIX_DEVICE, exportSPKI, generateDeviceKey, idFromSPKI, importVerifyKey, verifyIdMatchesSPKI, PREFIX_GATEWAY } from "./protocol";

const DB = "eclipse";
const VERSION = 1;

function db(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const r = indexedDB.open(DB, VERSION);
    r.onupgradeneeded = () => {
      const d = r.result;
      if (!d.objectStoreNames.contains("keys")) d.createObjectStore("keys");
      if (!d.objectStoreNames.contains("pins")) d.createObjectStore("pins");
    };
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(r.error);
  });
}

async function tx<T>(store: string, mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T>): Promise<T> {
  const d = await db();
  return new Promise<T>((resolve, reject) => {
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

export interface DeviceIdentity {
  id: string;
  spki: Uint8Array<ArrayBuffer>;
  spkiB64: string;
  privateKey: CryptoKey;
}

interface StoredKey {
  pair: CryptoKeyPair;
  created: number;
}

let cached: Promise<DeviceIdentity> | null = null;

export function loadOrCreateDevice(): Promise<DeviceIdentity> {
  cached ??= (async () => {
    let rec = await tx<StoredKey | undefined>("keys", "readonly", (s) => s.get("device"));
    if (!rec || rec.pair.privateKey.extractable) {
      rec = { pair: await generateDeviceKey(), created: Date.now() };
      await tx("keys", "readwrite", (s) => s.put(rec, "device"));
    }
    const spki = await exportSPKI(rec.pair.publicKey);
    return { id: await idFromSPKI(PREFIX_DEVICE, spki), spki, spkiB64: b64url(spki), privateKey: rec.pair.privateKey };
  })();
  cached.catch(() => (cached = null));
  return cached;
}

/** Replaces the device key (used after this browser's key was revoked). Existing pins are dropped. */
export async function resetDevice(): Promise<DeviceIdentity> {
  await tx("keys", "readwrite", (s) => s.delete("device"));
  await tx("pins", "readwrite", (s) => s.clear());
  cached = null;
  return loadOrCreateDevice();
}

export interface Pin {
  gatewayId: string;
  spki: string; // base64url DER
  role: string;
  cameras: string[];
  pairedAt: number;
}

export async function listPins(): Promise<Pin[]> {
  return tx<Pin[]>("pins", "readonly", (s) => s.getAll() as IDBRequest<Pin[]>);
}

export async function savePin(p: Pin): Promise<void> {
  await tx("pins", "readwrite", (s) => s.put(p, p.gatewayId));
}

export async function removePin(gatewayId: string): Promise<void> {
  await tx("pins", "readwrite", (s) => s.delete(gatewayId));
}

const keyCache = new Map<string, Promise<CryptoKey>>();

/** Returns the pinned verification key for a gateway, re-checking that it matches the gateway id. */
export async function gatewayKey(gatewayId: string): Promise<CryptoKey> {
  let k = keyCache.get(gatewayId);
  if (!k) {
    k = (async () => {
      const p = await tx<Pin | undefined>("pins", "readonly", (s) => s.get(gatewayId));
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

export function forgetGatewayKey(gatewayId: string) {
  keyCache.delete(gatewayId);
}
