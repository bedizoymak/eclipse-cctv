// Same-origin JSON API client. Authentication is the HttpOnly SameSite=Strict session cookie set
// by the cloud after a passkey ceremony; the cloud also checks the Origin header (sent by the browser).
import { b64url, unb64url } from "./encoding";
import type { Envelope } from "./protocol";

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = "ApiError";
  }
}

export async function api<T = unknown>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const res = await fetch(path, {
    method,
    credentials: "same-origin",
    headers: body !== undefined ? { "Content-Type": "application/json" } : undefined,
    body: body !== undefined ? JSON.stringify(body) : undefined,
    cache: "no-store",
    signal,
  });
  const text = await res.text();
  let data: unknown = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    /* non-JSON */
  }
  if (!res.ok) {
    const msg = (data as { error?: string } | null)?.error ?? `HTTP ${res.status}`;
    throw new ApiError(res.status, msg);
  }
  return data as T;
}

// ---- clock ----
let clockOffset = 0;
const MAX_CLOCK_OFFSET_MS = 30_000;

export async function syncClock(): Promise<void> {
  try {
    const t0 = performance.now();
    const r = await api<{ now_ms: number }>("GET", "/api/time");
    const rtt = performance.now() - t0;
    const off = r.now_ms + rtt / 2 - Date.now();
    // The cloud is untrusted: adopt its clock only to fix small drift. A large offset would let a
    // malicious cloud pre-date or post-date our signed offers (review 02 N-10).
    clockOffset = Math.abs(off) < 1000 || Math.abs(off) > MAX_CLOCK_OFFSET_MS ? 0 : off;
  } catch {
    clockOffset = 0;
  }
}

export const now = () => Math.round(Date.now() + clockOffset);
export const getClockOffset = () => clockOffset;

// ---- typed endpoints ----
export interface User {
  id: string;
  email: string;
  display_name: string;
  role: "owner" | "member";
  account_id: string;
}
export interface Me {
  user: User;
  session_kind: "passkey" | "device";
  device_id: string;
}
export interface CloudGateway {
  id: string;
  name: string;
  version: string;
  created_at: string;
  last_seen: string | null;
  online: boolean;
}
export interface CloudDevice {
  id: string;
  name: string;
  kind: string;
  created_at: string;
  revoked_at: string | null;
  last_seen: string | null;
  owner: string;
}
export interface AuditEntry {
  id: number;
  at: string;
  actor: string;
  action: string;
  target: string;
  detail: string;
  ip: string;
}
export interface IceServer {
  urls: string[];
  username?: string;
  credential?: string;
}

export const cloud = {
  setupStatus: () => api<{ needs_setup: boolean }>("GET", "/api/setup/status"),
  me: () => api<Me>("GET", "/api/me"),
  logout: () => api("POST", "/api/logout", {}),
  gateways: () => api<CloudGateway[]>("GET", "/api/gateways"),
  devices: () => api<CloudDevice[]>("GET", "/api/devices"),
  revokeDevice: (id: string) => api<{ revoked: string; gateways_notified: number; gateway_confirmation: string }>("DELETE", `/api/devices/${encodeURIComponent(id)}`),
  registerDevice: (spki: string, name: string) => api<{ id: string }>("POST", "/api/devices", { spki, name, kind: "browser" }),
  createInvite: () => api<{ token: string; expires_in_s: number }>("POST", "/api/invites", {}),
  createDeviceLink: () => api<{ code: string; expires_in_s: number }>("POST", "/api/device-links", {}),
  audit: () => api<{ entries: AuditEntry[]; chain_ok: boolean; chain_length: number; first_broken_id: number }>("GET", "/api/audit"),
  ice: () => api<{ ice_servers: IceServer[]; ttl_s: number }>("GET", "/api/ice"),
  signal: (gw: string, kind: "signal" | "pair" | "close", env: Envelope, signal?: AbortSignal) =>
    api<{ env: Envelope | null }>("POST", `/api/gateways/${encodeURIComponent(gw)}/${kind}`, { env }, signal),
};

// ---- WebAuthn (JSON <-> binary conversion of go-webauthn options) ----

type Json = Record<string, unknown>;

function toCreationOptions(o: Json): PublicKeyCredentialCreationOptions {
  const pk = (o.publicKey ?? o) as Json;
  const user = pk.user as Json;
  return {
    ...(pk as object),
    challenge: unb64url(pk.challenge as string),
    user: { ...(user as object), id: unb64url(user.id as string) } as unknown as PublicKeyCredentialUserEntity,
    excludeCredentials: ((pk.excludeCredentials as Json[] | undefined) ?? []).map((c) => ({ ...(c as object), id: unb64url(c.id as string) }) as unknown as PublicKeyCredentialDescriptor),
  } as unknown as PublicKeyCredentialCreationOptions;
}

function toRequestOptions(o: Json): PublicKeyCredentialRequestOptions {
  const pk = (o.publicKey ?? o) as Json;
  return {
    ...(pk as object),
    challenge: unb64url(pk.challenge as string),
    allowCredentials: ((pk.allowCredentials as Json[] | undefined) ?? []).map((c) => ({ ...(c as object), id: unb64url(c.id as string) }) as unknown as PublicKeyCredentialDescriptor),
  } as unknown as PublicKeyCredentialRequestOptions;
}

function credentialJSON(c: PublicKeyCredential): Json {
  const r = c.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: b64url(r.clientDataJSON) };
  if ("attestationObject" in r && r.attestationObject) {
    response.attestationObject = b64url(r.attestationObject);
    if (typeof r.getTransports === "function") response.transports = r.getTransports();
  } else {
    response.authenticatorData = b64url(r.authenticatorData);
    response.signature = b64url(r.signature);
    if (r.userHandle) response.userHandle = b64url(r.userHandle);
  }
  return {
    id: c.id,
    rawId: b64url(c.rawId),
    type: c.type,
    response,
    clientExtensionResults: c.getClientExtensionResults(),
    authenticatorAttachment: c.authenticatorAttachment ?? undefined,
  };
}

export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;
}

/** Runs setup (first owner) or invite registration with a new passkey. */
export async function registerPasskey(kind: "setup" | "invite", token: string, email: string, displayName: string, accountName?: string): Promise<{ user: User }> {
  const base = kind === "setup" ? "/api/setup" : "/api/register";
  const begin = await api<{ ceremony: string; options: Json }>("POST", `${base}/begin`, {
    token: token.trim(),
    email: email.trim(),
    display_name: displayName.trim(),
    account_name: (accountName ?? "").trim(),
  });
  const cred = (await navigator.credentials.create({ publicKey: toCreationOptions(begin.options) })) as PublicKeyCredential | null;
  if (!cred) throw new Error("passkey creation cancelled");
  return api("POST", `${base}/finish`, { ceremony: begin.ceremony, credential: credentialJSON(cred) });
}

/** Discoverable passkey login. */
export async function loginPasskey(): Promise<{ user: User }> {
  const begin = await api<{ ceremony: string; options: Json }>("POST", "/api/login/begin", {});
  const cred = (await navigator.credentials.get({ publicKey: toRequestOptions(begin.options), mediation: "optional" })) as PublicKeyCredential | null;
  if (!cred) throw new Error("passkey login cancelled");
  return api("POST", "/api/login/finish", { ceremony: begin.ceremony, credential: credentialJSON(cred) });
}

export const _test = { toCreationOptions, toRequestOptions };
