// Cross-language test vectors produced by the Go implementation
// (services/internal/proto/testdata/vectors.json, checked by proto/vectors_test.go).
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { verify as nodeVerify, createPublicKey } from "node:crypto";
import { describe, expect, it } from "vitest";
import { b64url, unb64url, utf8, fromUtf8, bytesEqual } from "../../src/lib/encoding";
import { SIG_DOMAIN, deviceAuthMessage, idFromSPKI, importVerifyKey, open, pairProof, parsePairingCode, seal, verifyP1363 } from "../../src/lib/protocol";

const path = fileURLToPath(new URL("../../../../services/internal/proto/testdata/vectors.json", import.meta.url));
const have = existsSync(path);
if (!have) console.warn(`[vectors] ${path} not found — cross-language vector tests SKIPPED`);

interface Key {
  label: string;
  prefix: string;
  pkcs8_b64: string;
  spki_b64url: string;
  id: string;
}
interface EnvVec {
  comment: string;
  signer: string;
  payload_text: string;
  envelope: { payload: string; sig: string };
  signing_input_b64url: string;
}
interface Vectors {
  keys: Key[];
  envelopes: EnvVec[];
  bad_envelopes: EnvVec[];
  pair: { secret_b64url: string; code: string; gateway_id: string; device_id: string; device_spki_b64url: string; nonce: string; mac_input_b64url: string; proof_b64url: string };
  auth: Array<{ kind: string; nonce: string; id: string; ts: number; message_b64url: string; sig_b64url: string; signer: string }>;
}

const V: Vectors = have ? JSON.parse(readFileSync(path, "utf8")) : ({ keys: [], envelopes: [], bad_envelopes: [], auth: [] } as unknown as Vectors);
const key = (label: string) => V.keys.find((k) => k.label === label)!;

describe.skipIf(!have)("Go ↔ TypeScript protocol vectors", () => {
  it("self-certifying ids match", async () => {
    for (const k of V.keys) expect(await idFromSPKI(k.prefix, unb64url(k.spki_b64url))).toBe(k.id);
  });

  it("valid Go envelopes verify over the exact payload bytes", async () => {
    for (const e of V.envelopes) {
      const pub = await importVerifyKey(unb64url(key(e.signer).spki_b64url));
      const raw = await open(pub, e.envelope);
      expect(fromUtf8(raw)).toBe(e.payload_text);
      expect(b64url(raw.length ? new Uint8Array([...utf8(SIG_DOMAIN), ...raw]) : utf8(SIG_DOMAIN))).toBe(e.signing_input_b64url);
    }
  });

  it("bad Go envelopes are rejected", async () => {
    for (const e of V.bad_envelopes) {
      const verifier = e.comment.includes("against gateway key") ? "gateway" : e.signer;
      const pub = await importVerifyKey(unb64url(key(verifier).spki_b64url));
      await expect(open(pub, e.envelope), e.comment).rejects.toThrow();
    }
  });

  it("pairing code and proof match", async () => {
    const p = V.pair;
    const code = parsePairingCode(p.code);
    expect(code.gatewayId).toBe(p.gateway_id);
    expect(b64url(code.secret)).toBe(p.secret_b64url);
    const proof = await pairProof(code.secret, p.gateway_id, p.device_id, unb64url(p.device_spki_b64url), p.nonce);
    expect(b64url(proof)).toBe(p.proof_b64url);
  });

  it("auth messages match and Go signatures verify", async () => {
    for (const a of V.auth) {
      const msg = unb64url(a.message_b64url);
      if (a.kind === "device") expect(bytesEqual(deviceAuthMessage(a.nonce, a.id, a.ts), msg)).toBe(true);
      else expect(fromUtf8(msg)).toBe(`eclipse-gw-auth-v1\n${a.nonce}\n${a.id}\n${a.ts}`);
      const pub = await importVerifyKey(unb64url(key(a.signer).spki_b64url));
      expect(await verifyP1363(pub, msg, unb64url(a.sig_b64url))).toBe(true);
    }
  });

  it("envelopes sealed by WebCrypto with the vector key verify with an independent verifier", async () => {
    const k = key("device");
    const priv = await crypto.subtle.importKey("pkcs8", Buffer.from(k.pkcs8_b64, "base64"), { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
    const env = await seal(priv, { type: "session.close", gw: key("gateway").id, dev: k.id, ts: 1, nonce: "AAECAwQFBgcICQoLDA0ODw", sid: "s1" });
    const spki = createPublicKey({ key: Buffer.from(unb64url(k.spki_b64url)), format: "der", type: "spki" });
    const input = Buffer.concat([Buffer.from(SIG_DOMAIN), Buffer.from(unb64url(env.payload))]);
    expect(nodeVerify("sha256", input, { key: spki, dsaEncoding: "ieee-p1363" }, Buffer.from(unb64url(env.sig)))).toBe(true);
  });
});
