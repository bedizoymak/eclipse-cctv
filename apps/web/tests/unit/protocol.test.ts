import { describe, expect, it } from "vitest";
import { createHmac, createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { b64url, base32, concat, unb64url, unbase32, utf8 } from "../../src/lib/encoding";
import {
  PREFIX_DEVICE,
  PREFIX_GATEWAY,
  SIG_DOMAIN,
  SignatureError,
  T,
  checkFresh,
  deviceAuthMessage,
  exportSPKI,
  generateDeviceKey,
  idFromSPKI,
  importVerifyKey,
  newNonce,
  open,
  pairProof,
  parsePairingCode,
  seal,
  verifyAnswer,
  verifyPairResult,
  verifyRevokeReceipt,
  type PairRequest,
  type SessionOffer,
} from "../../src/lib/protocol";

describe("encoding", () => {
  it("base64url matches Go RawURLEncoding (no padding, url alphabet)", () => {
    for (let n = 0; n < 70; n++) {
      const b = new Uint8Array(n).map((_, i) => (i * 37 + n * 11) & 0xff);
      const ref = Buffer.from(b).toString("base64url");
      expect(b64url(b)).toBe(ref);
      expect(Array.from(unb64url(ref))).toEqual(Array.from(b));
    }
  });
  it("accepts padded base64url input (like proto.UnB64)", () => {
    expect(Array.from(unb64url("_-8="))).toEqual([0xff, 0xef]);
  });
  it("rejects invalid base64url", () => {
    expect(() => unb64url("a$b")).toThrow();
    expect(() => unb64url("a")).toThrow();
  });
  it("base32 matches RFC 4648 test vectors (no padding)", () => {
    const v: Array<[string, string]> = [
      ["", ""],
      ["f", "MY"],
      ["fo", "MZXQ"],
      ["foo", "MZXW6"],
      ["foob", "MZXW6YQ"],
      ["fooba", "MZXW6YTB"],
      ["foobar", "MZXW6YTBOI"],
    ];
    for (const [plain, enc] of v) {
      expect(base32(utf8(plain))).toBe(enc);
      expect(new TextDecoder().decode(unbase32(enc.toLowerCase()))).toBe(plain);
    }
  });
});

async function keyPair() {
  const kp = await generateDeviceKey();
  const spki = await exportSPKI(kp.publicKey);
  return { kp, spki };
}

describe("identities", () => {
  it("device keys are non-extractable", async () => {
    const { kp } = await keyPair();
    expect(kp.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("pkcs8", kp.privateKey)).rejects.toThrow();
  });
  it("idFromSPKI = prefix + lower(base32(sha256(spki)))[:32]", async () => {
    const { spki } = await keyPair();
    const h = createHash("sha256").update(spki).digest();
    const id = await idFromSPKI(PREFIX_DEVICE, spki);
    expect(id).toBe("dev_" + base32(h).toLowerCase().slice(0, 32));
    expect(id).toMatch(/^dev_[a-z2-7]{32}$/);
  });
  it("SPKI export is the DER form Go's x509.MarshalPKIXPublicKey produces (91 bytes, P-256 OIDs)", async () => {
    const { spki } = await keyPair();
    expect(spki.length).toBe(91);
    // SEQUENCE { SEQUENCE { id-ecPublicKey, prime256v1 } BIT STRING 04||X||Y }
    expect(b64url(spki.slice(0, 26))).toBe(b64url(Buffer.from("3059301306072a8648ce3d020106082a8648ce3d030107034200", "hex")));
    expect(spki[26]).toBe(0x04);
  });
});

describe("envelopes", () => {
  it("seal/open round trip with domain separation", async () => {
    const { kp } = await keyPair();
    const env = await seal(kp.privateKey, { type: "x", a: 1 });
    expect(env.payload).not.toMatch(/=/);
    expect(env.sig).not.toMatch(/=/);
    expect(unb64url(env.sig).length).toBe(64); // P1363 r||s
    const raw = await open(kp.publicKey, env);
    expect(JSON.parse(new TextDecoder().decode(raw))).toEqual({ type: "x", a: 1 });
  });
  it("verifies P1363 signatures produced by an independent implementation (Node/OpenSSL)", async () => {
    const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const spki = new Uint8Array(publicKey.export({ format: "der", type: "spki" }));
    const payload = utf8(JSON.stringify({ type: T.answer, hello: "world" }));
    const sig = nodeSign("sha256", concat(utf8(SIG_DOMAIN), payload), { key: privateKey, dsaEncoding: "ieee-p1363" });
    const pub = await importVerifyKey(spki);
    const raw = await open(pub, { payload: b64url(payload), sig: b64url(sig) });
    expect(new TextDecoder().decode(raw)).toContain("hello");
    // Without the domain prefix the same key/payload must not verify.
    const sig2 = nodeSign("sha256", payload, { key: privateKey, dsaEncoding: "ieee-p1363" });
    await expect(open(pub, { payload: b64url(payload), sig: b64url(sig2) })).rejects.toBeInstanceOf(SignatureError);
  });
  it("rejects modified payloads, modified signatures and foreign keys", async () => {
    const a = await keyPair();
    const b = await keyPair();
    const env = await seal(a.kp.privateKey, { type: "x", v: "abc" });
    const tampered = { ...env, payload: b64url(utf8(JSON.stringify({ type: "x", v: "abd" }))) };
    await expect(open(a.kp.publicKey, tampered)).rejects.toBeInstanceOf(SignatureError);
    const sig = unb64url(env.sig);
    sig[10] ^= 1;
    await expect(open(a.kp.publicKey, { ...env, sig: b64url(sig) })).rejects.toBeInstanceOf(SignatureError);
    await expect(open(b.kp.publicKey, env)).rejects.toBeInstanceOf(SignatureError);
    await expect(open(a.kp.publicKey, { ...env, sig: env.sig.slice(0, 40) })).rejects.toBeInstanceOf(SignatureError);
    await expect(open(a.kp.publicKey, null)).rejects.toBeInstanceOf(SignatureError);
  });
  it("freshness window is ±60 s and nonces must be 16..64 chars", () => {
    const n = newNonce();
    expect(n.length).toBe(22);
    expect(checkFresh({ ts: 1_000_000, nonce: n }, 1_059_000)).toBeNull();
    expect(checkFresh({ ts: 1_000_000, nonce: n }, 1_061_000)).not.toBeNull();
    expect(checkFresh({ ts: 1_061_000, nonce: n }, 1_000_000)).not.toBeNull();
    expect(checkFresh({ ts: 1_000_000, nonce: "short" }, 1_000_000)).not.toBeNull();
  });
});

describe("session answers", () => {
  const offer = (): SessionOffer => ({ type: T.offer, gw: "gw_" + "a".repeat(32), dev: "dev_" + "b".repeat(32), ts: Date.now(), nonce: newNonce(), mode: "live", cam: "SIM-01", stream: "sub", sdp: "v=0" });
  async function answer(gwKey: CryptoKey, o: SessionOffer, over: Record<string, unknown> = {}) {
    return seal(gwKey, { type: T.answer, gw: o.gw, dev: o.dev, ts: Date.now(), nonce: newNonce(), sid: "s1", req_nonce: o.nonce, sdp: "v=0 answer", ...over });
  }
  it("accepts a bound, fresh answer signed by the pinned key", async () => {
    const g = await keyPair();
    const o = offer();
    const a = await verifyAnswer(g.kp.publicKey, await answer(g.kp.privateKey, o), o, Date.now());
    expect(a.sid).toBe("s1");
  });
  it("rejects answers from another key (MITM), replayed for another offer, for another device, stale or wrong type", async () => {
    const g = await keyPair();
    const evil = await keyPair();
    const o = offer();
    await expect(verifyAnswer(g.kp.publicKey, await answer(evil.kp.privateKey, o), o, Date.now())).rejects.toThrow();
    await expect(verifyAnswer(g.kp.publicKey, await answer(g.kp.privateKey, o, { req_nonce: newNonce() }), o, Date.now())).rejects.toThrow(/not bound/);
    await expect(verifyAnswer(g.kp.publicKey, await answer(g.kp.privateKey, o, { dev: "dev_" + "c".repeat(32) }), o, Date.now())).rejects.toThrow(/not bound/);
    await expect(verifyAnswer(g.kp.publicKey, await answer(g.kp.privateKey, o, { gw: "gw_" + "c".repeat(32) }), o, Date.now())).rejects.toThrow(/not bound/);
    await expect(verifyAnswer(g.kp.publicKey, await answer(g.kp.privateKey, o, { ts: Date.now() - 120_000 }), o, Date.now())).rejects.toThrow(/stale/);
    await expect(verifyAnswer(g.kp.publicKey, await answer(g.kp.privateKey, o, { type: T.pairResult }), o, Date.now())).rejects.toThrow(/not bound/);
  });
});

describe("pairing", () => {
  const secret = new Uint8Array(16).map((_, i) => i + 1);
  it("parses EC1 codes like proto.ParsePairingCode", () => {
    const gw = "gw_" + "q".repeat(32);
    const code = `EC1.${gw}.${base32(secret).toLowerCase()}`;
    const p = parsePairingCode("  " + code + "\n");
    expect(p.gatewayId).toBe(gw);
    expect(Array.from(p.secret)).toEqual(Array.from(secret));
    expect(() => parsePairingCode(code.replace("EC1.", "EC2."))).toThrow(/prefix/);
    expect(() => parsePairingCode(`EC1.gw_short.${base32(secret)}`)).toThrow(/format/);
    expect(() => parsePairingCode(`EC1.${gw}.${base32(secret.slice(0, 10))}`)).toThrow(/secret/);
    expect(() => parsePairingCode(`EC1.${gw}.!!!!`)).toThrow(/secret/);
  });
  it("proof = HMAC-SHA256(secret, 'eclipse-pair-v1\\n' gw '\\n' dev '\\n' spki '\\n' nonce)", async () => {
    const spki = new Uint8Array([1, 2, 3, 0, 255]);
    const ref = createHmac("sha256", Buffer.from(secret))
      .update("eclipse-pair-v1\n")
      .update("gw_x\ndev_y\n")
      .update(Buffer.from(spki))
      .update("\nNONCE")
      .digest();
    expect(b64url(await pairProof(secret, "gw_x", "dev_y", spki, "NONCE"))).toBe(ref.toString("base64url"));
  });
  it("device auth message format matches proto.DeviceAuthMessage", () => {
    expect(new TextDecoder().decode(deviceAuthMessage("n1", "dev_a", 1700000000123))).toBe("eclipse-dev-auth-v1\nn1\ndev_a\n1700000000123");
  });
  it("pins the gateway key only if it matches the code fingerprint and the result is bound", async () => {
    const gwk = await keyPair();
    const gwId = await idFromSPKI(PREFIX_GATEWAY, gwk.spki);
    const code = parsePairingCode(`EC1.${gwId}.${base32(secret).toLowerCase()}`);
    const req: PairRequest = { type: T.pairRequest, gw: gwId, dev: "dev_" + "d".repeat(32), ts: Date.now(), nonce: newNonce(), spki: "x", name: "t", proof: "p" };
    const result = { type: T.pairResult, gw: gwId, dev: req.dev, ts: Date.now(), nonce: newNonce(), gw_spki: b64url(gwk.spki), role: "admin", cameras: ["*"], req_nonce: req.nonce };
    const ok = await verifyPairResult(await seal(gwk.kp.privateKey, result), code, req);
    expect(ok.result.role).toBe("admin");

    // A malicious cloud substitutes its own gateway key: fingerprint mismatch.
    const evil = await keyPair();
    const forged = await seal(evil.kp.privateKey, { ...result, gw_spki: b64url(evil.spki) });
    await expect(verifyPairResult(forged, code, req)).rejects.toThrow(/MITM/);
    // Real key advertised, but signed by someone else.
    const badSig = await seal(evil.kp.privateKey, result);
    await expect(verifyPairResult(badSig, code, req)).rejects.toThrow(/signature/);
    // Replayed result for another request.
    const replay = await seal(gwk.kp.privateKey, { ...result, req_nonce: newNonce() });
    await expect(verifyPairResult(replay, code, req)).rejects.toThrow(/bound/);
  });
  it("revoke receipts must be signed by the pinned gateway and match the request", async () => {
    const g = await keyPair();
    const env = await seal(g.kp.privateKey, { type: T.revokeReceipt, gw: "gw_1", revoked: "dev_2", by: "dev_3", ts: 1, acl_version: 7 });
    expect((await verifyRevokeReceipt(g.kp.publicKey, env, "gw_1", "dev_2", "dev_3")).acl_version).toBe(7);
    await expect(verifyRevokeReceipt(g.kp.publicKey, env, "gw_1", "dev_9", "dev_3")).rejects.toThrow();
    const evil = await keyPair();
    await expect(verifyRevokeReceipt(evil.kp.publicKey, env, "gw_1", "dev_2", "dev_3")).rejects.toThrow();
  });
});
