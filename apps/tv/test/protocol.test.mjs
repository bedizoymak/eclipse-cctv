// Runs the TV protocol module (js/protocol.js, plain WebCrypto) under Node's WebCrypto against the
// Go-generated cross-language vectors. Run: node --test apps/tv/test/
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

import { b64url, base32, concat, unb64url, unbase32, utf8 } from "../js/encoding.js";
import {
  SIG_DOMAIN, VerificationError, checkFresh, deviceAuthMessage, idFromSPKI, importVerifyKey, openJSON,
  pairProof, parsePairingCode, verifyAnswer, verifyP1363,
} from "../js/protocol.js";

const here = dirname(fileURLToPath(import.meta.url));
const vecPath = join(here, "../../../services/internal/proto/testdata/vectors.json");
const V = existsSync(vecPath) ? JSON.parse(readFileSync(vecPath, "utf8")) : null;
const skip = V ? false : "vectors.json not found";
const key = (label) => V.keys.find((k) => k.label === label);

test("base64url / base32", () => {
  assert.equal(b64url(new Uint8Array([0xfb, 0xff])), "-_8");
  assert.deepEqual(Array.from(unb64url("-_8=")), [0xfb, 0xff]);
  assert.equal(base32(utf8("foobar")), "MZXW6YTBOI");
  assert.throws(() => unbase32("MZXW6YTBOJ"));
});

test("freshness window", () => {
  const n = 1796850000000;
  assert.equal(checkFresh({ ts: n - 60000, nonce: "AAECAwQFBgcICQoLDA0ODw" }, n), null);
  assert.notEqual(checkFresh({ ts: n + 60001, nonce: "AAECAwQFBgcICQoLDA0ODw" }, n), null);
});

test("ids from SPKI", { skip }, async () => {
  for (const k of V.keys) assert.equal(await idFromSPKI(k.prefix, unb64url(k.spki_b64url)), k.id);
});

test("envelopes verify; bad envelopes rejected", { skip }, async () => {
  for (const e of V.envelopes) {
    const pub = await importVerifyKey(unb64url(key(e.signer).spki_b64url));
    assert.deepEqual(await openJSON(pub, e.envelope), JSON.parse(e.payload_text));
    assert.deepEqual(Array.from(concat(utf8(SIG_DOMAIN), unb64url(e.envelope.payload))), Array.from(unb64url(e.signing_input_b64url)));
  }
  for (const e of V.bad_envelopes) {
    const pub = await importVerifyKey(unb64url(key(e.signer).spki_b64url));
    await assert.rejects(openJSON(pub, e.envelope), VerificationError, e.comment);
  }
});

test("pairing code + proof", { skip }, async () => {
  const p = V.pair;
  const c = parsePairingCode(p.code);
  assert.equal(c.gatewayId, p.gateway_id);
  assert.equal(b64url(c.secret), p.secret_b64url);
  assert.equal(b64url(await pairProof(c.secret, p.gateway_id, p.device_id, unb64url(p.device_spki_b64url), p.nonce)), p.proof_b64url);
});

test("device auth message + signature", { skip }, async () => {
  const a = V.auth.find((x) => x.kind === "device");
  const msg = deviceAuthMessage(a.nonce, a.id, a.ts);
  assert.equal(b64url(msg), a.message_b64url);
  const pub = await importVerifyKey(unb64url(key("device").spki_b64url));
  assert.equal(await verifyP1363(pub, msg, unb64url(a.sig_b64url)), true);
});

test("answer binding and freshness", { skip }, async () => {
  const e = V.envelopes.find((x) => x.signer === "gateway");
  const p = JSON.parse(e.payload_text);
  const pub = await importVerifyKey(unb64url(key("gateway").spki_b64url));
  const offer = { nonce: p.req_nonce, gw: p.gw, dev: p.dev };
  assert.equal((await verifyAnswer(pub, e.envelope, offer, p.ts)).sid, p.sid);
  await assert.rejects(verifyAnswer(pub, e.envelope, { ...offer, nonce: "x".repeat(22) }, p.ts), VerificationError);
  await assert.rejects(verifyAnswer(pub, e.envelope, offer, p.ts + 61000), VerificationError);
  const other = await importVerifyKey(unb64url(key("device").spki_b64url));
  await assert.rejects(verifyAnswer(other, e.envelope, offer, p.ts), VerificationError);
});
