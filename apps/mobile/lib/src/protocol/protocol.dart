// Eclipse wire protocol (mirror of services/internal/proto and services/internal/client).
// No custom cryptography: ECDSA P-256/SHA-256 (P1363 signatures), HMAC-SHA256, SHA-256.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as c;
import 'package:pointycastle/export.dart' show ECPublicKey;

import 'encoding.dart';
import 'verify.dart';

const prefixGateway = 'gw_';
const prefixDevice = 'dev_';
const idHashChars = 32;
const sigDomain = 'eclipse-env-v1\n';
const maxClockSkewMs = 60000;
const maxEnvelopePayload = 256 * 1024;

abstract final class MsgType {
  static const offer = 'session.offer';
  static const answer = 'session.answer';
  static const close = 'session.close';
  static const pairRequest = 'pair.request';
  static const pairResult = 'pair.result';
  static const revokeReceipt = 'revoke.receipt';
}

class ProtocolException implements Exception {
  ProtocolException(this.message);
  final String message;
  @override
  String toString() => message;
}

/// proto.IDFromSPKI: prefix + lower(base32(SHA-256(spki)))[:32].
String idFromSpki(String prefix, List<int> spki) =>
    prefix + base32NoPad(c.sha256.convert(spki).bytes).toLowerCase().substring(0, idHashChars);

bool idMatchesSpki(String prefix, String id, List<int> spki) => idFromSpki(prefix, spki) == id;

class Envelope {
  Envelope(this.payload, this.sig);
  factory Envelope.fromJson(Object? j) {
    if (j is! Map<String, dynamic> || j['payload'] is! String || j['sig'] is! String) {
      throw ProtocolException('envelope: missing');
    }
    return Envelope(j['payload'] as String, j['sig'] as String);
  }
  final String payload; // base64url (no padding) of the exact JSON bytes that were signed
  final String sig; // base64url P1363
  Map<String, String> toJson() => {'payload': payload, 'sig': sig};
}

/// A signer that produces a P1363 signature over [msg] (the hardware keystore in production).
typedef P1363Signer = Future<Uint8List> Function(Uint8List msg);

/// proto.Seal: signature over sigDomain || payload-bytes.
Future<Envelope> seal(P1363Signer sign, Map<String, Object?> payload) async {
  final raw = utf8Bytes(jsonEncode(payload));
  final sig = await sign(concatBytes([utf8Bytes(sigDomain), raw]));
  if (sig.length != 64) throw ProtocolException('signer returned a non-P1363 signature');
  return Envelope(b64url(raw), b64url(sig));
}

/// proto.Open: verifies BEFORE any parsing and returns the raw payload bytes.
Uint8List openEnvelope(ECPublicKey pub, Envelope env) {
  if (env.payload.length > maxEnvelopePayload) throw ProtocolException('envelope: payload too large');
  final Uint8List raw, sig;
  try {
    raw = unb64url(env.payload);
    sig = unb64url(env.sig);
  } on FormatException {
    throw ProtocolException('envelope: encoding');
  }
  if (!verifyP1363(pub, concatBytes([utf8Bytes(sigDomain), raw]), sig)) {
    throw ProtocolException('envelope: bad signature');
  }
  return raw;
}

Map<String, dynamic> openJson(ECPublicKey pub, Envelope env) {
  final v = jsonDecode(utf8.decode(openEnvelope(pub, env)));
  if (v is! Map<String, dynamic>) throw ProtocolException('envelope: payload is not an object');
  return v;
}

/// Unauthenticated peek - only to locate a key; callers MUST verify afterwards.
Map<String, dynamic> peekPayload(Envelope env) {
  final v = jsonDecode(utf8.decode(unb64url(env.payload)));
  if (v is! Map<String, dynamic>) throw ProtocolException('envelope: payload is not an object');
  return v;
}

/// Header.CheckFresh.
String? checkFresh(Map<String, dynamic> h, int nowMs) {
  final ts = h['ts'];
  if (ts is! int || (nowMs - ts).abs() > maxClockSkewMs) return 'stale or future timestamp';
  final n = h['nonce'];
  if (n is! String || n.length < 16 || n.length > 64) return 'invalid nonce';
  return null;
}

// ---- pairing ----

class PairingCode {
  PairingCode(this.gatewayId, this.secret);
  final String gatewayId;
  final Uint8List secret;
}

/// proto.ParsePairingCode: EC1.<gw_id>.<lower base32 of 16 random bytes>.
PairingCode parsePairingCode(String input) {
  final s = input.trim();
  if (!s.startsWith('EC1.')) throw ProtocolException('pairing code: bad prefix');
  final parts = s.substring(4).split('.');
  if (parts.length != 2 || !parts[0].startsWith(prefixGateway) || parts[0].length != prefixGateway.length + idHashChars) {
    throw ProtocolException('pairing code: bad format');
  }
  final Uint8List secret;
  try {
    secret = unbase32NoPad(parts[1]);
  } on FormatException {
    throw ProtocolException('pairing code: bad secret');
  }
  if (secret.length != 16) throw ProtocolException('pairing code: bad secret');
  return PairingCode(parts[0], secret);
}

/// proto.PairProof = HMAC-SHA256(secret, "eclipse-pair-v1\n" | gw "\n" dev "\n" | spki | "\n" nonce).
Uint8List pairProof(Uint8List secret, String gatewayId, String deviceId, List<int> spki, String nonce) {
  final msg = concatBytes([utf8Bytes('eclipse-pair-v1\n'), utf8Bytes('$gatewayId\n$deviceId\n'), spki, utf8Bytes('\n$nonce')]);
  return Uint8List.fromList(c.Hmac(c.sha256, secret).convert(msg).bytes);
}

/// proto.DeviceAuthMessage: "eclipse-dev-auth-v1\n" + nonce + "\n" + deviceId + "\n" + decimal(ts).
Uint8List deviceAuthMessage(String nonce, String deviceId, int ts) =>
    utf8Bytes('eclipse-dev-auth-v1\n$nonce\n$deviceId\n$ts');

class PairOutcome {
  PairOutcome(this.gatewayId, this.gatewaySpki, this.role, this.cameras);
  final String gatewayId;
  final Uint8List gatewaySpki;
  final String role;
  final List<String> cameras;
}

/// Verifies a PairResult exactly like client.Pair: the gateway SPKI must hash to the gateway id
/// from the out-of-band pairing code, the envelope must verify with that key, and the result must
/// be bound to our request (nonce, device id, gateway id).
PairOutcome verifyPairResult(Envelope env, PairingCode code, Map<String, Object?> request) {
  final unverified = peekPayload(env);
  final gspkiB64 = unverified['gw_spki'];
  if (gspkiB64 is! String) {
    throw ProtocolException('pairing rejected: ${unverified['error'] ?? 'no gateway key'}');
  }
  final gspki = unb64url(gspkiB64);
  if (!idMatchesSpki(prefixGateway, code.gatewayId, gspki)) {
    throw ProtocolException('pairing: gateway key does not match pairing code (possible MITM)');
  }
  final Map<String, dynamic> res;
  try {
    res = openJson(parseP256Spki(gspki), env);
  } on Object {
    throw ProtocolException('pairing: bad gateway signature');
  }
  if (res['type'] != MsgType.pairResult ||
      res['req_nonce'] != request['nonce'] ||
      res['dev'] != request['dev'] ||
      res['gw'] != code.gatewayId) {
    throw ProtocolException('pairing: result not bound to request');
  }
  final cams = (res['cameras'] as List<dynamic>?)?.whereType<String>().toList() ?? const <String>[];
  return PairOutcome(code.gatewayId, gspki, (res['role'] as String?) ?? 'viewer', cams);
}

/// Verifies a signed session answer: pinned key, bound to our offer nonce, fresh.
Map<String, dynamic> verifyAnswer(ECPublicKey pinned, Envelope env, Map<String, Object?> offer, int nowMs) {
  final ans = openJson(pinned, env); // verify BEFORE use
  if (ans['type'] != MsgType.answer || ans['req_nonce'] != offer['nonce'] || ans['gw'] != offer['gw'] || ans['dev'] != offer['dev']) {
    throw ProtocolException('answer not bound to this offer');
  }
  final stale = checkFresh(ans, nowMs);
  if (stale != null) throw ProtocolException(stale);
  if (ans['sdp'] is! String || (ans['sdp'] as String).isEmpty) throw ProtocolException('answer without SDP');
  return ans;
}

/// Verifies a gateway-signed revocation receipt (devices.revoke RPC).
Map<String, dynamic> verifyRevokeReceipt(ECPublicKey pinned, Envelope env, String gw, String revoked, String by) {
  final r = openJson(pinned, env);
  if (r['type'] != MsgType.revokeReceipt || r['gw'] != gw || r['revoked'] != revoked || r['by'] != by) {
    throw ProtocolException('receipt does not match request');
  }
  return r;
}

/// Returns the verification key for a pinned gateway, re-checking it against the gateway id.
ECPublicKey pinnedGatewayKey(String gatewayId, String spkiB64) {
  final spki = unb64url(spkiB64);
  if (!idMatchesSpki(prefixGateway, gatewayId, spki)) throw ProtocolException('pinned key does not match gateway id');
  return parseP256Spki(spki);
}
