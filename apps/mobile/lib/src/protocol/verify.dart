// Gateway signature VERIFICATION with pointycastle (verify only - the device never holds a
// software private key; see lib/src/keystore/device_key.dart).
import 'dart:typed_data';

import 'package:pointycastle/export.dart';

import 'encoding.dart';

/// DER prefix of a P-256 SubjectPublicKeyInfo with an uncompressed point (RFC 5480):
/// SEQUENCE{ SEQUENCE{ id-ecPublicKey, prime256v1 }, BIT STRING(0 unused bits) 04||X||Y }.
final Uint8List p256SpkiPrefix = Uint8List.fromList([
  0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, //
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
]);

/// Wraps a 65-byte uncompressed point (iOS SecKeyCopyExternalRepresentation) as SPKI DER.
Uint8List spkiFromUncompressedPoint(Uint8List point) {
  if (point.length != 65 || point[0] != 0x04) throw const FormatException('not an uncompressed P-256 point');
  return Uint8List.fromList([...p256SpkiPrefix, ...point]);
}

/// Strictly parses a P-256 SPKI (exactly the RFC 5480 encoding produced by Go x509, WebCrypto,
/// Android Keystore and our iOS wrapper). Anything else is rejected, like proto.ParseSPKI.
ECPublicKey parseP256Spki(Uint8List spki) {
  if (spki.length != p256SpkiPrefix.length + 65 ||
      !bytesEqual(Uint8List.sublistView(spki, 0, p256SpkiPrefix.length), p256SpkiPrefix)) {
    throw const FormatException('unsupported public key (P-256 SPKI required)');
  }
  final point = Uint8List.sublistView(spki, p256SpkiPrefix.length);
  if (point[0] != 0x04) throw const FormatException('compressed points not accepted');
  final domain = ECCurve_secp256r1();
  final q = domain.curve.decodePoint(point);
  if (q == null || q.isInfinity) throw const FormatException('invalid point');
  return ECPublicKey(q, domain);
}

BigInt _toBig(List<int> b) {
  var r = BigInt.zero;
  for (final x in b) {
    r = (r << 8) | BigInt.from(x);
  }
  return r;
}

/// Verifies an ECDSA-P256-SHA256 P1363 (r||s) signature.
bool verifyP1363(ECPublicKey pub, Uint8List msg, Uint8List sig) {
  if (sig.length != 64) return false;
  final r = _toBig(sig.sublist(0, 32));
  final s = _toBig(sig.sublist(32));
  final n = pub.parameters!.n;
  if (r <= BigInt.zero || s <= BigInt.zero || r >= n || s >= n) return false;
  final v = ECDSASigner(SHA256Digest())..init(false, PublicKeyParameter<ECPublicKey>(pub));
  try {
    return v.verifySignature(msg, ECSignature(r, s));
  } catch (_) {
    return false;
  }
}
