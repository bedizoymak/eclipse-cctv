// ECDSA signature format conversion. Android Keystore and the iOS Secure Enclave return ASN.1 DER
// (SEQUENCE { INTEGER r, INTEGER s }); the Eclipse protocol (and WebCrypto) uses IEEE P1363 r||s
// with 32-byte big-endian halves for P-256.
import 'dart:typed_data';

const p256FieldBytes = 32;

/// Converts a DER ECDSA signature to 64-byte P1363. Strict: rejects trailing data, bad lengths,
/// non-minimal integers and values longer than 32 bytes.
Uint8List derToP1363(Uint8List der, {int n = p256FieldBytes}) {
  var i = 0;
  int readLen() {
    if (i >= der.length) throw const FormatException('der: truncated');
    final b = der[i++];
    if (b < 0x80) return b;
    final cnt = b & 0x7f;
    if (cnt != 1 || i >= der.length) throw const FormatException('der: unsupported length');
    final l = der[i++];
    if (l < 0x80) throw const FormatException('der: non-minimal length');
    return l;
  }

  Uint8List readInt() {
    if (i >= der.length || der[i++] != 0x02) throw const FormatException('der: expected INTEGER');
    final len = readLen();
    if (len == 0 || i + len > der.length) throw const FormatException('der: bad INTEGER length');
    var v = Uint8List.sublistView(der, i, i + len);
    i += len;
    if (v[0] & 0x80 != 0) throw const FormatException('der: negative INTEGER');
    if (v.length > 1 && v[0] == 0 && v[1] & 0x80 == 0) throw const FormatException('der: non-minimal INTEGER');
    if (v[0] == 0 && v.length > 1) v = Uint8List.sublistView(v, 1);
    if (v.length > n) throw const FormatException('der: INTEGER too large');
    final out = Uint8List(n);
    out.setRange(n - v.length, n, v);
    return out;
  }

  if (der.isEmpty || der[i++] != 0x30) throw const FormatException('der: expected SEQUENCE');
  final seqLen = readLen();
  if (i + seqLen != der.length) throw const FormatException('der: trailing data');
  final r = readInt();
  final s = readInt();
  if (i != der.length) throw const FormatException('der: trailing data');
  return Uint8List.fromList([...r, ...s]);
}

/// Converts 64-byte P1363 to DER (used by tests and for interop checks).
Uint8List p1363ToDer(Uint8List sig, {int n = p256FieldBytes}) {
  if (sig.length != 2 * n) throw const FormatException('p1363: bad length');
  List<int> enc(Uint8List v) {
    var j = 0;
    while (j < v.length - 1 && v[j] == 0) {
      j++;
    }
    final body = <int>[if (v[j] & 0x80 != 0) 0, ...v.sublist(j)];
    return [0x02, body.length, ...body];
  }

  final r = enc(Uint8List.sublistView(sig, 0, n));
  final s = enc(Uint8List.sublistView(sig, n));
  final body = [...r, ...s];
  return Uint8List.fromList([0x30, if (body.length >= 0x80) 0x81, body.length, ...body]);
}
