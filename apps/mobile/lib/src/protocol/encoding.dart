// Byte encodings of the Eclipse wire protocol (must match services/internal/proto):
//   base64url: RFC 4648 §5, no padding on output (Go base64.RawURLEncoding); padded input accepted.
//   base32:    RFC 4648 standard alphabet, no padding; ids and pairing secrets use lower case.
import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));

Uint8List concatBytes(List<List<int>> parts) {
  final b = BytesBuilder(copy: false);
  for (final p in parts) {
    b.add(p);
  }
  return b.toBytes();
}

String b64url(List<int> bytes) => base64Url.encode(bytes).replaceAll('=', '');

Uint8List unb64url(String s) {
  if (!RegExp(r'^[A-Za-z0-9_\-]*={0,2}$').hasMatch(s)) {
    throw const FormatException('invalid base64url');
  }
  final t = s.replaceAll('=', '');
  if (t.length % 4 == 1) throw const FormatException('invalid base64url length');
  return Uint8List.fromList(base64Url.decode(t + '=' * ((4 - t.length % 4) % 4)));
}

const _b32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

String base32NoPad(List<int> bytes) {
  var bits = 0, value = 0;
  final out = StringBuffer();
  for (final byte in bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out.write(_b32[(value >> (bits - 5)) & 31]);
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) out.write(_b32[(value << (5 - bits)) & 31]);
  return out.toString();
}

Uint8List unbase32NoPad(String s) {
  var bits = 0, value = 0;
  final out = <int>[];
  for (final ch in s.toUpperCase().split('')) {
    final v = _b32.indexOf(ch);
    if (v < 0) throw const FormatException('invalid base32');
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      out.add((value >> (bits - 8)) & 0xff);
      bits -= 8;
    }
    value &= (1 << bits) - 1;
  }
  if (value != 0) throw const FormatException('invalid base32 (non-canonical)');
  return Uint8List.fromList(out);
}

bool bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) return false;
  var d = 0;
  for (var i = 0; i < a.length; i++) {
    d |= a[i] ^ b[i];
  }
  return d == 0;
}

final _rng = Random.secure();

/// 16 random bytes, base64url (22 chars) - same as proto.NewNonce.
String newNonce() => b64url(List<int>.generate(16, (_) => _rng.nextInt(256)));
