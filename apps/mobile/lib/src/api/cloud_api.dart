// Cloud REST client for a linked mobile device (Bearer device session, no cookies, no Origin).
// The cloud is untrusted for media and authorisation: everything security-relevant it relays
// (pairing results, session answers) is verified against gateway keys pinned on this device.
import 'dart:async';
import 'dart:convert';

import 'package:http/http.dart' as http;

import '../keystore/device_key.dart';
import '../protocol/encoding.dart';
import '../protocol/protocol.dart';

class ApiException implements Exception {
  ApiException(this.status, this.message);
  final int status;
  final String message;
  @override
  String toString() => 'HTTP $status: $message';
}

/// Raised when the cloud rejects the device session or the device itself (revoked/unknown).
class DeviceRevokedException implements Exception {
  @override
  String toString() => 'this device was revoked or signed out';
}

class IceServer {
  IceServer(this.urls, this.username, this.credential);
  final List<String> urls;
  final String? username;
  final String? credential;
  Map<String, Object?> toWebRtc() => {
        'urls': urls,
        if (username != null && username!.isNotEmpty) 'username': username,
        if (credential != null && credential!.isNotEmpty) 'credential': credential,
      };
}

class CloudApi {
  CloudApi(String base, {http.Client? client})
      : base = base.replaceAll(RegExp(r'/+$'), ''),
        _http = client ?? http.Client();

  final String base;
  final http.Client _http;
  String? token;
  int _clockOffsetMs = 0;

  int now() => DateTime.now().millisecondsSinceEpoch + _clockOffsetMs;

  Future<Object?> call(String method, String path, [Object? body]) async {
    final uri = Uri.parse(base + path);
    if (!(uri.scheme == 'https' || (uri.scheme == 'http' && _isLocal(uri.host)))) {
      throw ApiException(0, 'cloud URL must use https');
    }
    final req = http.Request(method, uri)
      ..headers['Content-Type'] = 'application/json'
      ..headers['Accept'] = 'application/json';
    if (token != null) req.headers['Authorization'] = 'Bearer $token';
    if (body != null) req.body = jsonEncode(body);
    final res = await http.Response.fromStream(await _http.send(req).timeout(const Duration(seconds: 30)));
    Object? data;
    try {
      data = res.body.isEmpty ? null : jsonDecode(res.body);
    } on FormatException {
      data = null;
    }
    if (res.statusCode ~/ 100 != 2) {
      final msg = data is Map<String, dynamic> ? (data['error'] as String? ?? '') : '';
      throw ApiException(res.statusCode, msg);
    }
    return data;
  }

  static bool _isLocal(String h) => h == 'localhost' || h == '127.0.0.1' || h.startsWith('10.') || h.startsWith('192.168.');

  Future<void> syncClock() async {
    try {
      final sw = Stopwatch()..start();
      final r = await call('GET', '/api/time') as Map<String, dynamic>;
      final srv = (r['now_ms'] as int) + sw.elapsedMilliseconds ~/ 2;
      final off = srv - DateTime.now().millisecondsSinceEpoch;
      _clockOffsetMs = off.abs() < 1000 ? 0 : off;
    } on Object {
      _clockOffsetMs = 0;
    }
  }

  /// client.RedeemLink: proof of key possession bound to the one-time link code.
  Future<String> redeemLink(DeviceKey key, String code, String name) async {
    final ts = now();
    final sig = await key.sign(deviceAuthMessage(code.trim(), key.id, ts));
    final r = await call('POST', '/api/device-links/redeem', {
      'spki': key.spkiB64,
      'name': name,
      'kind': 'mobile',
      'code': code.trim(),
      'ts': ts,
      'sig': b64url(sig),
    }) as Map<String, dynamic>;
    token = r['token'] as String;
    return token!;
  }

  /// client.Login: challenge / response with the device key (device sessions last 30 min).
  Future<String> login(DeviceKey key) async {
    final ch = await call('POST', '/api/device-auth/challenge', <String, Object?>{}) as Map<String, dynamic>;
    final nonce = ch['nonce'] as String;
    final ts = now();
    final sig = await key.sign(deviceAuthMessage(nonce, key.id, ts));
    try {
      final r = await call('POST', '/api/device-auth/verify', {'device_id': key.id, 'nonce': nonce, 'ts': ts, 'sig': b64url(sig)})
          as Map<String, dynamic>;
      token = r['token'] as String;
      return token!;
    } on ApiException catch (e) {
      if (e.status == 403 && e.message == 'unknown device') throw DeviceRevokedException();
      rethrow;
    }
  }

  /// Authenticated call that maps 401 to [DeviceRevokedException] after one re-login attempt.
  Future<Object?> authed(DeviceKey key, String method, String path, [Object? body]) async {
    try {
      return await call(method, path, body);
    } on ApiException catch (e) {
      if (e.status != 401) rethrow;
      await login(key); // expired 30-min device session -> new one; revoked -> throws
      try {
        return await call(method, path, body);
      } on ApiException catch (e2) {
        if (e2.status == 401) throw DeviceRevokedException();
        rethrow;
      }
    }
  }

  Future<List<Map<String, dynamic>>> gateways(DeviceKey key) async =>
      ((await authed(key, 'GET', '/api/gateways')) as List<dynamic>).cast<Map<String, dynamic>>();

  Future<List<IceServer>> ice(DeviceKey key) async {
    final r = await authed(key, 'GET', '/api/ice') as Map<String, dynamic>;
    return (r['ice_servers'] as List<dynamic>).cast<Map<String, dynamic>>().map((s) {
      return IceServer((s['urls'] as List<dynamic>).cast<String>(), s['username'] as String?, s['credential'] as String?);
    }).toList();
  }

  /// POST /api/gateways/{id}/signal|pair|close with a device-signed envelope; returns the
  /// gateway's (still unverified) envelope.
  Future<Envelope?> signal(DeviceKey key, String gatewayId, String kind, Envelope env) async {
    final r = await authed(key, 'POST', '/api/gateways/$gatewayId/$kind', {'env': env.toJson()});
    if (r is Map<String, dynamic> && r['env'] != null) return Envelope.fromJson(r['env']);
    return null;
  }
}
