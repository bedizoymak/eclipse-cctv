// Secrets at rest: cloud device-session token, cloud URL and pinned gateway keys.
// flutter_secure_storage = Android Keystore-wrapped EncryptedSharedPreferences replacement /
// iOS Keychain (this-device-only, unlocked). Pins are integrity-critical (they are the trust anchor
// for end-to-end verification), so they live here and not in plain preferences.
import 'dart:convert';

import 'package:flutter_secure_storage/flutter_secure_storage.dart';

class Pin {
  Pin({required this.gatewayId, required this.spki, required this.role, required this.cameras, required this.pairedAt});
  factory Pin.fromJson(Map<String, dynamic> j) => Pin(
        gatewayId: j['gateway_id'] as String,
        spki: j['spki'] as String,
        role: j['role'] as String,
        cameras: (j['cameras'] as List<dynamic>? ?? const []).cast<String>(),
        pairedAt: j['paired_at'] as int? ?? 0,
      );
  final String gatewayId;
  final String spki; // base64url DER
  final String role;
  final List<String> cameras;
  final int pairedAt;
  Map<String, Object?> toJson() => {'gateway_id': gatewayId, 'spki': spki, 'role': role, 'cameras': cameras, 'paired_at': pairedAt};
}

class SecureStore {
  SecureStore([FlutterSecureStorage? s])
      : _s = s ??
            const FlutterSecureStorage(
              iOptions: IOSOptions(accessibility: KeychainAccessibility.unlocked_this_device),
            );
  final FlutterSecureStorage _s;

  static const _kToken = 'cloud_token';
  static const _kCloud = 'cloud_url';
  static const _kPins = 'gateway_pins';

  Future<String?> token() => _s.read(key: _kToken);
  Future<void> setToken(String? t) => t == null ? _s.delete(key: _kToken) : _s.write(key: _kToken, value: t);

  Future<String?> cloudUrl() => _s.read(key: _kCloud);
  Future<void> setCloudUrl(String u) => _s.write(key: _kCloud, value: u);

  Future<Map<String, Pin>> pins() async {
    final raw = await _s.read(key: _kPins);
    if (raw == null) return {};
    final m = jsonDecode(raw) as Map<String, dynamic>;
    return m.map((k, v) => MapEntry(k, Pin.fromJson(v as Map<String, dynamic>)));
  }

  Future<void> savePin(Pin p) async {
    final all = await pins();
    all[p.gatewayId] = p;
    await _s.write(key: _kPins, value: jsonEncode(all.map((k, v) => MapEntry(k, v.toJson()))));
  }

  Future<void> removePin(String gatewayId) async {
    final all = await pins()..remove(gatewayId);
    await _s.write(key: _kPins, value: jsonEncode(all.map((k, v) => MapEntry(k, v.toJson()))));
  }

  /// Revocation / sign-out: wipes everything (the hardware key is deleted separately).
  Future<void> wipe() => _s.deleteAll();
}
