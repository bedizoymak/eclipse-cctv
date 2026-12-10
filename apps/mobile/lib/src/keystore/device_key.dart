// Hardware-backed device identity (supervisor finding F-02).
//
// The private key is generated INSIDE the Android Keystore (StrongBox when available) or the
// iOS Secure Enclave, is non-exportable, and never exists in Dart memory. Dart only receives the
// public key and DER signatures, which are converted to the protocol's P1363 format here.
//
// Key use is bound to user authentication where the platform supports it:
//  * Android: setUserAuthenticationParameters(300 s, BIOMETRIC_STRONG | DEVICE_CREDENTIAL),
//    invalidated when new biometrics are enrolled. A successful unlock (local_auth BiometricPrompt)
//    authorises signing for 5 minutes.
//  * iOS: SecAccessControl(.privateKeyUsage + .userPresence or .biometryCurrentSet); the native
//    `unlock` evaluates an LAContext with a 5-minute reuse window that is passed to every signing.
// Trade-off: binding requires periodic re-authentication (long viewing sessions re-prompt when a
// new session must be signed after 5 min) and re-linking after biometric re-enrolment
// (.biometryCurrentSet / invalidatedByBiometricEnrollment). It means a stolen unlocked phone
// cannot silently open new sessions after the window, and malware without the user's face or
// fingerprint cannot use the key.
import 'dart:io' show Platform;
import 'dart:typed_data';

import 'package:flutter/services.dart';

import '../protocol/der.dart';
import '../protocol/encoding.dart';
import '../protocol/protocol.dart';
import '../protocol/verify.dart';

class KeyInfo {
  KeyInfo({required this.hardwareBacked, required this.strongBox, required this.userAuthBound, required this.level});
  factory KeyInfo.fromMap(Map<Object?, Object?> m) => KeyInfo(
        hardwareBacked: m['hardware'] == true,
        strongBox: m['strongbox'] == true,
        userAuthBound: m['user_auth'] == true,
        level: (m['level'] as String?) ?? 'unknown',
      );
  final bool hardwareBacked;
  final bool strongBox; // Android StrongBox or iOS Secure Enclave
  final bool userAuthBound;
  final String level; // "strongbox" | "tee" | "secure_enclave" | "software"
}

class AuthRequiredException implements Exception {
  @override
  String toString() => 'user authentication required to use the device key';
}

class KeyInvalidatedException implements Exception {
  @override
  String toString() => 'device key was invalidated (biometrics changed) - link this device again';
}

class DeviceKey {
  DeviceKey._(this.id, this.spki, this.info);

  static const _ch = MethodChannel('eclipse.cctv/device_key');
  static const alias = 'eclipse-device-key-v1';

  final String id;
  final Uint8List spki;
  final KeyInfo info;
  String get spkiB64 => b64url(spki);

  static Uint8List _normaliseSpki(Uint8List pub) =>
      (pub.length == 65 && pub[0] == 0x04) ? spkiFromUncompressedPoint(pub) : pub;

  /// Loads the existing key or returns null.
  static Future<DeviceKey?> load() async {
    final m = await _ch.invokeMapMethod<Object?, Object?>('load', {'alias': alias});
    if (m == null) return null;
    return _fromMap(m);
  }

  /// Creates a new non-exportable hardware key. Refuses software-only keys unless [allowSoftware]
  /// (debug builds on emulators only - never in release).
  static Future<DeviceKey> create({bool requireUserAuth = true, bool allowSoftware = false}) async {
    final m = await _ch.invokeMapMethod<Object?, Object?>('create', {
      'alias': alias,
      'user_auth': requireUserAuth,
      'auth_validity_s': 300,
    });
    final k = _fromMap(m!);
    if (!k.info.hardwareBacked && !allowSoftware) {
      await delete();
      throw StateError('no hardware-backed keystore on this device; refusing a software key');
    }
    return k;
  }

  static DeviceKey _fromMap(Map<Object?, Object?> m) {
    final spki = _normaliseSpki(Uint8List.fromList((m['public'] as List<Object?>).cast<int>()));
    parseP256Spki(spki); // must be a valid P-256 key
    return DeviceKey._(idFromSpki(prefixDevice, spki), spki, KeyInfo.fromMap(m));
  }

  static Future<void> delete() => _ch.invokeMethod<void>('delete', {'alias': alias});

  /// iOS: evaluates the LAContext that authorises key use for the reuse window.
  /// Android: no-op (local_auth BiometricPrompt authorises the time-bound key).
  static Future<bool> unlock(String reason) async {
    if (!Platform.isIOS) return true;
    return (await _ch.invokeMethod<bool>('unlock', {'reason': reason})) ?? false;
  }

  /// Signs [msg] with ECDSA-P256-SHA256 inside the keystore; returns P1363 r||s.
  Future<Uint8List> sign(Uint8List msg) async {
    try {
      final der = await _ch.invokeMethod<Uint8List>('sign', {'alias': alias, 'data': msg});
      return derToP1363(der!);
    } on PlatformException catch (e) {
      if (e.code == 'auth_required') throw AuthRequiredException();
      if (e.code == 'key_invalidated') throw KeyInvalidatedException();
      rethrow;
    }
  }
}
