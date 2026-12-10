// Application state: device key, cloud session, pins, control channels, biometric lock.
import 'dart:async';
import 'dart:io' show Platform;

import 'package:flutter/foundation.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';
import 'package:local_auth/local_auth.dart';

import 'api/cloud_api.dart';
import 'keystore/device_key.dart';
import 'session/session.dart';
import 'storage/secure_store.dart';

enum Phase { loading, locked, needsLink, ready, revoked }

class CameraInfo {
  CameraInfo(this.gatewayId, this.raw);
  final String gatewayId;
  final Map<String, dynamic> raw;
  String get id => raw['id'] as String;
  String get name => (raw['name'] as String?) ?? id;
  bool get online => (raw['health'] as Map<String, dynamic>?)?['online'] == true;
  bool get synthetic => raw['synthetic'] == true;
  Map<String, dynamic>? get health => raw['health'] as Map<String, dynamic>?;
}

class AppState extends ChangeNotifier {
  AppState({SecureStore? store, LocalAuthentication? auth})
      : store = store ?? SecureStore(),
        _auth = auth ?? LocalAuthentication();

  final SecureStore store;
  final LocalAuthentication _auth;
  Phase phase = Phase.loading;
  String? error;
  DeviceKey? key;
  CloudApi? api;
  SessionFactory? sessions;
  List<Map<String, dynamic>> gateways = [];
  final Map<String, List<CameraInfo>> cameras = {};
  final Map<String, E2ESession> _control = {};
  final Map<String, int> _backoffMs = {};

  Future<void> start() async {
    key = await DeviceKey.load();
    final url = await store.cloudUrl();
    final token = await store.token();
    if (key == null || url == null || token == null) {
      phase = Phase.needsLink;
    } else {
      api = CloudApi(url)..token = token;
      sessions = SessionFactory(api!, key!, store);
      phase = Phase.locked;
    }
    notifyListeners();
  }

  /// Biometric / device-credential unlock on start and resume. On iOS the native LAContext
  /// evaluation also authorises the Secure Enclave key; on Android the BiometricPrompt shown by
  /// local_auth authorises the time-bound Keystore key.
  Future<void> unlock() async {
    try {
      final bool ok;
      if (Platform.isIOS) {
        ok = await DeviceKey.unlock('Unlock Eclipse');
      } else {
        ok = await _auth.authenticate(localizedReason: 'Unlock Eclipse', persistAcrossBackgrounding: true);
      }
      if (!ok) return;
      phase = Phase.ready;
      notifyListeners();
      await refresh();
    } on Object catch (e) {
      error = e.toString();
      notifyListeners();
    }
  }

  void lock() {
    if (phase != Phase.ready) return;
    for (final s in _control.values) {
      unawaited(s.close());
    }
    _control.clear();
    phase = Phase.locked;
    notifyListeners();
  }

  /// Links this phone with a one-time code created in the web app (Devices → Link a device).
  Future<void> link(String cloudUrl, String code, String name) async {
    error = null;
    try {
      await DeviceKey.delete();
      final k = await DeviceKey.create(requireUserAuth: true, allowSoftware: kDebugMode);
      // The new key is bound to user authentication: authorise it before its first signature.
      final authed = Platform.isIOS
          ? await DeviceKey.unlock('Authorise the new Eclipse device key')
          : (!k.info.userAuthBound || await _auth.authenticate(localizedReason: 'Authorise the new Eclipse device key'));
      if (!authed) throw StateError('authentication cancelled');
      final a = CloudApi(cloudUrl);
      await a.syncClock();
      final tok = await a.redeemLink(k, code, name);
      await store.setCloudUrl(cloudUrl);
      await store.setToken(tok);
      key = k;
      api = a;
      sessions = SessionFactory(a, k, store);
      phase = Phase.ready;
      notifyListeners();
      await refresh();
    } on Object catch (e) {
      error = e.toString();
      notifyListeners();
    }
  }

  Future<void> pair(String code, String name) async {
    error = null;
    try {
      await guard(() => sessions!.pair(code, name));
      await refresh();
    } on Object catch (e) {
      error = e.toString();
      notifyListeners();
    }
  }

  /// Runs an operation; on revocation wipes local secrets and the hardware key.
  Future<T> guard<T>(Future<T> Function() f) async {
    try {
      return await f();
    } on DeviceRevokedException {
      await _onRevoked();
      rethrow;
    } on KeyInvalidatedException {
      await _onRevoked();
      rethrow;
    } on AuthRequiredException {
      phase = Phase.locked;
      notifyListeners();
      rethrow;
    }
  }

  Future<void> _onRevoked() async {
    for (final s in _control.values) {
      unawaited(s.close());
    }
    _control.clear();
    await store.wipe();
    await DeviceKey.delete();
    key = null;
    api = null;
    sessions = null;
    gateways = [];
    cameras.clear();
    phase = Phase.revoked;
    notifyListeners();
  }

  Future<void> refresh() async {
    if (phase != Phase.ready) return;
    try {
      await guard(() async {
        await api!.syncClock();
        gateways = await api!.gateways(key!);
        final pins = await store.pins();
        for (final g in gateways) {
          final id = g['id'] as String;
          if (!pins.containsKey(id) || g['online'] != true) continue;
          try {
            final list = (await rpc(id, 'cameras.list')) as List<dynamic>? ?? const [];
            cameras[id] = list.cast<Map<String, dynamic>>().map((c) => CameraInfo(id, c)).toList();
          } on Object catch (e) {
            error = 'gateway $id: $e';
          }
        }
      });
    } on Object catch (e) {
      error ??= e.toString();
    }
    notifyListeners();
  }

  /// One shared control session per gateway, reopened with exponential backoff.
  Future<Object?> rpc(String gatewayId, String method, [Map<String, Object?> params = const {}]) async {
    for (var attempt = 0; attempt < 3; attempt++) {
      final E2ESession session;
      try {
        session = await _controlSession(gatewayId);
      } on VerificationException {
        rethrow; // never retry a failed end-to-end verification silently
      } on DeviceRevokedException {
        rethrow;
      } on Object {
        final b = _backoffMs[gatewayId] ?? 1000;
        await Future<void>.delayed(Duration(milliseconds: b));
        _backoffMs[gatewayId] = (b * 2).clamp(1000, 30000);
        continue;
      }
      try {
        return await session.rpc(method, params);
      } on StateError {
        _control.remove(gatewayId);
      }
    }
    throw StateError('gateway $gatewayId unreachable');
  }

  Future<E2ESession> _controlSession(String gatewayId) async {
    final existing = _control[gatewayId];
    if (existing != null && !existing.closed && existing.dc?.state == RTCDataChannelState.RTCDataChannelOpen) {
      return existing;
    }
    final s = await guard(() => sessions!.open(gatewayId: gatewayId, mode: Mode.control));
    _control[gatewayId] = s;
    _backoffMs[gatewayId] = 1000;
    s.states.listen((st) {
      if (st == RTCPeerConnectionState.RTCPeerConnectionStateFailed ||
          st == RTCPeerConnectionState.RTCPeerConnectionStateClosed ||
          st == RTCPeerConnectionState.RTCPeerConnectionStateDisconnected) {
        if (identical(_control[gatewayId], s)) _control.remove(gatewayId);
        unawaited(s.close());
      }
    });
    return s;
  }

  List<CameraInfo> get allCameras => cameras.values.expand((l) => l).toList();
}
