// End-to-end sessions with a gateway - mirror of services/internal/client Open/Close/RPC.
// 1. create PeerConnection, full ICE gathering (non-trickle: candidates are inside the SIGNED SDP)
// 2. device-signed offer {type,gw,dev,ts,nonce,cam,stream,mode,rec,sdp} -> cloud relays unchanged
// 3. gateway-signed answer verified against the PINNED gateway key, bound to our offer nonce,
//    fresh (±60 s) - only then setRemoteDescription. The DTLS fingerprint in the signed answer
//    authenticates the media path, so cloud/TURN only see DTLS-SRTP ciphertext.
import 'dart:async';
import 'dart:convert';

import 'package:flutter_webrtc/flutter_webrtc.dart';

import '../api/cloud_api.dart';
import '../keystore/device_key.dart';
import '../protocol/encoding.dart';
import '../protocol/protocol.dart';
import '../storage/secure_store.dart';

enum Mode { live, playback, control }

class VerificationException implements Exception {
  VerificationException(this.message);
  final String message;
  @override
  String toString() => 'end-to-end verification failed: $message';
}

class E2ESession {
  E2ESession._(this.pc, this.gatewayId, this.mode, this._api, this._key);
  final RTCPeerConnection pc;
  final String gatewayId;
  final Mode mode;
  final CloudApi _api;
  final DeviceKey _key;
  String id = '';
  bool verified = false; // signed answer verified + bound
  bool closed = false;
  RTCDataChannel? dc;
  MediaStream? stream;
  final _state = StreamController<RTCPeerConnectionState>.broadcast();
  Stream<RTCPeerConnectionState> get states => _state.stream;
  RTCPeerConnectionState? lastState;

  /// "E2E verified" badge: answer signature verified AND DTLS connected.
  bool get e2eVerified => verified && lastState == RTCPeerConnectionState.RTCPeerConnectionStateConnected;

  Future<void> close() async {
    if (closed) return;
    closed = true;
    try {
      if (id.isNotEmpty) {
        final env = await seal(_key.sign, {
          'type': MsgType.close,
          'gw': gatewayId,
          'dev': _key.id,
          'ts': _api.now(),
          'nonce': newNonce(),
          'sid': id,
        });
        await _api.signal(_key, gatewayId, 'close', env).catchError((_) => null);
      }
    } on Object {
      // best effort; the gateway also ends sessions on DTLS close / lifetime
    } finally {
      await pc.close();
      await _state.close();
    }
  }

  // ---- control RPC ----
  int _seq = 0;
  final _pending = <int, Completer<Object?>>{};

  void _onMessage(RTCDataChannelMessage m) {
    if (m.isBinary) return;
    Object? msg;
    try {
      msg = jsonDecode(m.text);
    } on FormatException {
      return;
    }
    if (msg is! Map<String, dynamic>) return;
    final c = _pending.remove(msg['id']);
    if (c == null) return;
    final err = msg['error'];
    if (err is String && err.isNotEmpty) {
      c.completeError(Exception(err));
    } else {
      c.complete(msg['result']);
    }
  }

  Future<Object?> rpc(String method, [Map<String, Object?> params = const {}]) {
    final ch = dc;
    if (ch == null || ch.state != RTCDataChannelState.RTCDataChannelOpen) {
      return Future.error(StateError('control channel not open'));
    }
    final id = ++_seq;
    final c = Completer<Object?>();
    _pending[id] = c;
    ch.send(RTCDataChannelMessage(jsonEncode({'id': id, 'method': method, 'params': params})));
    return c.future.timeout(const Duration(seconds: 15), onTimeout: () {
      _pending.remove(id);
      throw TimeoutException('rpc $method');
    });
  }
}

class SessionFactory {
  SessionFactory(this.api, this.key, this.store, {this.relayOnly = false});
  final CloudApi api;
  final DeviceKey key;
  final SecureStore store;
  bool relayOnly;

  Future<E2ESession> open({required String gatewayId, required Mode mode, String? camera, String? stream, String? rec}) async {
    final pin = (await store.pins())[gatewayId];
    if (pin == null) throw VerificationException('gateway not paired (no pinned key)');
    final gpub = pinnedGatewayKey(gatewayId, pin.spki);
    final ice = await api.ice(key);
    final pc = await createPeerConnection({
      'iceServers': ice.map((s) => s.toWebRtc()).toList(),
      'iceTransportPolicy': relayOnly ? 'relay' : 'all',
      'bundlePolicy': 'max-bundle',
      'sdpSemantics': 'unified-plan',
    });
    final s = E2ESession._(pc, gatewayId, mode, api, key);
    pc.onConnectionState = (st) {
      s.lastState = st;
      if (!s.closed) s._state.add(st);
    };
    try {
      if (mode == Mode.control) {
        s.dc = await pc.createDataChannel('rpc', RTCDataChannelInit()..ordered = true);
        s.dc!.onMessage = s._onMessage;
      } else {
        await pc.addTransceiver(
          kind: RTCRtpMediaType.RTCRtpMediaTypeVideo,
          init: RTCRtpTransceiverInit(direction: TransceiverDirection.RecvOnly),
        );
        pc.onTrack = (ev) {
          if (ev.streams.isNotEmpty) s.stream = ev.streams.first;
        };
      }
      final gathered = Completer<void>();
      pc.onIceGatheringState = (st) {
        if (st == RTCIceGatheringState.RTCIceGatheringStateComplete && !gathered.isCompleted) gathered.complete();
      };
      await pc.setLocalDescription(await pc.createOffer());
      await gathered.future.timeout(const Duration(seconds: 8), onTimeout: () {});
      final local = await pc.getLocalDescription();
      final offer = <String, Object?>{
        'type': MsgType.offer,
        'gw': gatewayId,
        'dev': key.id,
        'ts': api.now(),
        'nonce': newNonce(),
        if (camera != null) 'cam': camera,
        if (stream != null) 'stream': stream,
        'mode': mode.name,
        if (rec != null) 'rec': rec,
        'sdp': local!.sdp,
      };
      final env = await api.signal(key, gatewayId, 'signal', await seal(key.sign, offer));
      if (env == null) throw VerificationException('gateway returned no answer');
      final Map<String, dynamic> ans;
      try {
        ans = verifyAnswer(gpub, env, offer, api.now()); // verify BEFORE use
      } on ProtocolException catch (e) {
        throw VerificationException(e.message);
      }
      await pc.setRemoteDescription(RTCSessionDescription(ans['sdp'] as String, 'answer'));
      s.id = ans['sid'] as String? ?? '';
      s.verified = true;
      if (mode == Mode.control) {
        await _waitOpen(s.dc!);
      }
      return s;
    } on Object {
      await pc.close();
      rethrow;
    }
  }

  static Future<void> _waitOpen(RTCDataChannel dc) {
    if (dc.state == RTCDataChannelState.RTCDataChannelOpen) return Future.value();
    final c = Completer<void>();
    dc.onDataChannelState = (st) {
      if (st == RTCDataChannelState.RTCDataChannelOpen && !c.isCompleted) c.complete();
      if (st == RTCDataChannelState.RTCDataChannelClosed && !c.isCompleted) c.completeError(StateError('control channel closed'));
    };
    return c.future.timeout(const Duration(seconds: 15));
  }

  /// Pairing (client.Pair): EC1 code -> HMAC proof + self-signed request -> verified result -> pin.
  Future<Pin> pair(String code, String deviceName) async {
    final pc = parsePairingCode(code);
    final req = <String, Object?>{
      'type': MsgType.pairRequest,
      'gw': pc.gatewayId,
      'dev': key.id,
      'ts': api.now(),
      'nonce': newNonce(),
      'spki': key.spkiB64,
      'name': deviceName,
    };
    req['proof'] = b64url(pairProof(pc.secret, pc.gatewayId, key.id, key.spki, req['nonce']! as String));
    final env = await api.signal(key, pc.gatewayId, 'pair', await seal(key.sign, req));
    if (env == null) throw VerificationException('gateway returned no pairing result');
    final out = verifyPairResult(env, pc, req);
    final pin = Pin(
      gatewayId: out.gatewayId,
      spki: b64url(out.gatewaySpki),
      role: out.role,
      cameras: out.cameras,
      pairedAt: DateTime.now().millisecondsSinceEpoch,
    );
    await store.savePin(pin);
    return pin;
  }
}
