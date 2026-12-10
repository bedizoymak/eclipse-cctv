import 'dart:async';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_webrtc/flutter_webrtc.dart';

import '../app_state.dart';
import '../session/session.dart';

class LinkScreen extends StatefulWidget {
  const LinkScreen({super.key, required this.state});
  final AppState state;
  @override
  State<LinkScreen> createState() => _LinkScreenState();
}

class _LinkScreenState extends State<LinkScreen> {
  final _cloud = TextEditingController(text: 'https://');
  final _code = TextEditingController();
  final _name = TextEditingController(text: 'My phone');
  bool _busy = false;

  @override
  Widget build(BuildContext context) => Scaffold(
        appBar: AppBar(title: const Text('Link this phone')),
        body: ListView(padding: const EdgeInsets.all(20), children: [
          const Text('In the Eclipse web app open Devices → "Link a device" and enter the one-time code here. '
              'A new key is created in this phone\'s secure hardware; it never leaves the device.'),
          const SizedBox(height: 16),
          TextField(controller: _cloud, decoration: const InputDecoration(labelText: 'Cloud URL'), keyboardType: TextInputType.url),
          TextField(controller: _code, decoration: const InputDecoration(labelText: 'One-time link code'), autocorrect: false),
          TextField(controller: _name, decoration: const InputDecoration(labelText: 'Device name')),
          const SizedBox(height: 16),
          if (widget.state.error != null) Text(widget.state.error!, style: TextStyle(color: Theme.of(context).colorScheme.error)),
          FilledButton(
            onPressed: _busy
                ? null
                : () async {
                    setState(() => _busy = true);
                    await widget.state.link(_cloud.text.trim(), _code.text.trim(), _name.text.trim());
                    if (mounted) setState(() => _busy = false);
                  },
            child: Text(_busy ? 'Linking…' : 'Link device'),
          ),
        ]),
      );
}

class LockScreen extends StatefulWidget {
  const LockScreen({super.key, required this.state});
  final AppState state;
  @override
  State<LockScreen> createState() => _LockScreenState();
}

class _LockScreenState extends State<LockScreen> {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) => widget.state.unlock());
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        body: Center(
          child: Column(mainAxisSize: MainAxisSize.min, children: [
            const Icon(Icons.lock_outline, size: 64),
            const SizedBox(height: 12),
            const Text('Eclipse is locked'),
            if (widget.state.error != null) Padding(padding: const EdgeInsets.all(12), child: Text(widget.state.error!)),
            FilledButton.icon(onPressed: widget.state.unlock, icon: const Icon(Icons.fingerprint), label: const Text('Unlock')),
          ]),
        ),
      );
}

class RevokedScreen extends StatelessWidget {
  const RevokedScreen({super.key, required this.state});
  final AppState state;
  @override
  Widget build(BuildContext context) => Scaffold(
        body: Center(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(mainAxisSize: MainAxisSize.min, children: [
              const Icon(Icons.block, size: 64),
              const SizedBox(height: 12),
              const Text('Device revoked', style: TextStyle(fontSize: 22)),
              const SizedBox(height: 8),
              const Text('This phone was revoked or its key became invalid. All local keys, pinned gateways and tokens '
                  'were erased. Link the phone again from the web app if this was expected.', textAlign: TextAlign.center),
              const SizedBox(height: 16),
              FilledButton(onPressed: state.start, child: const Text('Link again')),
            ]),
          ),
        ),
      );
}

class HomeScreen extends StatefulWidget {
  const HomeScreen({super.key, required this.state});
  final AppState state;
  @override
  State<HomeScreen> createState() => _HomeScreenState();
}

class _HomeScreenState extends State<HomeScreen> {
  int _tab = 0;
  @override
  Widget build(BuildContext context) {
    final pages = [DashboardPage(state: widget.state), GridPage(state: widget.state), HealthPage(state: widget.state), PairPage(state: widget.state)];
    return Scaffold(
      appBar: AppBar(title: const Text('Eclipse'), actions: [
        IconButton(onPressed: widget.state.refresh, icon: const Icon(Icons.refresh), tooltip: 'Refresh'),
        IconButton(onPressed: widget.state.lock, icon: const Icon(Icons.lock), tooltip: 'Lock'),
      ]),
      body: pages[_tab],
      bottomNavigationBar: NavigationBar(
        selectedIndex: _tab,
        onDestinationSelected: (i) => setState(() => _tab = i),
        destinations: const [
          NavigationDestination(icon: Icon(Icons.dashboard_outlined), label: 'Home'),
          NavigationDestination(icon: Icon(Icons.grid_view), label: 'Live'),
          NavigationDestination(icon: Icon(Icons.monitor_heart_outlined), label: 'Health'),
          NavigationDestination(icon: Icon(Icons.link), label: 'Pair'),
        ],
      ),
    );
  }
}

class DashboardPage extends StatelessWidget {
  const DashboardPage({super.key, required this.state});
  final AppState state;
  @override
  Widget build(BuildContext context) {
    final cams = state.allCameras;
    final online = cams.where((c) => c.online).length;
    return RefreshIndicator(
      onRefresh: state.refresh,
      child: ListView(padding: const EdgeInsets.all(16), children: [
        Wrap(spacing: 12, runSpacing: 12, children: [
          _Stat('Gateways', '${state.gateways.where((g) => g['online'] == true).length}/${state.gateways.length} online'),
          _Stat('Cameras', '$online/${cams.length} online'),
        ]),
        if (state.error != null) Padding(padding: const EdgeInsets.only(top: 12), child: Text(state.error!)),
        const SizedBox(height: 16),
        for (final g in state.gateways)
          Card(
            child: ListTile(
              leading: Icon(g['online'] == true ? Icons.cloud_done : Icons.cloud_off),
              title: Text((g['name'] as String?)?.isNotEmpty == true ? g['name'] as String : g['id'] as String),
              subtitle: Text('${g['id']} · v${g['version'] ?? '?'}\n${(state.cameras[g['id']] ?? const []).length} cameras visible to this device'),
              isThreeLine: true,
            ),
          ),
      ]),
    );
  }
}

class _Stat extends StatelessWidget {
  const _Stat(this.label, this.value);
  final String label, value;
  @override
  Widget build(BuildContext context) => Card(
        child: Padding(
          padding: const EdgeInsets.all(16),
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(label, style: Theme.of(context).textTheme.labelMedium),
            Text(value, style: Theme.of(context).textTheme.titleLarge),
          ]),
        ),
      );
}

class PairPage extends StatefulWidget {
  const PairPage({super.key, required this.state});
  final AppState state;
  @override
  State<PairPage> createState() => _PairPageState();
}

class _PairPageState extends State<PairPage> {
  final _code = TextEditingController();
  bool _busy = false;
  @override
  Widget build(BuildContext context) => ListView(padding: const EdgeInsets.all(20), children: [
        const Text('Pair with a gateway using the code printed by the gateway console '
            '(`gateway pair`). The code contains the gateway\'s key fingerprint, so a malicious cloud '
            'cannot substitute its own key.'),
        TextField(controller: _code, decoration: const InputDecoration(labelText: 'EC1.gw_….…'), autocorrect: false),
        const SizedBox(height: 12),
        if (widget.state.error != null) Text(widget.state.error!),
        FilledButton(
          onPressed: _busy
              ? null
              : () async {
                  setState(() => _busy = true);
                  await widget.state.pair(_code.text, 'Phone');
                  if (mounted) setState(() => _busy = false);
                },
          child: Text(_busy ? 'Pairing…' : 'Pair'),
        ),
      ]);
}

class HealthPage extends StatelessWidget {
  const HealthPage({super.key, required this.state});
  final AppState state;
  @override
  Widget build(BuildContext context) => ListView(children: [
        for (final c in state.allCameras)
          ListTile(
            leading: Icon(Icons.circle, size: 14, color: c.online ? Colors.green : Colors.red),
            title: Text(c.name),
            subtitle: Text('${c.id} · ${c.online ? 'online' : 'offline'}'
                '${c.health?['tcp_latency_ms'] != null ? ' · ${c.health!['tcp_latency_ms']} ms' : ''}'
                '${c.synthetic ? ' · synthetic' : ''}'),
          ),
      ]);
}

class GridPage extends StatefulWidget {
  const GridPage({super.key, required this.state});
  final AppState state;
  @override
  State<GridPage> createState() => _GridPageState();
}

class _GridPageState extends State<GridPage> {
  int _layout = 4;
  int _page = 0;
  @override
  Widget build(BuildContext context) {
    final cams = widget.state.allCameras;
    final pages = (cams.length / _layout).ceil().clamp(1, 1000);
    final page = _page.clamp(0, pages - 1);
    final slice = cams.skip(page * _layout).take(_layout).toList();
    final cols = _layout == 1 ? 1 : (_layout == 4 ? 2 : 3);
    return Column(children: [
      Padding(
        padding: const EdgeInsets.all(8),
        child: Row(children: [
          SegmentedButton<int>(
            segments: const [ButtonSegment(value: 1, label: Text('1')), ButtonSegment(value: 4, label: Text('4')), ButtonSegment(value: 9, label: Text('9'))],
            selected: {_layout},
            onSelectionChanged: (s) => setState(() {
              _layout = s.first;
              _page = 0;
            }),
          ),
          const Spacer(),
          IconButton(onPressed: page > 0 ? () => setState(() => _page = page - 1) : null, icon: const Icon(Icons.chevron_left)),
          Text('${page + 1}/$pages'),
          IconButton(onPressed: page < pages - 1 ? () => setState(() => _page = page + 1) : null, icon: const Icon(Icons.chevron_right)),
        ]),
      ),
      Expanded(
        child: GridView.count(
          crossAxisCount: cols,
          childAspectRatio: 16 / 9,
          mainAxisSpacing: 2,
          crossAxisSpacing: 2,
          children: [
            for (final c in slice)
              // Grids >1 always use the sub-stream (640x360) to save phone bandwidth and decoders.
              LiveTile(
                key: ValueKey('${c.gatewayId}/${c.id}/$_layout'),
                state: widget.state,
                camera: c,
                stream: _layout == 1 ? 'main' : 'sub',
                onOpen: () => Navigator.of(context).push(MaterialPageRoute<void>(
                  builder: (_) => FullscreenPage(state: widget.state, camera: c),
                )),
              ),
          ],
        ),
      ),
    ]);
  }
}

/// One live tile = one verified E2E session; reconnects with exponential backoff.
class LiveTile extends StatefulWidget {
  const LiveTile({super.key, required this.state, required this.camera, required this.stream, this.onOpen});
  final AppState state;
  final CameraInfo camera;
  final String stream;
  final VoidCallback? onOpen;
  @override
  State<LiveTile> createState() => _LiveTileState();
}

class _LiveTileState extends State<LiveTile> {
  final _renderer = RTCVideoRenderer();
  E2ESession? _session;
  String _status = 'connecting';
  int _backoff = 1000;
  bool _disposed = false;
  Timer? _retry;

  @override
  void initState() {
    super.initState();
    _renderer.initialize().then((_) => _connect());
  }

  Future<void> _connect() async {
    if (_disposed) return;
    setState(() => _status = 'connecting');
    try {
      final s = await widget.state.guard(() => widget.state.sessions!.open(
            gatewayId: widget.camera.gatewayId,
            mode: Mode.live,
            camera: widget.camera.id,
            stream: widget.stream,
          ));
      if (_disposed) {
        await s.close();
        return;
      }
      _session = s;
      s.pc.onTrack = (ev) {
        if (ev.streams.isNotEmpty) _renderer.srcObject = ev.streams.first;
      };
      if (s.stream != null) _renderer.srcObject = s.stream;
      s.states.listen((st) {
        if (!mounted) return;
        setState(() => _status = s.e2eVerified ? 'E2E verified' : st.name.replaceFirst('RTCPeerConnectionState', ''));
        if (st == RTCPeerConnectionState.RTCPeerConnectionStateFailed || st == RTCPeerConnectionState.RTCPeerConnectionStateDisconnected) {
          _scheduleRetry();
        } else if (st == RTCPeerConnectionState.RTCPeerConnectionStateConnected) {
          _backoff = 1000;
        }
      });
    } on VerificationException catch (e) {
      if (mounted) setState(() => _status = 'REJECTED: ${e.message}'); // no automatic retry
    } on Object catch (e) {
      if (mounted) setState(() => _status = 'error: $e');
      _scheduleRetry();
    }
  }

  void _scheduleRetry() {
    if (_disposed || _retry?.isActive == true) return;
    final old = _session;
    _session = null;
    unawaited(old?.close());
    _retry = Timer(Duration(milliseconds: _backoff), _connect);
    _backoff = (_backoff * 2).clamp(1000, 30000);
  }

  @override
  void dispose() {
    _disposed = true;
    _retry?.cancel();
    unawaited(_session?.close());
    _renderer.srcObject = null;
    unawaited(_renderer.dispose());
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => GestureDetector(
        onTap: widget.onOpen,
        child: Stack(fit: StackFit.expand, children: [
          ColoredBox(color: Colors.black, child: RTCVideoView(_renderer, objectFit: RTCVideoViewObjectFit.RTCVideoViewObjectFitContain)),
          Positioned(
            left: 4,
            bottom: 4,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
              color: Colors.black54,
              child: Row(mainAxisSize: MainAxisSize.min, children: [
                if (_session?.e2eVerified == true) const Icon(Icons.verified_user, size: 12, color: Colors.greenAccent),
                Text(' ${widget.camera.name} · ${widget.stream} · $_status', style: const TextStyle(fontSize: 11, color: Colors.white)),
              ]),
            ),
          ),
        ]),
      );
}

class FullscreenPage extends StatefulWidget {
  const FullscreenPage({super.key, required this.state, required this.camera});
  final AppState state;
  final CameraInfo camera;
  @override
  State<FullscreenPage> createState() => _FullscreenPageState();
}

class _FullscreenPageState extends State<FullscreenPage> {
  String _stream = 'main';
  @override
  void initState() {
    super.initState();
    unawaited(SystemChrome.setEnabledSystemUIMode(SystemUiMode.immersiveSticky));
  }

  @override
  void dispose() {
    unawaited(SystemChrome.setEnabledSystemUIMode(SystemUiMode.edgeToEdge));
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => Scaffold(
        backgroundColor: Colors.black,
        appBar: AppBar(
          backgroundColor: Colors.black,
          title: Text(widget.camera.name),
          actions: [
            TextButton(
              onPressed: () => setState(() => _stream = _stream == 'main' ? 'sub' : 'main'),
              child: Text(_stream == 'main' ? 'Main (HD)' : 'Sub (SD)'),
            ),
          ],
        ),
        body: LiveTile(key: ValueKey(_stream), state: widget.state, camera: widget.camera, stream: _stream),
      );
}
