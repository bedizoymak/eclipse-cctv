import 'dart:async';

import 'package:flutter/material.dart';

import 'src/app_state.dart';
import 'src/ui/screens.dart';

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  final state = AppState();
  runApp(EclipseApp(state: state));
  unawaited(state.start());
}

class EclipseApp extends StatefulWidget {
  const EclipseApp({super.key, required this.state});
  final AppState state;
  @override
  State<EclipseApp> createState() => _EclipseAppState();
}

class _EclipseAppState extends State<EclipseApp> with WidgetsBindingObserver {
  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  // Lock on background: live sessions are closed and biometric unlock is required on resume.
  @override
  void didChangeAppLifecycleState(AppLifecycleState s) {
    if (s == AppLifecycleState.paused || s == AppLifecycleState.hidden) widget.state.lock();
  }

  @override
  Widget build(BuildContext context) {
    final seed = const Color(0xFF3B82F6);
    return MaterialApp(
      title: 'Eclipse CCTV',
      debugShowCheckedModeBanner: false,
      themeMode: ThemeMode.dark,
      theme: ThemeData(colorSchemeSeed: seed, useMaterial3: true),
      darkTheme: ThemeData(colorSchemeSeed: seed, brightness: Brightness.dark, useMaterial3: true),
      home: ListenableBuilder(
        listenable: widget.state,
        builder: (context, _) => switch (widget.state.phase) {
          Phase.loading => const Scaffold(body: Center(child: CircularProgressIndicator())),
          Phase.needsLink => LinkScreen(state: widget.state),
          Phase.locked => LockScreen(state: widget.state),
          Phase.revoked => RevokedScreen(state: widget.state),
          Phase.ready => HomeScreen(state: widget.state),
        },
      ),
    );
  }
}
