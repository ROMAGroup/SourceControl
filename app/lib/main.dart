// Entry point. Flags:
//   --repo <dir>   repository to show (default: current directory)
//   --sc <path>    the sc binary (default: $SC_BIN, then the one beside this
//                  program, then `sc` on PATH; never the last on Windows,
//                  where `sc` is Windows' own Service Control)
//   --agent        log events as JSON lines to stderr and register the
//                  read-only `ext.roma.state` service extension
//   --dump-state   read the repository once, print the state dump, exit
import 'dart:async';
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'model.dart';
import 'sc_source.dart';
import 'screens.dart';
import 'theme.dart';

class Options {
  const Options({
    required this.repo,
    required this.sc,
    required this.agent,
    required this.dumpState,
  });

  /// Throws a [FormatException] with words for the person who typed it.
  factory Options.parse(
    List<String> args,
    Map<String, String> env, {
    required bool windows,
    String? beside,
  }) {
    final values = <String, String>{};
    final flags = <String>{};
    for (var i = 0; i < args.length; i++) {
      final a = args[i];
      if (a == '--repo' || a == '--sc') {
        if (i + 1 == args.length || args[i + 1].startsWith('--')) {
          throw FormatException('$a needs a value.');
        }
        values[a] = args[++i];
      } else if (a == '--agent' || a == '--dump-state') {
        flags.add(a);
      } else {
        throw FormatException('Unknown option: $a');
      }
    }
    final fromEnv = env['SC_BIN'] ?? '';
    final sc = values['--sc'] ?? (fromEnv.isEmpty ? beside : fromEnv);
    return Options(
      repo: values['--repo'] ?? Directory.current.path,
      sc: sc ?? (windows ? null : 'sc'),
      agent: flags.contains('--agent'),
      dumpState: flags.contains('--dump-state'),
    );
  }

  final String repo;

  /// `null`: there is none to run, which the screen then says.
  final String? sc;
  final bool agent;
  final bool dumpState;
}

/// The `sc` in the same folder as [program], if there is one.
String? scBeside(String program, {required bool windows}) {
  final f = File(
    '${File(program).parent.path}${Platform.pathSeparator}'
    '${windows ? 'sc.exe' : 'sc'}',
  );
  return f.existsSync() ? f.path : null;
}

/// What the screens read from, for the repository in [repo].
CliScSource sourceFor(String? sc, String repo) =>
    sc == null ? NoScSource(repo: repo) : CliScSource(sc: sc, repo: repo);

/// An agent hears of an exception while a screen is built, which otherwise is
/// only words on stderr (and a grey box).
void listenForBreaks(ScreenModel model) {
  final before = FlutterError.onError;
  FlutterError.onError = (d) {
    before?.call(d);
    model.broke(d.exceptionAsString());
  };
}

Future<void> main(List<String> args) async {
  final Options o;
  try {
    o = Options.parse(
      args,
      Platform.environment,
      windows: Platform.isWindows,
      beside: scBeside(
        Platform.resolvedExecutable,
        windows: Platform.isWindows,
      ),
    );
  } on FormatException catch (e) {
    stderr.writeln(e.message);
    exit(2);
  }
  final onEvent = o.agent ? stderr.writeln : null;
  final model = ChangesModel(sourceFor(o.sc, o.repo), onEvent: onEvent);

  if (o.dumpState) {
    await model.refresh();
    stdout.writeln(jsonEncode(model.dumpState()));
    await stdout.flush();
    exit(model.error == null ? 0 : 1);
  }

  if (o.agent) {
    developer.registerExtension(
      'ext.roma.state',
      (method, params) async => developer.ServiceExtensionResponse.result(
        jsonEncode(model.dumpState()),
      ),
    );
  }

  listenForBreaks(model);
  runApp(ScApp(model: model));
  // Only a frame that is on the screen says so: platforms.yml waits for this.
  unawaited(
    WidgetsBinding.instance.waitUntilFirstFrameRasterized.then(
      (_) => model.shown(),
    ),
  );
  // Files change in other programs: read again when the person comes back.
  AppLifecycleListener(onResume: model.refreshQuietly);
  await model.refresh();
}

class ScApp extends StatelessWidget {
  const ScApp({super.key, required this.model});

  final ChangesModel model;

  @override
  Widget build(BuildContext context) => WidgetsApp(
    title: 'SourceControl',
    color: Tokens.light.rail,
    debugShowCheckedModeBanner: false,
    pageRouteBuilder: <T>(settings, builder) => PageRouteBuilder<T>(
      settings: settings,
      pageBuilder: (c, _, _) => builder(c),
    ),
    home: ChangesAlone(model: model),
  );
}
