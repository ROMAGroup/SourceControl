// Entry point. Flags:
//   --repo <dir>   repository to show (default: the current directory's, then
//                  the last one opened)
//   --sc <path>    the sc binary (default: $SC_BIN, then the one beside this
//                  program, then `sc` on PATH; never the last on Windows,
//                  where `sc` is Windows' own Service Control)
//   --agent        log events as JSON lines to stderr and register the
//                  read-only `ext.roma.state` service extension
//   --screen <s>   code (default), changes, branches, agents, environment,
//                  imports or private
//   --dump-state   read the repository once, print the state dump, exit
import 'dart:async';
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/widgets.dart';

import 'agents_model.dart';
import 'agents_source.dart';
import 'app_model.dart';
import 'branches_model.dart';
import 'code_model.dart';
import 'code_source.dart';
import 'env_model.dart';
import 'folders_model.dart';
import 'model.dart';
import 'private_model.dart';
import 'private_source.dart';
import 'sc_source.dart';
import 'screens.dart';
import 'theme.dart';
import 'unsaved.dart';

class Options {
  const Options({
    required this.repo,
    required this.sc,
    required this.agent,
    required this.dumpState,
    this.screen = Screen.code,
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
      if (a == '--repo' || a == '--sc' || a == '--screen') {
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
    final name = values['--screen'];
    final screen = name == null
        ? Screen.code
        : Screen.values.where((s) => s.name == name).firstOrNull;
    if (screen == null) {
      throw FormatException(
        '--screen is ${Screen.values.map((s) => s.name).join(', ')}: $name',
      );
    }
    return Options(
      repo: values['--repo'],
      sc: sc ?? (windows ? null : 'sc'),
      agent: flags.contains('--agent'),
      dumpState: flags.contains('--dump-state'),
      screen: screen,
    );
  }

  /// Null when none was asked for.
  final String? repo;

  /// `null`: there is none to run, which the screen then says.
  final String? sc;
  final bool agent;
  final bool dumpState;
  final Screen screen;
}

/// Where to start when no repository was named: [current] when it is in one,
/// else the last one opened that is still there, else nowhere: an app started
/// from a menu starts in a folder that means nothing.
Future<String?> startIn(String current, Disk disk, List<String> recent) async {
  if (await seemsInOne(current, disk)) return current;
  final there = await Future.wait(recent.map(disk.isRepo));
  return [
    for (final (i, r) in recent.indexed)
      if (there[i] ?? false) r,
  ].firstOrNull;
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
  Models open(String repo) {
    final sc = sourceFor(o.sc, repo);
    final runs = CliAgentsSource(sc), code = CliCodeSource(sc);
    return (
      code: CodeModel(code, sc, onEvent: onEvent),
      changes: ChangesModel(sc, onEvent: onEvent),
      branches: BranchesModel(sc, onEvent: onEvent),
      agents: AgentsModel(runs, sc, onEvent: onEvent),
      environment: EnvModel(code, onEvent: onEvent),
      imports: ImportsModel(runs, onEvent: onEvent),
      private: PrivateModel(
        CliPrivateSource(
          sc,
          forAgent: o.agent,
          home: RealDisk.homeIn(Platform.environment),
        ),
        forAgent: o.agent,
        onEvent: onEvent,
      ),
    );
  }

  const disk = RealDisk();
  final recent = Recent.of(
    Platform.environment,
    RealDisk.homeIn(Platform.environment),
  );
  final repo =
      o.repo ??
      await startIn(
        Directory.current.path,
        disk,
        o.dumpState ? const [] : recent.all,
      );
  // A single read leaves no trace.
  final keeper = o.dumpState ? null : DiskKeeper.of(recent.file?.parent.path);
  final model = AppModel(
    open(repo ?? Directory.current.path),
    screen: o.screen,
    asked: repo == null
        ? null
        : await repositoryOf(await disk.real(repo), disk),
    open: open,
    keeper: keeper,
    folders: o.dumpState
        ? null
        : FoldersModel(
            disk,
            recent,
            keeper: keeper,
            make: (folder) => sourceFor(o.sc, folder).init(),
            onEvent: onEvent,
          ),
  );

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

  listenForBreaks(model.changes);
  runApp(ScApp.all(app: model));
  // Only a frame that is on the screen says so: platforms.yml waits for this.
  unawaited(
    WidgetsBinding.instance.waitUntilFirstFrameRasterized.then(
      (_) => model.changes.shown(),
    ),
  );
  // Files change in other programs: read again when the person comes back.
  AppLifecycleListener(
    onResume: model.refreshQuietly,
    onExitRequested: () => answerExit(model),
  );
  await model.start(repo);
}

/// The window is being closed, or the system asks the app to end.
Future<AppExitResponse> answerExit(AppModel model) async =>
    await model.mayClose() ? AppExitResponse.exit : AppExitResponse.cancel;

class ScApp extends StatelessWidget {
  /// The Changes screen alone.
  const ScApp({super.key, required ChangesModel this.model}) : app = null;

  /// Every screen, with tabs.
  const ScApp.all({super.key, required AppModel this.app}) : model = null;
  final ChangesModel? model;
  final AppModel? app;

  @override
  Widget build(BuildContext context) => WidgetsApp(
    title: 'SourceControl',
    color: Tokens.light.rail,
    debugShowCheckedModeBanner: false,
    pageRouteBuilder: <T>(settings, builder) => PageRouteBuilder<T>(
      settings: settings,
      pageBuilder: (c, _, _) => builder(c),
    ),
    home: switch (app) {
      final a? => AppScreens(model: a),
      null => ChangesAlone(model: model!),
    },
  );
}
