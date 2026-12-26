// Entry point. Flags:
//   --repo <dir>   repository to show (default: the current directory's, then
//                  the last one opened)
//   --sc <path>    the sc binary (default: $SC_BIN, then the one beside this
//                  program, then `sc` on PATH; never the last on Windows,
//                  where `sc` is Windows' own Service Control)
//   --agent        log events as JSON lines to stderr and register the
//                  read-only `ext.roma.state` service extension
//   --screen <s>   code (default), changes, branches, agents, landing,
//                  environment, imports or private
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
import 'landing_model.dart';
import 'landing_source.dart';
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

  /// The same, with ways to files that hold wherever the app is later: as they
  /// were typed, they count from where it is now. A bare name of `sc` is still
  /// looked up on PATH.
  Options fromHere() => Options(
    repo: repo == null ? null : _whole(repo!),
    sc: sc != null && (sc!.contains('/') || sc!.contains(r'\'))
        ? _whole(sc!)
        : sc,
    agent: agent,
    dumpState: dumpState,
    screen: screen,
  );

  static String _whole(String way) {
    try {
      return File(way).absolute.path;
    } on FileSystemException {
      // The folder that it counts from is gone.
      return way;
    }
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

/// Whether [env] names an agent that this app was started by. `sc` hears that
/// by itself.
bool namesAgent(Map<String, String> env) =>
    (env['SC_AGENT'] ?? '').trim().isNotEmpty;

/// What the screens read from, for the repository in [repo]. All of them go
/// through it, so here `sc` is told once that an agent watches or drives this
/// app ([forAgent]): it then refuses what is a person's, and no history says
/// that a person did the rest. [env] is the app's own.
CliScSource sourceFor(
  String? sc,
  String repo, {
  bool forAgent = false,
  Map<String, String> env = const {},
}) => sc == null
    ? NoScSource(repo: repo)
    : CliScSource(
        sc: sc,
        repo: repo,
        environment: {if (forAgent && !namesAgent(env)) 'SC_AGENT': 'app'},
      );

/// An agent hears of an exception while a screen is built, which otherwise is
/// only words on stderr (and a grey box).
void listenForBreaks(ScreenModel model) {
  final before = FlutterError.onError;
  FlutterError.onError = (d) {
    before?.call(d);
    model.broke(d.exceptionAsString());
  };
}

/// The app with all its screens, for the repository in [repo], if any.
/// [windows] and [environment] are this computer's, unless a test says so.
AppModel appFor(
  Options o, {
  String? repo,
  String? asked,
  required String started,
  required Disk disk,
  required Recent recent,
  bool? windows,
  Map<String, String>? environment,
}) {
  final onEvent = o.agent ? stderr.writeln : null;
  final env = environment ?? Platform.environment;
  CliScSource from(String repo) =>
      sourceFor(o.sc, repo, forAgent: o.agent, env: env);
  Models open(String repo) {
    final sc = from(repo);
    final runs = CliAgentsSource(sc), code = CliCodeSource(sc);
    return (
      code: CodeModel(code, sc, onEvent: onEvent),
      changes: ChangesModel(sc, onEvent: onEvent),
      branches: BranchesModel(sc, onEvent: onEvent),
      agents: AgentsModel(runs, sc, onEvent: onEvent),
      landing: LandingModel(
        CliLandingSource(sc),
        agent: o.agent || namesAgent(env),
        onEvent: onEvent,
      ),
      environment: EnvModel(code, onEvent: onEvent),
      imports: ImportsModel(runs, onEvent: onEvent),
      private: PrivateModel(
        CliPrivateSource(sc, home: RealDisk.homeIn(env)),
        forAgent: o.agent,
        onEvent: onEvent,
      ),
    );
  }

  // A single read leaves no trace.
  final home = recent.file?.parent.path;
  final keeper = o.dumpState || home == null
      ? null
      : DiskKeeper.of(
          home,
          shut: windows ?? Platform.isWindows
              ? () => from(home).say(['private', 'close-unsaved'])
              : null,
        );
  return AppModel(
    open(repo ?? started),
    screen: o.screen,
    asked: asked,
    open: open,
    keeper: keeper,
    folders: o.dumpState
        ? null
        : FoldersModel(
            disk,
            recent,
            keeper: keeper,
            make: (folder) => from(folder).init(),
            onEvent: onEvent,
          ),
  );
}

/// What [args] ask for, counted from where the app was started, and from then
/// on it is in [own], its program's folder. Where it was started can be a
/// repository that is deleted while the app is open: nothing apart from the
/// screen could be worked out then (Isolate.spawn needs the folder), and
/// Windows would not let it go at all.
Options setOut(List<String> args, Map<String, String> env, Directory own) {
  final o = Options.parse(
    args,
    env,
    windows: Platform.isWindows,
    beside: scBeside(Platform.resolvedExecutable, windows: Platform.isWindows),
  ).fromHere();
  Directory.current = own;
  return o;
}

Future<void> main(List<String> args) async {
  final own = File(Platform.resolvedExecutable).parent;
  var started = own.path;
  try {
    started = Directory.current.path;
  } on FileSystemException {
    // That folder is gone already.
  }
  final Options o;
  try {
    o = setOut(args, Platform.environment, own);
  } on FormatException catch (e) {
    stderr.writeln(e.message);
    exit(2);
  }
  const disk = RealDisk();
  final recent = Recent.of(
    Platform.environment,
    RealDisk.homeIn(Platform.environment),
  );
  final repo =
      o.repo ??
      await startIn(started, disk, o.dumpState ? const [] : recent.all);
  final model = appFor(
    o,
    repo: repo,
    asked: repo == null
        ? null
        : await repositoryOf(await disk.real(repo), disk),
    started: started,
    disk: disk,
    recent: recent,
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
