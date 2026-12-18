// Entry point. Flags:
//   --repo <dir>   repository to show (default: current directory)
//   --sc <path>    the sc binary (default: $SC_BIN, then `sc` on PATH)
//   --agent        log events as JSON lines to stderr and register the
//                  read-only `ext.roma.state` service extension
//   --dump-state   read the repository once, print the state dump, exit
import 'dart:convert';
import 'dart:developer' as developer;
import 'dart:io';

import 'package:flutter/widgets.dart';

import 'changes_screen.dart';
import 'model.dart';
import 'sc_source.dart';
import 'theme.dart';

class Options {
  const Options({
    required this.repo,
    required this.sc,
    required this.agent,
    required this.dumpState,
  });

  factory Options.parse(List<String> args, Map<String, String> env) {
    String? value(String flag) {
      final i = args.indexOf(flag);
      return i >= 0 && i + 1 < args.length ? args[i + 1] : null;
    }

    return Options(
      repo: value('--repo') ?? Directory.current.path,
      sc: value('--sc') ?? env['SC_BIN'] ?? 'sc',
      agent: args.contains('--agent'),
      dumpState: args.contains('--dump-state'),
    );
  }

  final String repo;
  final String sc;
  final bool agent;
  final bool dumpState;
}

Future<void> main(List<String> args) async {
  final o = Options.parse(args, Platform.environment);
  final model = ChangesModel(
    CliScSource(sc: o.sc, repo: o.repo),
    onEvent: o.agent ? stderr.writeln : null,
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

  runApp(ScApp(model: model));
  // Measurement only (not for merge): write the epoch ms of the first
  // rasterized frame to this file.
  final firstFrameFile = Platform.environment['BENCH_FIRST_FRAME_FILE'];
  if (firstFrameFile != null) {
    await WidgetsBinding.instance.waitUntilFirstFrameRasterized;
    File(firstFrameFile)
        .writeAsStringSync('${DateTime.now().millisecondsSinceEpoch}');
  }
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
    home: ChangesScreen(model: model),
  );
}
