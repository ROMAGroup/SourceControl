// Reads SourceControl's state by running `sc ... --json`. The app never
// decides anything itself: it shows what `sc` reports.
import 'dart:convert';
import 'dart:io';

/// One changed file in the working tree.
class Change {
  const Change({
    required this.path,
    required this.change,
    required this.visibility,
  });

  factory Change.fromJson(Map<String, Object?> j) => Change(
    path: j['path']! as String,
    change: j['change']! as String,
    visibility: j['class']! as String,
  );

  final String path;

  /// `added`, `modified`, `deleted` or `reclassified`, as `sc status` says.
  final String change;

  /// `public`, `private` or `never`.
  final String visibility;
}

/// `sc status --json`.
class Status {
  const Status({
    required this.branch,
    required this.head,
    required this.merging,
    required this.changes,
  });

  factory Status.fromJson(Map<String, Object?> j) => Status(
    branch: j['branch']! as String,
    head: j['head'] as String?,
    merging: j['merging'] as String?,
    changes: [
      for (final c in j['changes']! as List<Object?>)
        Change.fromJson(c! as Map<String, Object?>),
    ],
  );

  final String branch;
  final String? head;
  final String? merging;
  final List<Change> changes;
}

/// One entry of `sc log --json`.
class Commit {
  const Commit({
    required this.id,
    required this.message,
    required this.by,
    required this.time,
  });

  factory Commit.fromJson(Map<String, Object?> j) {
    final c = j['commit']! as Map<String, Object?>;
    final by = (c['by'] as Map<String, Object?>?) ?? const {};
    final who = [
      by['person'],
      by['agent'],
      by['model'],
    ].whereType<String>().join(', ');
    return Commit(
      id: j['id']! as String,
      message: c['message']! as String,
      by: who,
      time: c['time']! as int,
    );
  }

  final String id;
  final String message;
  final String by;

  /// Seconds since 1970, UTC.
  final int time;
}

/// Where the app gets its state. Tests use [FakeScSource].
abstract interface class ScSource {
  Future<Status> status();
  Future<List<Commit>> log({int limit});

  /// Records every change here.
  Future<void> commit(String message);
}

/// `sc` failed. [message] is its stderr, which never holds file contents.
class ScError implements Exception {
  const ScError(this.command, this.exitCode, this.message);
  final String command;
  final int exitCode;
  final String message;
  @override
  String toString() => 'sc $command exited $exitCode: $message';
}

/// Runs the `sc` binary in [repo].
class CliScSource implements ScSource {
  /// A path to [sc] counts from where the app was started. Left as typed it
  /// would count from [repo], and a repository could plant a program there.
  ///
  /// [environment] is what it gets besides the app's own.
  CliScSource({
    required String sc,
    required this.repo,
    this.environment = const {},
  }) : sc = sc.contains(Platform.pathSeparator) || sc.contains('/')
           ? File(sc).absolute.path
           : sc;
  final String sc;
  final String repo;
  final Map<String, String> environment;

  /// Runs one command and reads its JSON with [parse]. Every way it can go
  /// wrong (no such program, a failure, output in another shape) is an
  /// [ScError], so the screen always has words to show.
  Future<T> run<T>(
    List<String> args,
    T Function(Object? json) parse, {
    String input = '',
    Set<int> okCodes = const {0},
  }) async {
    // Before what is only words to `sc`, or it would be one of them.
    final cut = args.contains('--') ? args.indexOf('--') : args.length;
    final (code, out, err) = await _start([
      ...args.take(cut),
      '--json',
      ...args.skip(cut),
    ], input);
    if (!okCodes.contains(code) || out.isEmpty) {
      throw ScError(args.first, code, err);
    }
    try {
      return parse(jsonDecode(out));
    } on FormatException {
      throw ScError(args.first, 0, _unreadable(args.first));
    } on TypeError {
      throw ScError(args.first, 0, _unreadable(args.first));
    }
  }

  /// Runs one command that has only words to say, and gives them.
  Future<String> say(List<String> args, {String input = ''}) async {
    final (code, out, err) = await _start(args, input);
    if (code != 0) throw ScError(args.first, code, err);
    return out;
  }

  Future<(int, String, String)> _start(List<String> args, String input) async {
    try {
      final p = await Process.start(
        sc,
        args,
        workingDirectory: repo,
        environment: environment,
      );
      final out = p.stdout.transform(utf8.decoder).join();
      final err = p.stderr.transform(utf8.decoder).join();
      try {
        p.stdin.write(input);
        await p.stdin.close();
      } on IOException {
        // It ended without reading; its exit code says why.
      }
      final [o, e] = await Future.wait([out, err]);
      return (await p.exitCode, o, e.trim());
    } on ProcessException catch (e) {
      throw ScError(args.first, e.errorCode, 'Could not run $sc: ${e.message}');
    } on FormatException {
      throw ScError(args.first, 0, _unreadable(args.first));
    }
  }

  String _unreadable(String command) =>
      'Could not read what sc $command printed. Is $sc SourceControl, and as '
      'new as this app?';

  @override
  Future<Status> status() =>
      run(['status'], (j) => Status.fromJson(j! as Map<String, Object?>));

  @override
  Future<List<Commit>> log({int limit = 20}) => run(
    ['log', '--limit', '$limit'],
    (j) => [
      for (final e in j! as List<Object?>)
        Commit.fromJson(e! as Map<String, Object?>),
    ],
  );

  @override
  Future<void> commit(String message) =>
      run(['commit', '--message=$message'], (_) {});
}

/// Fixed data for tests and demos. Set [error] to make every call fail.
class FakeScSource implements ScSource {
  FakeScSource({
    required this.statusValue,
    this.commits = const [],
    this.error,
  });
  Status statusValue;
  List<Commit> commits;
  ScError? error;
  int calls = 0;

  @override
  Future<Status> status() async {
    calls++;
    if (error case final e?) throw e;
    return statusValue;
  }

  @override
  Future<List<Commit>> log({int limit = 20}) async {
    if (error case final e?) throw e;
    return commits.take(limit).toList();
  }

  final committed = <String>[];
  @override
  Future<void> commit(String message) async {
    if (error case final e?) throw e;
    committed.add(message);
    statusValue = Status(
      branch: statusValue.branch,
      head: statusValue.head,
      merging: null,
      changes: const [],
    );
  }
}
