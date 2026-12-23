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
const _whereToPutIt =
    'Put it beside this program, or say where it is with --sc or SC_BIN, '
    'then start this program again.';

class CliScSource implements ScSource {
  /// A path to [sc] counts from where the app was started. Left as typed it
  /// would count from [repo], and a repository could plant a program there.
  CliScSource({required String sc, required this.repo})
    : sc = sc.contains(Platform.pathSeparator) || sc.contains('/')
          ? File(sc).absolute.path
          : sc;
  final String sc;
  final String repo;

  /// Runs one command and reads its JSON with [parse]. Every way it can go
  /// wrong (no such program, a failure, output in another shape) is an
  /// [ScError], so the screen always has words to show.
  Future<T> _run<T>(List<String> args, T Function(Object? json) parse) async {
    final ProcessResult r;
    try {
      r = await Process.run(
        sc,
        [...args, '--json'],
        workingDirectory: repo,
        stdoutEncoding: utf8,
        stderrEncoding: utf8,
      );
    } on ProcessException catch (e) {
      // The system says "no such file" for the folder too; don't blame `sc`.
      if (!Directory(repo).existsSync()) {
        throw ScError(args.first, e.errorCode, 'There is no folder $repo.');
      }
      throw ScError(
        args.first,
        e.errorCode,
        'Could not run $sc: ${e.message}. $_whereToPutIt',
      );
    } on FormatException {
      throw ScError(args.first, 0, _unreadable(args.first));
    }
    if (r.exitCode != 0) {
      throw ScError(args.first, r.exitCode, (r.stderr as String).trim());
    }
    try {
      return parse(jsonDecode(r.stdout as String));
    } on FormatException {
      throw ScError(args.first, 0, _unreadable(args.first));
    } on TypeError {
      throw ScError(args.first, 0, _unreadable(args.first));
    }
  }

  String _unreadable(String command) =>
      'Could not read what sc $command printed. Is $sc SourceControl, and as '
      'new as this app?';

  @override
  Future<Status> status() =>
      _run(['status'], (j) => Status.fromJson(j! as Map<String, Object?>));

  @override
  Future<List<Commit>> log({int limit = 20}) => _run(
    ['log', '--limit', '$limit'],
    (j) => [
      for (final e in j! as List<Object?>)
        Commit.fromJson(e! as Map<String, Object?>),
    ],
  );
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
}

/// Windows without an `sc` to run: plain `sc` there is Windows' own Service
/// Control. Says so on the screen, because a program started from a folder
/// has nowhere else to say it.
class NoScSource implements ScSource {
  const NoScSource();
  static const _why = ScError(
    'sc',
    0,
    'There is no sc to run. $_whereToPutIt '
        '(On Windows, plain "sc" is Service Control.)',
  );

  @override
  Future<Status> status() async => throw _why;

  @override
  Future<List<Commit>> log({int limit = 20}) async => throw _why;
}
