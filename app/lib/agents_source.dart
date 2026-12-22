// Agent runs and imported files, read from `sc agent ... --json` and
// `sc origins list --json`. Starting a run is `sc agent run`: `sc` decides
// what the agent may do, never this app.
import 'sc_source.dart';

/// The project's build or tests, run on an agent's work.
class Check {
  const Check(this.name, {required this.passed, required this.seconds});
  factory Check.fromJson(Map<String, Object?> j) => Check(
    j['name']! as String,
    passed: j['passed']! as bool,
    seconds: (j['seconds']! as num).toDouble(),
  );
  final String name;
  final bool passed;
  final double seconds;
}

/// One run of `sc agent list --json`.
class AgentRun {
  const AgentRun({
    required this.id,
    required this.harness,
    required this.task,
    required this.outcome,
    required this.branch,
    required this.base,
    required this.summary,
    required this.why,
    required this.files,
    required this.leftOut,
    required this.shell,
    required this.private,
    required this.started,
    this.moreFiles = 0,
    this.moreLeftOut = 0,
    this.checks = const [],
    this.notes = const [],
    this.sentBack = 0,
    this.merged = false,
    this.open = false,
  });

  factory AgentRun.fromJson(Map<String, Object?> j) => AgentRun(
    id: j['id']! as String,
    harness: j['harness']! as String,
    task: j['task']! as String,
    outcome: j['outcome']! as String,
    branch: j['branch']! as String,
    base: j['base']! as String,
    summary: j['summary'] as String? ?? '',
    why: j['why'] as String?,
    files: [
      for (final f in j['files'] as List<Object?>? ?? const [])
        (f! as Map<String, Object?>)['path']! as String,
    ],
    leftOut: [
      for (final f in j['left_out'] as List<Object?>? ?? const []) f! as String,
    ],
    shell: j['shell']! as bool,
    private: j['private']! as bool,
    started: j['started']! as int,
    moreFiles: j['more_files'] as int? ?? 0,
    moreLeftOut: j['more_left_out'] as int? ?? 0,
    checks: _list(j['checks'] ?? const <Object?>[], Check.fromJson),
    notes: [
      for (final n in j['notes'] as List<Object?>? ?? const []) n! as String,
    ],
    sentBack: j['sent_back'] as int? ?? 0,
    merged: j['merged'] == true,
    open: j['open'] == true,
  );

  final String id, harness, task, branch, base, summary;

  /// `running`, `done`, `no-changes`, `failed`, `timed-out`, `refused` or
  /// `stopped`.
  final String outcome;
  final String? why;

  /// What it changed, and what it made that is not on its branch: private
  /// here, never stored, or no plain file. `sc` names some and counts the rest.
  final List<String> files, leftOut;
  final int moreFiles, moreLeftOut;
  final bool shell, private;

  /// How its work fared, and what a person should know about it.
  final List<Check> checks;
  final List<String> notes;

  /// How often its work did not pass and it was told to mend it.
  final int sentBack;

  /// Its work is in the branch it started from.
  final bool merged;

  /// Its harness is on another computer.
  final bool open;

  bool get running => outcome == 'running';

  /// There is work that is not in the branch it started from.
  bool get canMerge => changed > 0 && !merged && !running;

  int get changed => files.length + moreFiles;

  /// Seconds since 1970, UTC.
  final int started;

  /// Someone has to look at it.
  bool get needsYou =>
      const {'failed', 'timed-out', 'refused', 'stopped'}.contains(outcome) ||
      leftOut.isNotEmpty ||
      notes.isNotEmpty;
}

/// One thing a run reached outside, or was refused.
class Reached {
  const Reached({
    required this.tool,
    required this.target,
    required this.outcome,
    required this.why,
  });

  factory Reached.fromJson(Map<String, Object?> j) => Reached(
    tool: j['tool']! as String,
    target: j['target']! as String,
    outcome: j['outcome']! as String,
    why: j['why'] as String?,
  );

  final String tool, target, outcome;
  final String? why;
}

/// An agent program, and whether it is installed.
class Harness {
  const Harness(this.name, {required this.installed, this.usual = false});
  factory Harness.fromJson(Map<String, Object?> j) => Harness(
    j['name']! as String,
    installed: j['program'] != null,
    usual: j['default'] == true,
  );
  final String name;
  final bool installed;

  /// The settings, or else what is installed, make it the one to use.
  final bool usual;
}

/// One import of `sc origins list --json`.
class Import {
  const Import({
    required this.record,
    required this.url,
    required this.license,
    required this.files,
    required this.edited,
    required this.missing,
    required this.concern,
  });

  factory Import.fromJson(Map<String, Object?> j) {
    final o = j['origin']! as Map<String, Object?>;
    return Import(
      record: j['record']! as String,
      url: o['url']! as String,
      license: (o['license'] as Map<String, Object?>?)?['spdx'] as String?,
      files: (o['files']! as Map<String, Object?>).length,
      edited: (j['edited']! as List<Object?>).length,
      missing: (j['missing']! as List<Object?>).length,
      concern: j['concern'] as String?,
    );
  }

  final String record, url;
  final String? license, concern;

  /// Where it is here: a folder, or one file.
  String get place {
    if (record == 'sc-origin.json') return 'the whole repository';
    return record.endsWith('/sc-origin.json')
        ? record.substring(0, record.length - 'sc-origin.json'.length)
        : record.replaceFirst(RegExp(r'\.sc-origin\.json$'), '');
  }

  final int files, edited, missing;
}

abstract interface class AgentsSource {
  Future<List<AgentRun>> runs();
  Future<List<Harness>> harnesses();
  Future<List<Reached>> reached(String run);

  /// Ends when the run does.
  Future<void> start(String task, String harness);
  Future<void> stop(String run);

  /// The lines a run changed.
  Future<String> diff(AgentRun run);

  /// Brings its work into the current branch. Gives what is in the way, if
  /// something is.
  Future<String?> merge(AgentRun run);
  Future<List<Import>> imports();
}

List<T> _list<T>(Object? j, T Function(Map<String, Object?>) one) => [
  for (final e in j! as List<Object?>) one(e! as Map<String, Object?>),
];

class CliAgentsSource implements AgentsSource {
  CliAgentsSource(this.sc);
  final CliScSource sc;

  @override
  Future<List<AgentRun>> runs() =>
      sc.run(['agent', 'list'], (j) => _list(j, AgentRun.fromJson));

  @override
  Future<List<Harness>> harnesses() =>
      sc.run(['agent', 'harnesses'], (j) => _list(j, Harness.fromJson));

  @override
  Future<List<Reached>> reached(String run) => sc.run([
    'agent',
    'show',
    run,
  ], (j) => _list((j! as Map<String, Object?>)['reached'], Reached.fromJson));

  /// The task goes in on standard input: as an argument, one that starts
  /// with a dash would be read as an option. Exit 1 is a run that ended
  /// badly, which its record tells.
  @override
  Future<void> start(String task, String harness) => sc.run(
    ['agent', 'run', '-', '--harness', harness],
    (_) {},
    input: task,
    okCodes: const {0, 1},
  );

  @override
  Future<void> stop(String run) => sc.run(['agent', 'stop', run], (_) {});

  @override
  Future<String> diff(AgentRun run) => sc.say(['diff', run.base, run.branch]);

  @override
  Future<String?> merge(AgentRun run) => sc.run(['merge', run.branch], (j) {
    final n = ((j! as Map<String, Object?>)['conflicts'] as List?)?.length;
    return (n ?? 0) == 0
        ? null
        : 'You and the agent changed the same lines in $n '
              '${n == 1 ? 'file' : 'files'}. Mend them on Code and commit, '
              'or take the merge back with `sc merge --abort`.';
  }, okCodes: const {0, 1});

  @override
  Future<List<Import>> imports() =>
      sc.run(['origins', 'list'], (j) => _list(j, Import.fromJson));
}

/// Fixed data for tests and demos.
class FakeAgentsSource implements AgentsSource {
  FakeAgentsSource({
    this.runsValue = const [],
    this.harnessesValue = const [],
    this.reachedValue = const [],
    this.importsValue = const [],
    this.error,
  });
  List<AgentRun> runsValue;
  List<Harness> harnessesValue;
  List<Reached> reachedValue;
  List<Import> importsValue;
  ScError? error;
  final started = <(String, String)>[];

  T _give<T>(T v) => error == null ? v : throw error!;

  @override
  Future<List<AgentRun>> runs() async => _give(runsValue);
  @override
  Future<List<Harness>> harnesses() async => _give(harnessesValue);
  @override
  Future<List<Reached>> reached(String run) async => _give(reachedValue);
  @override
  Future<List<Import>> imports() async => _give(importsValue);
  @override
  Future<void> start(String task, String harness) async {
    started.add((task, harness));
    _give(null);
  }

  final stopped = <String>[], merges = <String>[];
  String? inTheWay;
  String diffValue = '';
  @override
  Future<void> stop(String run) async {
    _give(null);
    stopped.add(run);
  }

  @override
  Future<String> diff(AgentRun run) async => _give(diffValue);
  @override
  Future<String?> merge(AgentRun run) async {
    _give(null);
    merges.add(run.branch);
    return inTheWay;
  }
}
