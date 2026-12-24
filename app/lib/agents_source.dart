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

  String get words =>
      '$name ${passed ? 'passed' : 'failed'} in '
      '${seconds.toStringAsFixed(1)} s';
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
    required this.commands,
    required this.private,
    required this.started,
    this.wholeComputer = false,
    this.moreFiles = 0,
    this.moreLeftOut = 0,
    this.checks = const [],
    this.notes = const [],
    this.sentBack = 0,
    this.merged = false,
    this.open = false,
    this.noCommands,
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
    // What an older `sc` recorded says nothing of either: then it could.
    commands: j['commands'] as bool? ?? true,
    wholeComputer: j['whole_computer'] as bool? ?? false,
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
    noCommands: j['no_commands'] as String?,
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

  /// Whether it could run commands, and whether those could reach all that
  /// the person's account can.
  final bool commands, wholeComputer;
  final bool private;

  /// How its work fared, the last time, and what a person should know before
  /// taking it.
  final List<Check> checks;
  final List<String> notes;

  /// How often its work did not pass and it was told to mend it.
  final int sentBack;

  /// Its work is in the branch it started from.
  final bool merged;

  /// Its agent program is elsewhere, and works through `sc` until it is closed.
  final bool open;

  /// Why `sc` started no commands for it, when it did not.
  final String? noCommands;

  int get changed => files.length + moreFiles;

  /// Seconds since 1970, UTC.
  final int started;

  /// How it ended, in words.
  String get ending {
    final words = switch (outcome) {
      'running' => 'Working',
      'done' => 'Done',
      'no-changes' => 'No changes',
      'failed' => 'Failed',
      'timed-out' => 'Out of time',
      'refused' => 'Refused',
      'stopped' => 'Stopped',
      _ => outcome,
    };
    if (leftOut.isNotEmpty) return '$words, files left out';
    return notes.isEmpty ? words : '$words, look first';
  }

  /// It has not ended.
  bool get works => outcome == 'running';

  /// It works on this computer, so it can be ended from here.
  bool get canStop => works && !open;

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
    this.status,
  });

  factory Reached.fromJson(Map<String, Object?> j) => Reached(
    tool: j['tool']! as String,
    target: j['target']! as String,
    outcome: j['outcome']! as String,
    why: j['why'] as String?,
    status: j['status'] as int?,
  );

  final String tool, target, outcome;
  final String? why;

  /// What the site answered with.
  final int? status;

  /// How it went, in words; nothing when it went well.
  String get problem => switch (status) {
    final s? when s >= 400 => 'got $s',
    _ => outcome == 'ok' ? '' : outcome,
  };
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
    this.source = 'github',
    this.commit = '',
    this.error,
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
      source: o['source'] as String? ?? '',
      commit: o['commit'] as String? ?? '',
      error: j['error'] as String?,
    );
  }

  final String record, url;

  /// `github`, or how else it came. Only the first can be updated.
  final String source;

  /// The commit there that it is from; empty when that is not known.
  final String commit;
  final String? license, concern;

  /// Why its record could not be read. The rest says nothing then.
  final String? error;

  /// Where it is here: a folder, or one file.
  String get place {
    if (record == 'sc-origin.json') return 'the whole repository';
    return record.endsWith('/sc-origin.json')
        ? record.substring(0, record.length - 'sc-origin.json'.length)
        : record.replaceFirst(RegExp(r'\.sc-origin\.json$'), '');
  }

  final int files, edited, missing;
}

/// What an update would do to an import, or did.
class Newer {
  const Newer({
    required this.record,
    this.commit = '',
    this.changes = 0,
    this.conflicts = const [],
    this.warnings = const [],
    this.error,
  });

  factory Newer.fromJson(Map<String, Object?> j) {
    int n(String k) => (j[k]! as List<Object?>).length;
    return Newer(
      record: j['record']! as String,
      commit: j['commit'] as String? ?? '',
      changes: n('written') + n('removed') + n('merged') + n('conflicts'),
      conflicts: (j['conflicts']! as List<Object?>).cast<String>(),
      warnings: (j['warnings'] as List<Object?>? ?? const []).cast<String>(),
      error: j['error'] as String?,
    );
  }
  final String record;

  /// The commit it comes to.
  final String commit;

  /// Files that come, go or change.
  final int changes;

  /// Files where your edits and the newer ones meet.
  final List<String> conflicts;

  /// Worth a look, such as a licence that is another one now.
  final List<String> warnings;

  /// Why this one could not be asked about.
  final String? error;
  bool get any => changes > 0;
}

abstract interface class AgentsSource {
  Future<List<AgentRun>> runs();
  Future<List<Harness>> harnesses();
  Future<List<Reached>> reached(String run);

  /// Ends when the run does.
  Future<void> start(String task, String harness);

  /// Ends it now. What it did so far goes on its branch, unless it is
  /// refused.
  Future<void> stop(String run);
  Future<List<Import>> imports();

  /// What updating each import would do, or [record] alone; changes nothing.
  Future<List<Newer>> newer([String? record]);
  Future<Newer> update(String record);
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
  Future<void> stop(String run) =>
      sc.run(['agent', 'stop', run], (_) {}, okCodes: const {0});

  /// Exit 1 says that a record could not be read; the others are there.
  @override
  Future<List<Import>> imports() => sc.run(
    ['origins', 'list'],
    (j) => _list(j, Import.fromJson),
    okCodes: const {0, 1},
  );

  // Exit 1 is an answer too: some could not be asked, or edits meet.
  @override
  Future<List<Newer>> newer([String? record]) => sc.run(
    [
      'origins',
      'update',
      '--dry-run',
      if (record != null) ...['--', record],
    ],
    (j) => _list(j, Newer.fromJson),
    okCodes: const {0, 1},
  );

  @override
  Future<Newer> update(String record) => sc.run(
    ['origins', 'update', '--', record],
    (j) => _list(j, Newer.fromJson).single,
    okCodes: const {0, 1},
  );
}

/// Fixed data for tests and demos.
class FakeAgentsSource implements AgentsSource {
  FakeAgentsSource({
    this.runsValue = const [],
    this.harnessesValue = const [],
    this.reachedValue = const [],
    this.importsValue = const [],
    this.newerValue = const [],
    this.error,
  });
  List<AgentRun> runsValue;
  List<Harness> harnessesValue;
  List<Reached> reachedValue;
  List<Import> importsValue;
  List<Newer> newerValue;
  ScError? error;
  final updated = <String>[];
  final started = <(String, String)>[];
  final stopped = <String>[];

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
  Future<List<Newer>> newer([String? record]) async => _give([
    for (final n in newerValue)
      if (record == null || n.record == record) n,
  ]);
  @override
  Future<Newer> update(String record) async {
    updated.add(_give(record));
    return newerValue.firstWhere((n) => n.record == record);
  }

  @override
  Future<void> start(String task, String harness) async {
    started.add((task, harness));
    _give(null);
  }

  @override
  Future<void> stop(String run) async => stopped.add(_give(run));
}
