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

/// A folder without Windows' `\\?\` in front: programs cannot start there,
/// and people do not write it.
String? plainFolder(String? dir) {
  if (dir == null || !dir.startsWith(r'\\?\')) return dir;
  final rest = dir.substring(4);
  return rest.startsWith(r'UNC\') ? r'\\' + rest.substring(4) : rest;
}

/// `sc status --json`.
class Status {
  const Status({
    required this.branch,
    required this.head,
    required this.merging,
    required this.changes,
    this.root,
    this.mergingCommit,
  });

  factory Status.fromJson(Map<String, Object?> j) => Status(
    branch: j['branch']! as String,
    head: j['head'] as String?,
    merging: j['merging'] as String?,
    mergingCommit: j['merging_commit'] as String?,
    root: plainFolder(j['root'] as String?),
    changes: [
      for (final c in j['changes']! as List<Object?>)
        Change.fromJson(c! as Map<String, Object?>),
    ],
  );

  final String branch;
  final String? head;
  final String? merging;

  /// The commit of that branch: the branch may have others by now.
  final String? mergingCommit;

  /// The repository's own folder; paths count from it.
  final String? root;
  final List<Change> changes;
}

/// One entry of `sc log --json`.
class Commit {
  const Commit({
    required this.id,
    required this.message,
    required this.by,
    required this.time,
    String? who,
  }) : who = who ?? by;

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
      who: switch (by) {
        {'agent': final String agent} =>
          '$agent${by['model'] == null ? '' : ' (${by['model']})'}'
              '${by['person'] == null ? '' : ' for ${by['person']}'}',
        _ => null,
      },
    );
  }

  final String id;
  final String message;
  final String by;

  /// The same as a phrase: "builder (some-model) for sam".
  final String who;

  /// Seconds since 1970, UTC.
  final int time;
}

/// One changed file's lines, or why there are none to show.
class Patch {
  const Patch({this.text = '', this.without});

  factory Patch.fromJson(Map<String, Object?> j) {
    final changes = j['changes']! as List<Object?>;
    // Changed back since the list was read.
    if (changes.isEmpty) return const Patch();
    final c = changes.single! as Map<String, Object?>;
    final without = c['no_patch'] as String?;
    return Patch(
      text: without == null ? c['patch']! as String : '',
      without: without,
    );
  }

  /// A unified diff.
  final String text;

  /// `binary`, `unreadable`, `too-large` or `too-long`, as `sc` says.
  final String? without;
}

/// `sc show --json`: one commit and the files it changed.
class CommitDetail {
  const CommitDetail({required this.commit, required this.changes});

  factory CommitDetail.fromJson(Map<String, Object?> j) => CommitDetail(
    commit: Commit.fromJson(j),
    changes: [
      for (final c in j['changes']! as List<Object?>)
        Change.fromJson(c! as Map<String, Object?>),
    ],
  );

  final Commit commit;
  final List<Change> changes;
}

/// One place where both sides of a merge changed the same lines.
class Region {
  const Region({required this.ours, required this.theirs});
  final String ours, theirs;
}

/// One file of a merge that needs a decision, from `sc conflicts --json`.
class Conflict {
  const Conflict({
    required this.path,
    required this.kind,
    required this.regions,
    required this.oursBy,
    required this.theirsBy,
    this.hint = '',
    this.marks = false,
    this.edited = false,
    this.deletedBy,
  });

  factory Conflict.fromJson(Map<String, Object?> j) {
    List<String> by(String side) => [
      for (final e in j[side] as List<Object?>? ?? const [])
        '${(e! as Map)['by']}: '
            '${((e as Map)['message'] as String).split('\n').first}',
    ];
    return Conflict(
      path: j['path']! as String,
      kind: j['kind']! as String,
      regions: [
        for (final p in j['pieces'] as List<Object?>? ?? const [])
          if ((p! as Map)['conflict'] case final Map<String, Object?> c)
            Region(ours: c['ours']! as String, theirs: c['theirs']! as String),
      ],
      oursBy: by('ours_by'),
      theirsBy: by('theirs_by'),
      hint: j['hint'] as String? ?? '',
      marks: j['marks'] as bool? ?? false,
      edited: j['edited'] as bool? ?? false,
      deletedBy: j['deleted_by'] as String?,
    );
  }

  final String path;

  /// `text` when both sides can be kept; else `binary`, `delete-vs-change`
  /// or `both-moved`.
  final String kind;
  final List<Region> regions;

  /// Who changed it on each side, and why.
  final List<String> oursBy, theirsBy;

  /// `ours` or `theirs`, when that side deleted the file.
  final String? deletedBy;

  /// What the merge left in the folder, in `sc`'s words.
  final String hint;

  /// The merge's lines around both sides are still in the file.
  final bool marks;

  /// Someone worked on the file since the merge; taking a side replaces that.
  final bool edited;

  /// Settled in the file itself: `sc commit` takes it as it is.
  bool get byHand => edited && !marks;
}

/// What `sc commit` recorded.
class Committed {
  const Committed({
    required this.files,
    this.review = const [],
    this.skippedPrivate = 0,
  });

  factory Committed.fromJson(Map<String, Object?> j) => Committed(
    files: (j['changes']! as List<Object?>).length,
    review: (j['review'] as List<Object?>? ?? const []).cast<String>(),
    skippedPrivate: j['skipped_private'] as int? ?? 0,
  );
  final int files;

  /// Public files that a person should look at.
  final List<String> review;
  final int skippedPrivate;
}

/// The last move of a branch, from `sc journal --json`.
class Move {
  const Move({required this.branch, required this.action, this.now});

  factory Move.fromJson(Map<String, Object?> j) => Move(
    branch: j['branch']! as String,
    action: j['action']! as String,
    now: j['new'] as String?,
  );

  final String branch, action;

  /// Where it left the branch; `null`: with no commits.
  final String? now;
}

/// The branches, by name with their newest commit, and the one you are on.
class Branches {
  const Branches({required this.current, required this.tips});

  factory Branches.fromJson(Map<String, Object?> j) => Branches(
    current: j['current']! as String,
    tips: (j['branches']! as Map<String, Object?>).cast<String, String>(),
  );
  final String current;
  final Map<String, String> tips;
}

/// What merging a branch into this one would do right now.
class Forecast {
  const Forecast({
    required this.outcome,
    this.branch = '',
    this.tip = '',
    this.by = '',
    this.base,
    this.conflicts = const [],
  });

  /// Reads one entry of `sc overlap --json`.
  factory Forecast.fromJson(Map<String, Object?> j) => Forecast(
    outcome: j['outcome']! as String,
    branch: j['branch']! as String,
    tip: j['tip']! as String,
    by: j['by']! as String,
    base: j['base'] as String?,
    conflicts: (j['conflicts']! as List<Object?>).cast<String>(),
  );

  final String branch, tip, by;

  /// `up-to-date`, `would-fast-forward`, `would-merge`, `would-conflict`, or
  /// `needs-vault`: `sc` would refuse to merge it without the vault; or
  /// `same-name`: it would refuse the two files in [conflicts], whose names
  /// differ only in case.
  final String outcome;

  /// Where it left this branch; what it brings is counted from there.
  final String? base;
  final List<String> conflicts;
}

abstract interface class ScSource {
  Future<Status> status();
  Future<List<Commit>> log({int limit});

  /// Moves of every branch, oldest first.
  Future<List<Move>> journal();

  /// The lines of a file changed here.
  Future<Patch> patch(String path);

  /// One commit, and the lines of a file it changed.
  Future<CommitDetail> show(String id);
  Future<Patch> patchIn(String id, String path);

  /// Records every change here.
  Future<Committed> commit(String message, {bool skipPrivate});

  /// Takes the last move of the branch back; again: brings it back. Gives
  /// what it took back: `commit`, `merge`, `undo`…
  Future<String> undo();

  Future<List<Conflict>> conflicts();

  /// Another one when the file was written since: its size and time, never
  /// what is in it.
  Future<String> stamp(String path);

  /// Settles a file of a merge: `ours`, `theirs` or `both`.
  Future<void> resolve(String path, String take);
  Future<void> abortMerge();

  Future<Branches> branches();

  /// How each other branch would merge into this one.
  Future<List<Forecast>> forecasts();
  Future<Forecast> forecast(String branch);

  /// Merges [branch] into this one. False: some files need a decision.
  Future<bool> merge(String branch);

  /// Goes to another branch, or to a new one made here.
  Future<void> switchTo(String branch, {bool create});

  /// What changed from one commit or branch to another.
  Future<List<Change>> between(String from, String to);
  Future<Patch> patchBetween(String from, String to, String path);

  /// Makes the folder a repository.
  Future<void> init();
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

/// `sc` took longer than it may.
class ScTooSlow extends ScError {
  const ScTooSlow(String command, String message) : super(command, 0, message);
}

const _whereToPutIt =
    'Put it beside this program, or say where it is with --sc or SC_BIN, '
    'then start this program again.';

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
    this.readLimit = const Duration(minutes: 2),
    this.workLimit = const Duration(minutes: 10),
    this.longLimit = const Duration(hours: 1),
  }) : sc = sc.contains(Platform.pathSeparator) || sc.contains('/')
           ? File(sc).absolute.path
           : sc;
  final String sc;
  final String repo;
  final Map<String, String> environment;

  /// How long to wait for an `sc` that only reads what SourceControl keeps,
  /// for one that changes something, and for one that has every changed file
  /// to read, every branch to merge or the project to test. One that only
  /// reads is ended then. Another is never ended half way, only no longer
  /// waited for.
  final Duration readLimit, workLimit, longLimit;

  /// Commands, and what comes after some of them, that change nothing.
  static const _reads = {
    'status': null,
    'log': null,
    'journal': null,
    'diff': null,
    'show': null,
    'conflicts': null,
    'branch': null,
    'overlap': null,
    'files': {'list', 'read', 'search'},
    'jobs': {'list', 'show'},
    'env': {'show', 'changes'},
    'agent': {'list', 'show', 'harnesses'},
    'origins': {'list'},
    'private': {'status'},
    // How it stands, alone; every other word after it does something.
    'queue': {null, '--json'},
  };

  static bool _onlyReads(List<String> args) =>
      _reads.containsKey(args.first) &&
      (_reads[args.first]?.contains(args.elementAtOrNull(1)) ?? true);

  /// How long to wait for [args]; null is until it ends, as an agent's run
  /// has limits of its own.
  Duration? _limit(List<String> args) => switch (args) {
    ['agent', 'run', ...] => null,
    ['merge', '--abort', ...] => workLimit,
    ['commit' || 'merge', ...] => longLimit,
    ['status' || 'diff' || 'conflicts' || 'overlap', ...] => longLimit,
    ['files', 'search', ...] => longLimit,
    ['private', 'close-unsaved'] => readLimit,
    // It may read a whole vault, or take in all of a history.
    ['private', ...] => longLimit,
    _ => _onlyReads(args) ? readLimit : workLimit,
  };

  ScTooSlow _tooSlow(List<String> args, Duration after) {
    final time = after.inMinutes < 1
        ? '${after.inSeconds} seconds'
        : '${after.inMinutes} minutes';
    return ScTooSlow(
      args.first,
      _onlyReads(args)
          ? 'sc ${args.first} gave no answer in $time, so it was ended. Is '
                'the disk slow, or out of reach? Refresh tries again.'
          : 'sc ${args.first} is not done after $time. It may still be '
                'running, so look with Refresh before you do it again.',
    );
  }

  /// The repository's own folder, once `sc status` said which it is. Paths
  /// count from it, and [repo] may be a folder inside it.
  String? _root;

  /// Runs one command and reads its JSON with [parse]. Every way it can go
  /// wrong (no such program, a failure, output in another shape) is an
  /// [ScError], so the screen always has words to show.
  ///
  /// [okCodes]: the exit codes that are an answer too, as `sc conflicts`
  /// has for "there are some".
  Future<T> run<T>(
    List<String> args,
    T Function(Object? json) parse, {
    String input = '',
    Set<int> okCodes = const {0},
  }) async {
    // Before what is only words to `sc`, or it would be one of them.
    final cut = args.contains('--') ? args.indexOf('--') : args.length;
    final out = await say(
      args.take(cut).contains('--json')
          ? args
          : [...args.take(cut), '--json', ...args.skip(cut)],
      input: input,
      okCodes: okCodes,
      silent: false,
    );
    try {
      return parse(jsonDecode(out));
    } on FormatException {
      throw ScError(args.first, 0, _unreadable(args.first));
    } on TypeError {
      throw ScError(args.first, 0, _unreadable(args.first));
    } on StateError {
      throw ScError(args.first, 0, _unreadable(args.first));
    }
  }

  /// Runs one command that has only words to say, and gives them. [input] is
  /// what it reads on standard input. Not [silent]: it has to say something,
  /// or it failed whatever its exit code.
  Future<String> say(
    List<String> args, {
    String input = '',
    Set<int> okCodes = const {0},
    bool silent = true,
  }) async {
    final ProcessResult r;
    final folder = _root ?? repo;
    try {
      final p = await Process.start(
        sc,
        args,
        workingDirectory: folder,
        environment: environment,
      );
      final done = _finish(p, input), limit = _limit(args);
      r = limit == null
          ? await done
          : await done.timeout(
              limit,
              onTimeout: () {
                if (_onlyReads(args)) p.kill();
                throw _tooSlow(args, limit);
              },
            );
    } on ProcessException catch (e) {
      // The system says "no such file" for the folder too; don't blame `sc`.
      if (!Directory(folder).existsSync()) {
        throw ScError(args.first, e.errorCode, 'There is no folder $folder.');
      }
      // "Argument list too long", and how Windows says it.
      if (e.errorCode == (Platform.isWindows ? 206 : 7)) {
        throw ScError(
          args.first,
          e.errorCode,
          'That is too long to pass to sc. Make it shorter.',
        );
      }
      throw ScError(
        args.first,
        e.errorCode,
        'Could not run $sc: ${e.message}. $_whereToPutIt',
      );
    } on FormatException {
      throw ScError(args.first, 0, _unreadable(args.first));
    }
    if (!okCodes.contains(r.exitCode) ||
        (!silent && (r.stdout as String).isEmpty)) {
      final said = (r.stderr as String).trim();
      throw ScError(
        args.first,
        r.exitCode,
        said.startsWith('error: unrecognized subcommand')
            ? 'This sc ($sc) is too old for this screen. Install the newest '
                  'one, then press Refresh.'
            : _withCommand(said, args),
      );
    }
    return r.stdout as String;
  }

  /// Gives [p] its [input] and waits for all it has to say.
  static Future<ProcessResult> _finish(Process p, String input) async {
    final said = Future.wait([
      p.stdout.transform(utf8.decoder).join(),
      p.stderr.transform(utf8.decoder).join(),
    ]);
    // It may fail while the input is still going in; it is waited for below.
    said.ignore();
    try {
      p.stdin.write(input);
      await p.stdin.close();
    } on IOException {
      // It ended without reading; its exit code says why.
    }
    final [o, e] = await said;
    return ProcessResult(p.pid, await p.exitCode, o, e);
  }

  /// Where `sc` waits for a person's yes, the whole command that gives it: a
  /// button was pressed here, so "run it again" would say nothing.
  static String _withCommand(String said, List<String> args) {
    if (!said.contains('--allow-exposure')) return said;
    // A merge that got as far as its commit is still going on: that commit is
    // what is left to do.
    final commits = args.first == 'commit' || said.contains('commit refused');
    final words = [
      'sc',
      if (commits) 'commit -m "…"' else args.first,
      '--allow-exposure',
      if (commits && args.contains('--skip-private')) '--skip-private',
      if (!commits)
        for (final a in args.skip(1))
          if (a != '--json') RegExp(r'^[\w./:=+-]+$').hasMatch(a) ? a : '"$a"',
    ];
    return '$said\nTo agree, run this in a terminal: ${words.join(' ')}';
  }

  String _unreadable(String command) =>
      'Could not read what sc $command printed. Is $sc SourceControl, and as '
      'new as this app?';

  @override
  Future<Status> status() async {
    final Status s;
    try {
      s = await run([
        'status',
      ], (j) => Status.fromJson(j! as Map<String, Object?>));
    } on ScTooSlow {
      rethrow;
    } on ScError {
      if (await _rulesClash()) throw const ScError('status', 2, _settleRules);
      rethrow;
    }
    _root = s.root;
    return s;
  }

  /// The merge's marks are in the rules for who may see a file. Until they
  /// are settled `sc` can say that of no file, so there is no status.
  Future<bool> _rulesClash() async {
    try {
      return (await conflicts()).any((c) => c.path == _rules && c.marks);
    } on ScError {
      return false;
    }
  }

  static const _rules = '.sc-visibility';
  static const _settleRules =
      'Both sides of this merge changed $_rules, the rules for who may see a '
      'file, so nothing can be shown until that file is settled. Edit it, or '
      'run in a terminal: sc resolve --take ours $_rules (or theirs, or '
      'both). To leave the merge: sc merge --abort. Then press Refresh.';

  @override
  Future<List<Commit>> log({int limit = 20}) =>
      run(['log', '--limit', '$limit'], (j) => _all(j, Commit.fromJson));

  @override
  Future<List<Move>> journal() =>
      run(['journal', '--limit', '50'], (j) => _all(j, Move.fromJson));

  static List<T> _all<T>(Object? j, T Function(Map<String, Object?>) one) => [
    for (final e in j! as List<Object?>) one(e! as Map<String, Object?>),
  ];

  // Names go in as `--path=...`, or one that starts with a dash would be
  // taken for an option.
  @override
  Future<Patch> patch(String path) => run([
    'diff',
    '--patch',
    '--path=$path',
  ], (j) => Patch.fromJson(j! as Map<String, Object?>));

  @override
  Future<CommitDetail> show(String id) => run([
    'show',
    id,
  ], (j) => CommitDetail.fromJson(j! as Map<String, Object?>));

  @override
  Future<Patch> patchIn(String id, String path) => run([
    'show',
    id,
    '--patch',
    '--path=$path',
  ], (j) => Patch.fromJson(j! as Map<String, Object?>));

  @override
  Future<Committed> commit(String message, {bool skipPrivate = false}) => run([
    'commit',
    '--message=$message',
    if (skipPrivate) '--skip-private',
  ], (j) => Committed.fromJson(j! as Map<String, Object?>));

  @override
  Future<String> undo() =>
      run(['undo'], (j) => (j! as Map<String, Object?>)['undid']! as String);

  @override
  Future<List<Conflict>> conflicts() =>
      run(['conflicts'], (j) => _all(j, Conflict.fromJson), okCodes: {0, 1});

  @override
  Future<String> stamp(String path) async {
    final s = await File('${_root ?? repo}/$path').stat();
    return '${s.type} ${s.size} ${s.modified.microsecondsSinceEpoch}';
  }

  @override
  Future<void> resolve(String path, String take) =>
      say(['resolve', '--take', take, '--', path]);

  @override
  Future<void> abortMerge() => say(['merge', '--abort']);

  @override
  Future<Branches> branches() =>
      run(['branch'], (j) => Branches.fromJson(j! as Map<String, Object?>));

  @override
  Future<List<Forecast>> forecasts() =>
      run(['overlap'], (j) => _all(j, Forecast.fromJson), okCodes: _foretold);

  /// 1: there would be conflicts. 2: one needs the vault; or it failed, and
  /// then it printed no answer.
  static const _foretold = {0, 1, 2};

  @override
  Future<Forecast> forecast(String branch) => run(
    ['overlap', '--json', '--', branch],
    (j) => _all(j, Forecast.fromJson).single,
    okCodes: _foretold,
  );

  // 1 is an answer: there are conflicts.
  @override
  Future<bool> merge(String branch) => run(
    ['merge', '--json', '--', branch],
    (j) => (j! as Map<String, Object?>)['outcome']! as String != 'conflicts',
    okCodes: {0, 1},
  );

  @override
  Future<void> switchTo(String branch, {bool create = false}) =>
      say(['switch', if (create) '--create', '--', branch]);

  @override
  Future<List<Change>> between(String from, String to) => run([
    'diff',
    '--json',
    '--',
    from,
    to,
  ], (j) => _all((j! as Map<String, Object?>)['changes'], Change.fromJson));

  @override
  Future<Patch> patchBetween(String from, String to, String path) => run([
    'diff',
    '--patch',
    '--path=$path',
    '--json',
    '--',
    from,
    to,
  ], (j) => Patch.fromJson(j! as Map<String, Object?>));

  @override
  Future<void> init() async {
    _root = null;
    await say(['init']);
  }
}

/// Fixed data for tests and demos. Set [error] to make every call fail.
class FakeScSource implements ScSource {
  FakeScSource({
    required this.statusValue,
    this.commits = const [],
    this.patches = const {},
    this.details = const {},
    this.unsettled = const [],
    this.moves = const [],
    this.others = const [],
    this.error,
  });
  Status statusValue;

  /// The other branches. What each brings is under its name in [brings].
  List<Forecast> others;
  final brings = <String, List<Change>>{};
  List<Commit> commits;

  /// By path; by `id path` for a file in a commit or branch.
  Map<String, Patch> patches;
  Map<String, CommitDetail> details;
  List<Conflict> unsettled;
  List<Move> moves;
  ScError? error;
  int calls = 0, logs = 0;

  /// The files that a commit says to look at.
  List<String> review = const [];

  /// What was done, in order.
  final did = <String>[];

  T _or<T>(T value) {
    if (error case final e?) throw e;
    return value;
  }

  @override
  Future<Status> status() async {
    calls++;
    return _or(statusValue);
  }

  @override
  Future<List<Commit>> log({int limit = 20}) async {
    logs++;
    return _or(commits.take(limit).toList());
  }

  @override
  Future<List<Move>> journal() async => _or(moves);

  @override
  Future<Patch> patch(String path) async => _or(patches[path] ?? const Patch());

  @override
  Future<CommitDetail> show(String id) async =>
      _or(details[id]) ?? (throw ScError('show', 2, 'no commit $id'));

  @override
  Future<Patch> patchIn(String id, String path) async =>
      _or(patches['$id $path'] ?? const Patch());

  @override
  Future<Committed> commit(String message, {bool skipPrivate = false}) async {
    _or(null);
    did.add('commit${skipPrivate ? ' --skip-private' : ''} $message');
    final all = statusValue.changes;
    final left = skipPrivate
        ? all.where((c) => c.visibility == 'private').length
        : 0;
    statusValue = _with(changes: const []);
    return Committed(
      files: all.length - left,
      review: review,
      skippedPrivate: left,
    );
  }

  @override
  Future<String> undo() async {
    did.add(_or('undo'));
    final Status(:branch, :head) = statusValue;
    final last = moves.lastWhere((m) => m.branch == branch).action;
    moves = [...moves, Move(branch: branch, action: 'undo', now: head)];
    return last;
  }

  @override
  Future<List<Conflict>> conflicts() async => _or(unsettled);

  /// By path; one that is not here never changes.
  Map<String, String> stamps = {};

  @override
  Future<String> stamp(String path) async => stamps[path] ?? '';

  @override
  Future<void> resolve(String path, String take) async {
    did.add(_or('resolve $path $take'));
    unsettled = [
      for (final c in unsettled)
        if (c.path != path) c,
    ];
  }

  @override
  Future<void> abortMerge() async {
    did.add(_or('abort'));
    unsettled = const [];
    statusValue = _with(changes: const []);
  }

  @override
  Future<Branches> branches() async => _or(
    Branches(
      current: statusValue.branch,
      tips: {
        if (statusValue.head case final h?) statusValue.branch: h,
        for (final f in others) f.branch: f.tip,
      },
    ),
  );

  @override
  Future<List<Forecast>> forecasts() async => _or(others);

  @override
  Future<Forecast> forecast(String branch) async =>
      _or(others.where((f) => f.branch == branch).firstOrNull) ??
      (throw ScError('merge', 2, 'no branch named $branch'));

  @override
  Future<bool> merge(String branch) async {
    final clash = (await forecast(branch)).conflicts;
    did.add('merge $branch');
    others = [
      for (final f in others)
        f.branch == branch && clash.isEmpty
            ? Forecast(branch: branch, tip: f.tip, outcome: 'up-to-date')
            : f,
    ];
    if (clash.isNotEmpty) {
      statusValue = _with(changes: statusValue.changes, merging: branch);
    }
    return clash.isEmpty;
  }

  @override
  Future<void> switchTo(String branch, {bool create = false}) async {
    did.add(_or('switch ${create ? '--create ' : ''}$branch'));
    others = [
      for (final f in others)
        if (f.branch != branch) f,
      Forecast(
        branch: statusValue.branch,
        tip: statusValue.head ?? '',
        outcome: 'up-to-date',
      ),
    ];
    statusValue = _with(changes: statusValue.changes, branch: branch);
  }

  @override
  Future<List<Change>> between(String from, String to) async {
    final branch = _named(to);
    await forecast(branch);
    return brings[branch] ?? const [];
  }

  /// A branch goes by its last commit too.
  String _named(String to) =>
      others.where((f) => f.tip == to).firstOrNull?.branch ?? to;

  @override
  Future<Patch> patchBetween(String from, String to, String path) async =>
      _or(patches['${_named(to)} $path'] ?? const Patch());

  @override
  Future<void> init() async => did.add(_or('init'));

  Status _with({
    required List<Change> changes,
    String? merging,
    String? branch,
  }) => Status(
    branch: branch ?? statusValue.branch,
    head: statusValue.head,
    merging: merging,
    root: statusValue.root,
    changes: changes,
  );
}

/// Windows without an `sc` to run: plain `sc` there is Windows' own Service
/// Control. Says so on the screen, because a program started from a folder
/// has nowhere else to say it.
class NoScSource extends CliScSource {
  NoScSource({required super.repo}) : super(sc: '');

  @override
  Future<String> say(
    List<String> args, {
    String input = '',
    Set<int> okCodes = const {0},
    bool silent = true,
  }) async => throw const ScError(
    'sc',
    0,
    'There is no sc to run. $_whereToPutIt '
        '(On Windows, plain "sc" is Service Control.)',
  );
}
