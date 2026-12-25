// State and actions of the Branches screen, and of a branch's work: what it
// brings and what merging it would do.
import 'package:flutter/foundation.dart';

import 'diff.dart';
import 'model.dart';
import 'sc_source.dart';

/// A branch that is open: its files, their lines, and merging it.
mixin BranchWork on ScreenModel {
  ScSource get repo;

  /// The branch you are on: what a merge goes into.
  String? current;

  /// The branch that is being merged here, until that is settled.
  String? get merging => _merging;
  String? _merging;
  set merging(String? branch) {
    // Merge comes back then.
    if (_merging != null && branch == null) _mergeCame = now();
    _merging = branch;
  }

  /// Its last commit, when that was read.
  String? head;

  String? _branch, _from;

  /// Where it started, when who opened it knew.
  String? _start;

  /// The commit of the branch that is shown: its name may be another one's
  /// by now.
  String? _tip;

  /// What the branch changed since [_from]; null while it is read, or when
  /// [cannot] says why it could not be.
  List<Change>? files;
  String? cannot;

  /// What merging it would do; null while that is worked out.
  Forecast? forecast;
  final _open = OpenLines();
  int _ask = 0;

  /// When Merge came on the screen. Something else could be there before.
  DateTime? _mergeCame;

  String? get openFile => _open.path;
  List<DiffLine>? get lines => _open.lines;
  String? get without => _open.without;
  Change? get shownChange =>
      files?.where((c) => c.path == _open.path).firstOrNull;

  /// There is something to merge, it is on screen, and nothing is in the way
  /// of trying.
  bool get canMerge =>
      _branch != null &&
      merging == null &&
      files != null &&
      forecast != null &&
      forecast!.outcome != 'up-to-date' &&
      forecast!.outcome != 'needs-vault' &&
      forecast!.outcome != 'same-name';

  /// Called when a merge was done: `true`, or stopped to ask: `false`.
  void Function({required bool clean})? onMerged;

  /// Called with every read, when [current] and [merging] are known.
  void Function()? onRead;

  /// Opens [branch], or nothing. [from]: where it started. [known]: what
  /// merging it would do, when that was already asked.
  @protected
  void openWork(String? branch, {String? from, Forecast? known}) {
    _ask++;
    _branch = branch;
    _from = _start = from;
    _tip = known?.tip;
    files = null;
    cannot = null;
    forecast = known;
    closeFile();
  }

  @protected
  Future<void> readWork() async {
    final ask = _ask;
    final branch = _branch;
    if (branch == null) return;
    List<Change>? f;
    Forecast? would;
    String? why, from;
    try {
      // What is merged is this commit, so its files are the ones to show.
      would = await repo.forecast(branch);
      // Of one that is merged already: what it brought, when that is known.
      from = would.outcome == 'up-to-date' ? _start ?? would.base : would.base;
      f = from == null ? const [] : await repo.between(from, would.tip);
    } on ScError catch (e) {
      why = e.message;
    }
    if (ask != _ask) return;
    if (would != null) {
      _from = from;
      _tip = would.tip;
    }
    final could = canMerge;
    files = f;
    forecast = would;
    cannot = why;
    if (canMerge && !could) _mergeCame = now();
    if (shownChange == null) closeFile();
    changed();
    if (_open.path != null) await _readFile();
    emit('state', {
      'branch': branch,
      'files': f?.length,
      'merge': would?.outcome,
      'cannot': why,
    });
  }

  /// Opens one file of the branch.
  Future<void> showFile(String path) async {
    emit('action', {'id': ChangesModel.fileId(path)});
    _open.show(path);
    over(Went.opening);
    changed();
    await _readFile();
  }

  /// Until the answer is here, the lines read before stay.
  Future<void> _readFile() async {
    final tip = _tip!, from = _from!;
    var bad = false;
    final done = await _open.read(
      (path) => repo.patchBetween(from, tip, path),
      (e) {
        bad = true;
        failed(e, Went.opening);
      },
    );
    if (!done) return;
    if (!bad) over(Went.opening);
    changed();
  }

  /// Closes the open file. False when none was.
  @protected
  bool closeFile() {
    if (_open.path == null) return false;
    _open.show(null);
    over(Went.opening);
    return true;
  }

  /// Done or refused, a line about it comes or goes above the buttons, and
  /// one of them comes where another was.
  @override
  Future<bool> perform(
    String id,
    Future<void> Function() act, [
    Map<String, Object?> data = const {},
  ]) async {
    try {
      return await super.perform(id, act, data);
    } finally {
      moved();
    }
  }

  /// Merges what is shown, into the branch that is named. When either is
  /// another by now, nothing is merged and it is read again.
  Future<void> merge() async {
    final branch = _branch, into = current, at = head, seen = forecast;
    if (!canMerge || held || branch == null) return;
    if (tooSoon('merge', since: _mergeCame)) return;
    var clean = true;
    final ok = await perform('merge', () async {
      final now = await _stillOn(into, 'merged');
      final would = await repo.forecast(branch);
      if (now.tips[into] != at ||
          would.tip != seen!.tip ||
          would.outcome != seen.outcome) {
        throw ScError(
          'merge',
          0,
          '$branch or $into was changed since you last looked, so nothing '
              'was merged. Look again.',
        );
      }
      clean = await repo.merge(branch);
    }, {'branch': branch});
    if (!ok) return;
    notice = clean
        ? 'Merged $branch into $into. Undo is on the Changes screen.'
        : null;
    changed();
    onMerged?.call(clean: clean);
  }

  /// Another program may have gone to another branch meanwhile.
  Future<Branches> _stillOn(String? branch, String done) async {
    final all = await repo.branches(), now = all.current;
    if (now == branch) return all;
    throw ScError(
      'branch',
      0,
      'You are now on $now, no longer on $branch, so nothing was $done. '
          'Look again.',
    );
  }

  /// In words, what merging would do.
  String get mergeWords {
    final into = current ?? 'this branch';
    if (merging case final m?) {
      return 'First finish merging $m, or leave that merge, on the Changes '
          'screen.';
    }
    return switch (forecast?.outcome) {
      _ when cannot != null => cannot!,
      null => 'Working out what a merge would do…',
      'up-to-date' => 'All of it is already in $into.',
      'needs-vault' =>
        'Merging it needs private files that you cannot open here. In a '
            'terminal, `sc private setup` makes a vault (or set SC_VAULT_DIR '
            'and SC_VAULT_KEY_FILE and start this program again). If you were '
            'not let in yet, someone who can read them runs `sc private share` '
            'for you, and you run `sc pull`.',
      'same-name' =>
        'It cannot be merged yet: ${forecast!.conflicts.map(plain).join(' and ')} '
            'would be one file on Windows and macOS. Rename one of them, on '
            'its branch, first.',
      'would-conflict' =>
        'Clashes with $into in '
            '${countOf(forecast!.conflicts.length, 'file', 'files')}. Merge '
            'it, and you choose what to keep.',
      _ => 'Merges into $into without a clash.',
    };
  }

  @protected
  List<Control> workControls() => [
    if (openFile == null) ...[
      if (canMerge)
        Control('merge', 'button', 'Merge into $current', enabled: !held),
      for (final c in files ?? const <Change>[])
        Control(
          ChangesModel.fileId(c.path),
          'row',
          '${c.change} ${c.path}, ${c.visibility}',
        ),
    ] else if (lines?.isNotEmpty ?? false)
      const Control('diff', 'text', 'Lines'),
  ];

  @protected
  Map<String, Object?>? workJson() => _branch == null
      ? null
      : {
          'branch': _branch,
          'from': _from,
          'into': current,
          'merge': forecast?.outcome,
          'clashes': forecast?.conflicts,
          'cannot': cannot,
          'files': [
            for (final c in files ?? const <Change>[])
              {
                'id': ChangesModel.fileId(c.path),
                'path': c.path,
                'change': c.change,
                'visibility': c.visibility,
              },
          ],
          'open': openFile == null
              ? null
              : {
                  ..._open.toJson(),
                  'read': [
                    'sc',
                    'diff',
                    '--patch',
                    '--path=$openFile',
                    _from,
                    _tip,
                  ],
                },
        };
}

/// Every branch, how each would merge into the one you are on, and going to
/// another.
class BranchesModel extends ScreenModel with BranchWork {
  BranchesModel(this.repo, {super.clock, super.onEvent});
  @override
  final ScSource repo;

  /// The others, by name.
  List<Forecast> others = const [];

  /// The branch that is open.
  String? selected;

  /// What a new branch is to be called.
  String name = '';

  static String branchId(String name) => 'on:$name';
  static const nameLabel = 'Name of a new branch';

  @override
  bool get isOpen => selected != null;

  Forecast? get _chosen =>
      others.where((f) => f.branch == selected).firstOrNull;

  @override
  Future<void> read() async {
    final s = await repo.status();
    final f = await repo.forecasts();
    current = s.branch;
    head = s.head;
    merging = s.merging;
    onRead?.call();
    others = f;
    final chosen = _chosen;
    if (chosen == null) {
      selected = null;
      openWork(null);
    } else if (_branch != chosen.branch || _from != chosen.base) {
      openWork(chosen.branch, from: chosen.base, known: chosen);
    }
  }

  @override
  Future<void> reread() => readWork();

  @override
  Map<String, Object?> counts() => {'branches': others.length + 1};

  Future<void> select(String? branch) async {
    emit('action', {
      'id': branch == null ? 'clear-selection' : branchId(branch),
    });
    selected = branch;
    // In a narrow window what opens is where the list was.
    moved();
    final f = _chosen;
    openWork(f?.branch, from: f?.base, known: f);
    changed();
    await readWork();
  }

  @override
  void back() {
    emit('action', {'id': 'back'});
    moved();
    if (!closeFile()) {
      selected = null;
      openWork(null);
    }
    changed();
  }

  void typeName(String text) {
    if (text == name) return;
    name = text;
    changed();
  }

  /// Not while merging: that stays with the branch it goes into.
  bool get canLeave => !held && merging == null;
  bool get canCreate => canLeave && name.trim().isNotEmpty;

  /// Makes a branch where you are and goes to it. What is not committed
  /// comes along.
  Future<void> create() async {
    if (!canCreate || tooSoon('create-branch')) return;
    final n = name.trim(), from = current;
    if (await perform('create-branch', () async {
      await _stillOn(from, 'made');
      await repo.switchTo(n, create: true);
      name = '';
    })) {
      notice = 'You are on $n, a new branch.';
      changed();
    }
  }

  Future<void> go() async {
    final to = selected;
    if (to == null || !canLeave || tooSoon('switch')) return;
    if (await perform('switch', () => repo.switchTo(to), {'branch': to})) {
      notice = 'You are on $to now.';
      changed();
    }
  }

  @override
  List<Control> controls() => [
    ...frameControls(),
    const Control('new-branch', 'textfield', nameLabel),
    Control('create-branch', 'button', 'Create', enabled: canCreate),
    for (final f in others)
      Control(branchId(f.branch), 'row', '${f.branch}, ${forecastWords(f)}'),
    if (isOpen) const Control('back', 'button', 'Back'),
    if (isOpen && openFile == null)
      Control('switch', 'button', 'Switch to it', enabled: canLeave),
    ...workControls(),
  ];

  @override
  Map<String, Object?> dumpState() => {
    ...common('branches'),
    'branch': current,
    'merging': merging,
    'selected': selected,
    'new_branch': name,
    'branches': [
      for (final f in others)
        {
          'id': branchId(f.branch),
          'branch': f.branch,
          'tip': f.tip,
          'by': f.by,
          'merge': f.outcome,
          'clashes': f.conflicts,
        },
    ],
    'work': workJson(),
  };
}

/// Short, for a badge.
String forecastWords(Forecast f) => switch (f.outcome) {
  'up-to-date' => 'merged',
  'would-conflict' => 'clashes',
  'needs-vault' => 'needs the vault',
  'same-name' => 'needs a new name',
  _ => 'can merge',
};
