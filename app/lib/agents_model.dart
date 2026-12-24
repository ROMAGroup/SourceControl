// State and actions of the Agents and Imports screens; apart from widgets,
// like the other models.
import 'dart:async';

import 'package:flutter/foundation.dart';

import 'agents_source.dart';
import 'branches_model.dart';
import 'diff.dart';
import 'model.dart';
import 'sc_source.dart';

/// What is typed as a task, those that did not start and wait for the box to
/// be empty, and why, until somebody sees that.
typedef TaskDraft = ({String task, List<String> waiting, ScError? why});

/// [now] with [asked], which could not start, given back: in the box, or
/// waiting for it when another is being written.
TaskDraft givenBack(TaskDraft now, String asked, ScError e) =>
    now.task.trim().isEmpty
    ? (task: asked, waiting: now.waiting, why: e)
    : (
        task: now.task,
        waiting: [...now.waiting, asked],
        why: ScError(
          e.command,
          e.exitCode,
          // One that nobody saw yet may hold a task of its own.
          '${now.why == null ? '' : '${now.why!.message}\n'}'
          '${e.message} It comes back after you start the one in the box: $asked',
        ),
      );

/// Agent runs, the form that starts one, and a run's work.
class AgentsModel extends ScreenModel with BranchWork {
  AgentsModel(this.source, this.repo, {super.clock, super.onEvent});
  final AgentsSource source;
  @override
  final ScSource repo;

  List<AgentRun> runs = const [];
  List<Harness> harnesses = const [];

  /// What the selected run reached. `null`: not read, or no run selected.
  List<Reached>? reached;

  /// The last try to read [reached] failed.
  bool unreached = false;
  String? selected;
  String? harness;
  String task = '';

  /// Runs started here and not ended yet.
  int working = 0;

  /// One was started a moment ago, and `sc` may still refuse it.
  bool starting = false;

  static const taskLabel = 'What should the agent do?';
  static String runId(String id) => 'run:$id';
  static String harnessId(String name) => 'harness:$name';

  List<Harness> get installed => [
    for (final h in harnesses)
      if (h.installed) h,
  ];

  AgentRun? get run => runs.where((r) => r.id == selected).firstOrNull;
  bool get canStart => task.trim().isNotEmpty && harness != null;

  @override
  bool get isOpen => selected != null;

  /// How often to look while an agent works.
  static const watchEvery = Duration(seconds: 5);
  Timer? _watch;

  /// The screen is showing: a run that works is worth looking at, and what
  /// went wrong is seen.
  bool get showing => _showing;
  bool _showing = false;
  set showing(bool on) {
    _showing = on;
    _keepWatch();
  }

  void _keepWatch() {
    _watch?.cancel();
    _watch = null;
    // `sc` may list one that was started here only later.
    if (_showing && !disposed && (working > 0 || runs.any((r) => r.works))) {
      _watch = Timer(watchEvery, _look);
    }
  }

  /// Whether a run came, or ended. Only then is the rest read again.
  Future<void> _look() async {
    var same = true;
    try {
      final now = await source.runs();
      same =
          now.length == runs.length &&
          [
            for (final (i, r) in now.indexed)
              (r.id, r.outcome) == (runs[i].id, runs[i].outcome),
          ].every((x) => x);
    } on ScError {
      // Nobody asked; the next Refresh says it.
    }
    if (disposed) return;
    if (!same) await refreshQuietly();
    _keepWatch();
  }

  @override
  void dispose() {
    _watch?.cancel();
    super.dispose();
  }

  @override
  Map<String, Object?> counts() => {'runs': runs.length};

  @override
  Future<void> read() async {
    final s = await repo.status();
    final h = await source.harnesses();
    final r = await source.runs();
    final before = run;
    current = s.branch;
    head = s.head;
    merging = s.merging;
    onRead?.call();
    harnesses = h;
    runs = r;
    if (!installed.any((x) => x.name == harness)) {
      harness =
          (installed.where((x) => x.usual).firstOrNull ?? installed.firstOrNull)
              ?.name;
    }
    final now = run;
    if (now == null) {
      selected = null;
      _forgetReached();
      openWork(null);
    } else if (now.outcome != before?.outcome) {
      // Merge can come where Stop was.
      moved();
      _openRun(now);
    }
    _keepWatch();
  }

  /// Why a run did not start, for when somebody sees it.
  ScError? _unseen;

  /// Tasks that could not start, until the box has room.
  List<String> waiting = const [];

  TaskDraft get draft => (task: task, waiting: waiting, why: _unseen);
  set draft(TaskDraft d) {
    task = d.task;
    waiting = d.waiting;
    _unseen = d.why;
  }

  /// Called when a task could not start and this is not on screen any more.
  void Function(String task, ScError why)? onLost;

  /// A task that could not start is not lost, and why is said.
  Future<void> giveBack(String asked, ScError e) {
    draft = givenBack(draft, asked, e);
    changed();
    return readAgain();
  }

  @override
  Future<void> reread() async {
    if (task.trim().isEmpty && waiting.isNotEmpty) {
      task = waiting.first;
      waiting = waiting.sublist(1);
      // At once: what is typed into an empty box would replace it.
      changed();
    }
    if (selected case final id?) {
      await _readReached(id);
      await readWork();
    }
    // Last: nothing else that goes wrong takes its place.
    if (_showing) {
      if (_unseen case final e?) failed(e, Went.doing);
      _unseen = null;
    }
  }

  Future<void> _readReached(String id) async {
    List<Reached>? r;
    ScError? bad;
    try {
      r = await source.reached(id);
    } on ScError catch (e) {
      bad = e;
    }
    // Another run may have been chosen meanwhile.
    if (selected != id) return;
    if (bad != null) {
      failed(bad, Went.opening);
    } else {
      reached = r;
      if (unreached) over(Went.opening);
    }
    unreached = bad != null;
  }

  void _forgetReached() {
    reached = null;
    unreached = false;
  }

  /// Its work, when it left any: a run that changed nothing has no branch.
  void _openRun(AgentRun r) =>
      r.changed > 0 ? openWork(r.branch, from: r.base) : openWork(null);

  @override
  void back() {
    emit('action', {'id': 'back'});
    moved();
    if (!closeFile()) {
      selected = null;
      _forgetReached();
      openWork(null);
    }
    changed();
  }

  Future<void> select(String? id) async {
    emit('action', {'id': id == null ? 'clear-selection' : runId(id)});
    selected = id;
    // In a narrow window what opens is where the list was, Merge with it.
    moved();
    _forgetReached();
    openWork(null);
    if (run case final r?) _openRun(r);
    over(Went.opening);
    changed();
    if (id == null) return;
    await _readReached(id);
    changed();
    await readWork();
  }

  /// Ends the chosen run. What became of its work, the run says then.
  Future<void> stop() async {
    final r = run;
    if (r == null || !r.canStop || held || tooSoon('stop-run')) return;
    if (await perform('stop-run', () => source.stop(r.id), {'run': r.id})) {
      final now = runs.where((x) => x.id == r.id).firstOrNull;
      notice = switch (now) {
        null => 'It was stopped.',
        _ when now.works => 'It is being stopped.',
        _ when now.outcome != 'stopped' =>
          'It ended: ${now.ending}. Look at the run before you go on.',
        _ when now.leftOut.isNotEmpty =>
          'Stopped. Not all it did is on its branch: the run says what is not.',
        // It did not get to say what it left.
        _ when now.why == null && now.changed > 0 =>
          'Stopped. What is on its branch may not be all it did.',
        _ when now.why == null => 'Stopped, and it could not say what it did.',
        _ when now.notes.isNotEmpty =>
          'Stopped. The run says what to look at first.',
        _ when now.changed > 0 =>
          'Stopped. What it did so far is on its branch.',
        _ => 'Stopped. It had changed nothing.',
      };
      // Amber: someone has to look.
      look =
          now != null &&
          !now.works &&
          (now.outcome != 'stopped' ||
              now.leftOut.isNotEmpty ||
              now.notes.isNotEmpty ||
              now.why == null);
      changed();
    }
  }

  void choose(String name) {
    emit('action', {'id': harnessId(name)});
    harness = name;
    changed();
  }

  void setTask(String text) {
    if (text == task) return;
    task = text;
    changed();
  }

  /// Gives the agent the task and shows the run as soon as `sc` lists it.
  /// [settle] is how long to give `sc` to do so.
  Future<void> start({
    Duration settle = const Duration(milliseconds: 1500),
  }) async {
    if (!canStart || held || starting) return;
    emit('action', {'id': 'start', 'harness': harness});
    final asked = task.trim();
    working++;
    starting = true;
    task = '';
    _keepWatch();
    notice = null;
    over(Went.doing);
    changed();
    var ended = false;
    final done = source
        .start(asked, harness!)
        .then<ScError?>((_) => null, onError: (Object e) => e as ScError)
        .whenComplete(() => ended = true);
    await Future<void>.delayed(settle);
    starting = false;
    changed();
    if (!ended) await readAgain();
    final e = await done;
    working--;
    _keepWatch();
    if (e == null) return readAgain();
    if (disposed) return onLost?.call(asked, e);
    await giveBack(asked, e);
  }

  @override
  List<Control> controls() => [
    ...frameControls(),
    const Control('task', 'textfield', taskLabel),
    for (final h in installed)
      Control(harnessId(h.name), 'radio', 'Use ${h.name}'),
    if (loadedAt == null || installed.isNotEmpty)
      Control('start', 'button', 'Start', enabled: _ready),
    for (final r in runs)
      Control(
        runId(r.id),
        'row',
        oneLine('${r.ending}, ${r.harness}: ${r.task}'),
      ),
    if (isOpen) const Control('back', 'button', 'Back'),
    if (openFile == null && (run?.canStop ?? false))
      Control('stop-run', 'button', 'Stop this run', enabled: !held),
    ...workControls(),
  ];

  /// Start can be pressed.
  bool get _ready => canStart && !held && !starting;
  bool get ready => _ready;

  @override
  Map<String, Object?> dumpState() => {
    ...common('agents'),
    'branch': current,
    'merging': merging,
    'task': task,
    'waiting': waiting,
    'harness': harness,
    'working': working,
    'selected': selected,
    'runs': [
      for (final r in runs)
        {
          'id': r.id,
          'harness': r.harness,
          'task': r.task,
          'outcome': r.outcome,
          'needs_you': r.needsYou,
          'branch': r.branch,
          'base': r.base,
          'summary': r.summary,
          'why': r.why,
          'files': r.files,
          'more_files': r.moreFiles,
          'left_out': r.leftOut,
          'more_left_out': r.moreLeftOut,
          'commands': r.commands,
          'whole_computer': r.wholeComputer,
          'no_commands': r.noCommands,
          'open': r.open,
          'checks': {for (final c in r.checks) c.name: c.passed},
          'notes': r.notes,
          'sent_back': r.sentBack,
          'merged': r.merged,
          'private': r.private,
          'started': r.started,
        },
    ],
    'reached': switch (reached) {
      null => null,
      final all => [
        for (final e in all)
          {
            'tool': e.tool,
            'target': e.target,
            'outcome': e.outcome,
            'status': e.status,
            'why': e.why,
          },
      ],
    },
    'unreached': unreached,
    'work': workJson(),
  };
}

/// Files brought in from elsewhere, and whether there is anything newer.
class ImportsModel extends ScreenModel {
  ImportsModel(this.source, {super.clock, super.onEvent});
  final AgentsSource source;
  List<Import>? imports;

  /// What looking for newer files found, by record; null before a look.
  Map<String, Newer>? newer;

  /// The commit each was at when that was found.
  final _lookedAt = <String, String?>{};

  /// Called when files here were changed.
  void Function()? onChanged;

  static String importId(String record) => 'import:$record';
  static String updateId(String record) => 'update:$record';

  /// What was found about an import that is gone, or that came to another
  /// commit since, is true no more.
  @override
  Future<void> read() async {
    final all = imports = await source.imports();
    final at = {for (final i in all) i.record: i.commit};
    newer?.removeWhere((r, _) => at[r] == null || at[r] != _lookedAt[r]);
  }

  /// Asks what is newer for every import, or for [record] alone.
  Future<void> _ask([String? record]) async {
    // As they are now: the list on screen may be older.
    final at = {for (final i in await source.imports()) i.record: i.commit};
    final found = {for (final n in await source.newer(record)) n.record: n};
    for (final r in found.keys) {
      _lookedAt[r] = at[r];
    }
    newer = {if (record != null) ...?newer, ...found};
  }

  @override
  Map<String, Object?> counts() => {'imports': imports?.length ?? 0};

  /// Only what came from GitHub can be asked for something newer.
  bool get canLook => imports?.any((i) => i.source == 'github') ?? false;

  /// There is something to bring in: files, or for its record what changed
  /// about its licence.
  bool canUpdate(Import i) => switch (newer?[i.record]) {
    null => false,
    final n =>
      n.error == null &&
          (n.any || n.warnings.isNotEmpty && n.commit != _lookedAt[i.record]),
  };

  /// Asks where each came from whether there is something newer. Changes
  /// nothing here.
  Future<void> lookForNewer() async {
    if (held || !canLook) return;
    if (await perform('look', _ask)) {
      final found = newer!.values;
      final n = found.where((n) => n.any).length;
      final not = found.where((n) => n.error != null).length;
      final only = found.where((n) => !n.any && n.warnings.isNotEmpty).length;
      notice = [
        if (n > 0)
          'Newer files for ${countOf(n, 'import', 'imports')}.'
        else if (not == 0)
          only > 0 ? 'No newer files.' : 'Nothing newer.',
        if (only > 0)
          '${countOf(only, 'import has', 'imports have')} something worth a '
              'look.',
        if (not > 0) 'Could not look for ${countOf(not, 'import', 'imports')}.',
      ].join(' ');
      look = not > 0 || only > 0;
      changed();
    }
  }

  /// Brings the newer files in, when they are still the ones that were shown.
  /// Your own edits are kept, and nothing is committed.
  Future<void> update(Import i) async {
    final id = updateId(i.record), seen = newer?[i.record];
    if (held || !canUpdate(i) || tooSoon(id)) return;
    late Newer got;
    final ok = await perform(id, () async {
      await _ask(i.record);
      final now = newer![i.record]!;
      if (now.error case final e?) {
        throw ScError('origins', 0, 'Nothing was updated: $e');
      }
      if (!_same(now, seen!)) {
        throw ScError(
          'origins',
          0,
          canUpdate(i)
              ? 'What is newer for ${i.place} changed since you looked, so '
                    'nothing was updated. Look again.'
              : 'There is nothing newer for ${i.place} any more, so nothing '
                    'was updated.',
        );
      }
      got = await source.update(i.record);
    });
    // Another button is in its place now, or it is about something else.
    moved();
    if (!ok) return;
    newer?.remove(i.record);
    final Newer(:commit, :conflicts, :warnings) = got;
    final other = commit != seen!.commit;
    notice = [
      if (got.any)
        'Updated ${i.place}.'
      else
        'No file changed in ${i.place}, only the record of where it came from.',
      if (other)
        'It is now at ${ChangesModel.short(commit)}, another commit than the '
            'one you were shown.',
      if (conflicts.isNotEmpty)
        needsYou(conflicts)
      else
        'See what changed on the Changes screen, then commit it.',
      if (warnings.isNotEmpty) 'Worth a look: ${_some(warnings)}.',
    ].join(' ');
    look = other || conflicts.isNotEmpty || warnings.isNotEmpty;
    changed();
    onChanged?.call();
  }

  static bool _same(Newer a, Newer b) =>
      a.commit == b.commit &&
      a.changes == b.changes &&
      listEquals(a.conflicts, b.conflicts) &&
      listEquals(a.warnings, b.warnings);

  /// Where edits meet, in words: before an update and after it.
  static String needsYou(List<String> conflicts) =>
      '${conflicts.length == 1 ? '1 file needs' : '${conflicts.length} files need'} '
      'you: your edits and the new ones meet in ${_some(conflicts)}.';

  static String _some(List<String> all) => all.length <= 3
      ? all.join(', ')
      : '${all.take(3).join(', ')} and ${all.length - 3} more';

  @override
  List<Control> controls() => [
    ...frameControls(),
    if (canLook)
      Control('look', 'button', 'Look for newer files', enabled: !held),
    for (final i in imports ?? const <Import>[]) ...[
      Control(
        importId(i.record),
        'row',
        oneLine(
          i.error == null
              ? '${i.place} from ${i.url}, licence '
                    '${i.license ?? 'none found'}'
                    '${i.concern == null ? '' : ', needs a look'}'
              : '${i.place}, record cannot be read',
        ),
      ),
      if (canUpdate(i))
        Control(
          updateId(i.record),
          'button',
          oneLine('Update ${i.place}'),
          enabled: !held,
        ),
    ],
  ];

  @override
  Map<String, Object?> dumpState() => {
    ...common('imports'),
    'imports': [
      for (final i in imports ?? const <Import>[])
        {
          'id': importId(i.record),
          'record': i.record,
          'place': i.place,
          'url': i.url,
          'license': i.license,
          'files': i.files,
          'edited': i.edited,
          'missing': i.missing,
          'concern': i.concern,
          'error': i.error,
          'newer': newer?[i.record]?.changes,
          'newer_conflicts': newer?[i.record]?.conflicts,
          'newer_warnings': newer?[i.record]?.warnings,
          'newer_error': newer?[i.record]?.error,
        },
    ],
  };
}
