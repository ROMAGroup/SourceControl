// State and actions of the Agents and Imports screens; apart from widgets,
// like ChangesModel.
import 'dart:ui' show VoidCallback;

import 'agents_source.dart';
import 'model.dart';
import 'sc_source.dart';

/// Agent runs, and the form that starts one.
class AgentsModel extends ScreenModel {
  AgentsModel(this.source, {super.clock, super.onEvent});
  final AgentsSource source;

  List<AgentRun> runs = const [];
  List<Harness> harnesses = const [];
  List<Reached> reached = const [];
  String? selected;
  String? harness;
  String task = '';

  /// The lines [selected] changed, once asked for.
  String? diff;

  /// Runs started here and not ended yet.
  int working = 0;

  static String runId(String id) => 'run:$id';
  static String harnessId(String name) => 'harness:$name';

  List<Harness> get installed => [
    for (final h in harnesses)
      if (h.installed) h,
  ];

  AgentRun? get run => runs.where((r) => r.id == selected).firstOrNull;
  bool get canStart => task.trim().isNotEmpty && harness != null;

  @override
  Future<void> read() async {
    final h = await source.harnesses();
    final r = await source.runs();
    harnesses = h;
    runs = r;
    if (!installed.any((x) => x.name == harness)) {
      harness =
          (installed.where((x) => x.usual).firstOrNull ?? installed.firstOrNull)
              ?.name;
    }
    if (run == null) {
      selected = null;
      reached = const [];
    } else {
      reached = await source.reached(selected!);
    }
  }

  Future<void> select(String? id) async {
    emit('action', {'id': id == null ? 'clear-selection' : runId(id)});
    selected = id;
    reached = const [];
    diff = null;
    changed();
    if (id == null) return;
    try {
      final r = await source.reached(id);
      // Another run may have been chosen meanwhile.
      if (selected == id) reached = r;
    } on ScError catch (e) {
      failed(e, Went.opening);
    }
    changed();
  }

  /// Ends the chosen run. What it did so far is on its branch then.
  Future<void> stop() => _act('stop-run', (r) => source.stop(r.id));

  Future<void> showDiff() => _act('show-diff', (r) async {
    final d = await source.diff(r);
    if (selected == r.id) diff = d;
  }, again: false);

  /// Its work was merged, or a merge was begun that asks for decisions.
  VoidCallback? onMerged;

  /// Brings the work of the chosen run into the current branch.
  Future<void> merge() async {
    final r = run;
    if (r == null || busy) return;
    await perform('merge-run', () async {
      final why = await source.merge(r);
      if (why != null) throw ScError('merge', 1, why);
    }, {'run': r.id});
    onMerged?.call();
  }

  Future<void> _act(
    String id,
    Future<void> Function(AgentRun) what, {
    bool again = true,
  }) async {
    final r = run;
    if (r == null) return;
    emit('action', {'id': id, 'run': r.id});
    ScError? bad;
    try {
      await what(r);
      error = null;
    } on ScError catch (e) {
      bad = e;
    }
    if (again) await refresh();
    if (bad != null) failed(bad, Went.doing);
    changed();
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
    if (!canStart) return;
    emit('action', {'id': 'start', 'harness': harness});
    final asked = task.trim();
    working++;
    task = '';
    error = null;
    changed();
    var ended = false;
    final done = source
        .start(asked, harness!)
        .then<ScError?>((_) => null, onError: (Object e) => e as ScError)
        .whenComplete(() => ended = true);
    await Future<void>.delayed(settle);
    if (!ended) await refresh();
    final e = await done;
    working--;
    await refresh();
    if (e != null) {
      failed(e, Went.doing);
      // Not lost: it is back in the box, unless another is being written.
      if (task.isEmpty) task = asked;
      changed();
    }
  }

  @override
  List<Control> controls() => [
    ...frameControls(),
    const Control('task', 'textfield', 'What should the agent do?'),
    for (final h in installed)
      Control(harnessId(h.name), 'radio', 'Use ${h.name}'),
    if (loadedAt == null || installed.isNotEmpty)
      Control('start', 'button', 'Start', enabled: canStart),
    for (final r in runs)
      Control(
        runId(r.id),
        'row',
        '${outcomeWords(r.outcome)}, ${r.harness}: ${r.task}',
      ),
    if (run case final r?) ...[
      if (r.running && !r.open)
        const Control('stop-run', 'button', 'Stop this run'),
      if (r.changed > 0 && diff == null)
        const Control('show-diff', 'button', 'Show the lines'),
      if (r.canMerge)
        Control('merge-run', 'button', 'Merge its work', enabled: !busy),
    ],
  ];

  @override
  Map<String, Object?> dumpState() => {
    ...common('agents'),
    'task': task,
    'harness': harness,
    'working': working,
    'selected': selected,
    'runs': [
      for (final r in runs)
        {
          'id': runId(r.id),
          'run': r.id,
          'outcome': r.outcome,
          'needs_you': r.needsYou,
          'harness': r.harness,
          'task': r.task,
          'branch': r.branch,
          'why': r.why,
          'summary': r.summary,
          'files': r.files,
          'more_files': r.moreFiles,
          'left_out': r.leftOut,
          'more_left_out': r.moreLeftOut,
          'shell': r.shell,
          'private': r.private,
          'started': r.started,
          'checks': {for (final c in r.checks) c.name: c.passed},
          'notes': r.notes,
          'sent_back': r.sentBack,
          'merged': r.merged,
        },
    ],
    'reached': [
      for (final e in reached)
        {
          'tool': e.tool,
          'target': e.target,
          'outcome': e.outcome,
          'why': e.why,
        },
    ],
  };
}

String outcomeWords(String o) => switch (o) {
  'running' => 'Working',
  'done' => 'Done',
  'no-changes' => 'No changes',
  'failed' => 'Failed',
  'timed-out' => 'Out of time',
  'refused' => 'Refused',
  'stopped' => 'Stopped',
  _ => o,
};

/// Files brought in from elsewhere.
class ImportsModel extends ScreenModel {
  ImportsModel(this.source, {super.clock, super.onEvent});
  final AgentsSource source;
  List<Import>? imports;

  static String importId(String record) => 'import:$record';

  @override
  Future<void> read() async => imports = await source.imports();

  @override
  List<Control> controls() => [
    ...frameControls(),
    for (final i in imports ?? const <Import>[])
      Control(
        importId(i.record),
        'row',
        '${i.place} from ${i.url}, licence ${i.license ?? 'none found'}'
            '${i.concern == null ? '' : ', needs a look'}',
      ),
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
        },
    ],
  };
}
