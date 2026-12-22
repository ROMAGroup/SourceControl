// State and actions of the Agents and Imports screens, and of the switch
// between screens; apart from widgets, like ChangesModel.
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'agents_source.dart';
import 'model.dart';
import 'sc_source.dart';

/// What every screen's state can do.
abstract class ScreenModel extends ChangeNotifier {
  ScreenModel({DateTime Function()? clock, void Function(String line)? onEvent})
    : _clock = clock ?? DateTime.now,
      _onEvent = onEvent;

  final DateTime Function() _clock;
  final void Function(String line)? _onEvent;
  bool loading = false;
  String? error;
  DateTime? loadedAt;
  bool _disposed = false;

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  @protected
  void changed() {
    if (!_disposed) notifyListeners();
  }

  @protected
  void emit(String event, [Map<String, Object?> data = const {}]) =>
      _onEvent?.call(
        jsonEncode({
          'schema': uiSchema,
          'at': _clock().toUtc().toIso8601String(),
          'event': event,
          ...data,
        }),
      );

  @protected
  void failed(ScError e) {
    error = e.message.isEmpty
        ? 'sc ${e.command} failed (exit ${e.exitCode}).'
        : e.message;
    emit('error', {'message': error});
  }

  /// Reads everything again. Does nothing while a read is running; a failed
  /// one keeps what was on screen and says so in [error].
  Future<void> refresh() async {
    if (loading) return;
    emit('action', {'id': 'refresh'});
    loading = true;
    changed();
    try {
      await read();
      loadedAt = _clock();
      error = null;
    } on ScError catch (e) {
      failed(e);
    } finally {
      loading = false;
      changed();
      emit('state', {'error': error != null});
    }
  }

  @protected
  Future<void> read();
  List<Control> controls();
  Map<String, Object?> dumpState();

  @protected
  Map<String, Object?> common(String screen) => {
    'schema': uiSchema,
    'screen': screen,
    'loading': loading,
    'loaded_at': loadedAt?.toUtc().toIso8601String(),
    'error': error,
    'controls': [for (final c in controls()) c.toJson()],
  };
}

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
      harness = installed.firstOrNull?.name;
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
    changed();
    if (id == null) return;
    try {
      final r = await source.reached(id);
      // Another run may have been chosen meanwhile.
      if (selected == id) reached = r;
    } on ScError catch (e) {
      failed(e);
    }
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
      failed(e);
      // Not lost: it is back in the box, unless another is being written.
      if (task.isEmpty) task = asked;
      changed();
    }
  }

  @override
  List<Control> controls() => [
    Control('refresh', 'button', 'Refresh', enabled: !loading),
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
    Control('refresh', 'button', 'Refresh', enabled: !loading),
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

/// Which screen is showing.
enum Screen {
  changes('Changes'),
  agents('Agents'),
  imports('Imports');

  const Screen(this.title);
  final String title;
  String get id => 'screen:$name';
}

/// All the screens: what the running app shows, and what an agent reads.
class AppModel extends ChangeNotifier {
  AppModel({
    required this.changes,
    required this.agents,
    required this.imports,
    this.screen = Screen.changes,
  });
  final ChangesModel changes;
  final AgentsModel agents;
  final ImportsModel imports;
  Screen screen;

  Future<void> refresh() => switch (screen) {
    Screen.changes => changes.refresh(),
    Screen.agents => agents.refresh(),
    Screen.imports => imports.refresh(),
  };

  String? get error => switch (screen) {
    Screen.changes => changes.error,
    Screen.agents => agents.error,
    Screen.imports => imports.error,
  };

  Future<void> show(Screen s) async {
    screen = s;
    notifyListeners();
    await refresh();
  }

  Map<String, Object?> dumpState() {
    final d = switch (screen) {
      Screen.changes => changes.dumpState(),
      Screen.agents => agents.dumpState(),
      Screen.imports => imports.dumpState(),
    };
    return {
      ...d,
      'controls': [
        for (final s in Screen.values) Control(s.id, 'tab', s.title).toJson(),
        ...d['controls']! as List<Object?>,
      ],
    };
  }
}
