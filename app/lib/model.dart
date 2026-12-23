// The screen's state and actions, kept apart from widgets so agents and
// tests can read and drive it (handbook standards/agent-operable-ui.md).
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'sc_source.dart';

/// Version of the state dump and of each event line.
const uiSchema = 'roma.ui-state/1';

/// A control the screen shows: what an agent can find and act on.
class Control {
  const Control(this.id, this.role, this.label, {this.enabled = true});
  final String id;
  final String role;
  final String label;
  final bool enabled;
  Map<String, Object?> toJson() => {
    'id': id,
    'role': role,
    'label': label,
    'enabled': enabled,
  };
}

/// State of the "Changes" screen. Every action goes through here, emits one
/// event line and changes nothing that `sc` owns.
class ChangesModel extends ChangeNotifier {
  ChangesModel(
    this.source, {
    DateTime Function()? clock,
    void Function(String line)? onEvent,
  }) : _clock = clock ?? DateTime.now,
       _onEvent = onEvent;

  final ScSource source;
  final DateTime Function() _clock;
  final void Function(String line)? _onEvent;

  bool loading = false;
  Status? status;
  List<Commit> commits = const [];
  String? error;
  String? selected;

  /// When the data on screen was read; a failed read leaves it alone.
  DateTime? loadedAt;

  static String changeId(String path) => 'change:$path';
  static String commitId(String id) =>
      'commit:${id.substring(0, id.length < 12 ? id.length : 12)}';

  bool _disposed = false;

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  void _emit(String event, [Map<String, Object?> data = const {}]) {
    final cb = _onEvent;
    if (cb == null) return;
    cb(
      jsonEncode({
        'schema': uiSchema,
        'at': _clock().toUtc().toIso8601String(),
        'event': event,
        ...data,
      }),
    );
  }

  /// Reads status and recent history from `sc`. Does nothing while a read is
  /// already running. A failed read keeps what was on screen and says so in
  /// [error]; status and history always come from the same read.
  Future<void> refresh() async {
    if (loading) return;
    _emit('action', {'id': 'refresh'});
    loading = true;
    notifyListeners();
    try {
      final newStatus = await source.status();
      final newCommits = await source.log();
      status = newStatus;
      commits = newCommits;
      loadedAt = _clock();
      error = null;
      if (!newStatus.changes.any((c) => c.path == selected)) selected = null;
    } on ScError catch (e) {
      error = e.message.isEmpty
          ? 'sc ${e.command} failed (exit ${e.exitCode}).'
          : e.message;
      _emit('error', {'message': error});
    } finally {
      loading = false;
      if (!_disposed) notifyListeners();
      _emit('state', {
        'changes': status?.changes.length ?? 0,
        'error': error != null,
      });
    }
  }

  /// The first frame is on the screen.
  void shown() => _emit('shown');

  /// Something in the app itself failed, so the screen may be wrong.
  void broke(String what) => _emit('broken', {'message': what});

  /// Selects one changed file, or clears the selection when [path] is null.
  void select(String? path) {
    _emit('action', {'id': path == null ? 'clear-selection' : changeId(path)});
    selected = path;
    notifyListeners();
  }

  /// Every control on screen, in reading order.
  List<Control> controls() => [
    Control('refresh', 'button', 'Refresh', enabled: !loading),
    for (final c in status?.changes ?? const <Change>[])
      Control(
        changeId(c.path),
        'row',
        '${c.change} ${c.path}, ${c.visibility}',
      ),
    for (final c in commits) Control(commitId(c.id), 'row', c.message),
  ];

  /// The whole screen as one JSON-ready map. Paths and messages only, never
  /// file contents.
  Map<String, Object?> dumpState() => {
    'schema': uiSchema,
    'screen': 'changes',
    'loading': loading,
    'loaded_at': loadedAt?.toUtc().toIso8601String(),
    'error': error,
    'branch': status?.branch,
    'head': status?.head,
    'merging': status?.merging,
    'selected': selected,
    'changes': [
      for (final c in status?.changes ?? const <Change>[])
        {
          'id': changeId(c.path),
          'path': c.path,
          'change': c.change,
          'visibility': c.visibility,
        },
    ],
    'history': [
      for (final c in commits)
        {
          'id': commitId(c.id),
          'commit': c.id,
          'message': c.message,
          'by': c.by,
          'time': c.time,
        },
    ],
    'controls': [for (final c in controls()) c.toJson()],
  };
}
