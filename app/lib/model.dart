// The screen's state and actions, kept apart from widgets so agents and
// tests can read and drive it (handbook standards/agent-operable-ui.md).
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'diff.dart';
import 'sc_source.dart';

/// Version of the state dump and of each event line.
const uiSchema = 'roma.ui-state/1';

/// A control the screen shows: what an agent can find and act on.
class Control {
  const Control(
    this.id,
    this.role,
    this.label, {
    this.enabled = true,
    this.personOnly = false,
  });
  final String id;
  final String role;
  final String label;
  final bool enabled;

  /// A step that is a person's to take. For an agent it is off.
  final bool personOnly;
  Map<String, Object?> toJson() => {
    'id': id,
    'role': role,
    'label': label,
    'enabled': enabled,
    if (personOnly) 'person_only': true,
  };
}

/// "3 files", "1 file", "No files".
String countOf(int n, String one, String many) =>
    n == 0 ? 'No $many' : '$n ${n == 1 ? one : many}';

/// What an error came from, which says when it is over: with the next good
/// read, the next thing opened, or the next thing done.
enum Went { reading, opening, doing }

/// What every screen's state can do: read, say what went wrong or right, go
/// one step back, and tell an agent what is there.
abstract class ScreenModel extends ChangeNotifier {
  ScreenModel({DateTime Function()? clock, void Function(String line)? onEvent})
    : _clock = clock ?? DateTime.now,
      _onEvent = onEvent;

  final DateTime Function() _clock;
  final void Function(String line)? _onEvent;

  bool loading = false;

  /// Something is being done, and what came of it is not said yet.
  bool busy = false;

  /// The read running now started by itself: nothing to announce.
  bool quiet = false;

  /// Nothing new can be asked for now. A quiet read is no reason: what is
  /// pressed during one is done right after it.
  bool get held => busy || loading && !quiet;
  Future<void> _reading = Future.value();
  Completer<void> _doing = Completer();
  String? error;
  Went? _errorFrom;

  /// What was just done, in words, until the next thing is.
  String? notice;

  /// [notice] asks for a look at something.
  bool look = false;

  /// When the data on screen was read; a failed read leaves it alone.
  DateTime? loadedAt;
  bool _disposed = false;

  DateTime now() => _clock();

  @override
  void dispose() {
    _disposed = true;
    super.dispose();
  }

  @protected
  bool get disposed => _disposed;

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

  /// The first frame is on the screen.
  void shown() => emit('shown');

  /// Something in the app itself failed, so the screen may be wrong.
  void broke(String what) => emit('broken', {'message': what});

  /// The app waits for an answer about so many unsaved files.
  void asks(String what, int files) =>
      emit('asks', {'id': what, 'files': files});

  @protected
  void failed(ScError e, Went from) {
    _errorFrom = from;
    error = e.message.isEmpty
        ? 'sc ${e.command} failed (exit ${e.exitCode}).'
        : e.message;
    emit('error', {'message': error});
  }

  @protected
  void over(Went from) {
    if (_errorFrom == from) error = _errorFrom = null;
  }

  /// Reads everything again. Does nothing while a read is running. A failed
  /// one keeps what was on screen and says so in [error].
  Future<void> refresh() => reload();

  /// The person came back to the window: read again, without a word unless
  /// something is wrong. Why something was refused stays.
  Future<void> refreshQuietly() => reload(quietly: true);

  @protected
  Future<void> reload({bool quietly = false}) async {
    if (loading) {
      // Asked for while one runs that nobody asked for: that comes after it.
      if (quietly || !quiet || busy) return;
      await _reading;
      if (loading) return;
    }
    await (_reading = _reload(quietly));
  }

  /// Something was done elsewhere, so what is being read now may be from
  /// before: read once more after it.
  Future<void> readAgain() async {
    while (busy || loading) {
      await (busy ? _doing.future : _reading);
    }
    if (!_disposed) await refreshQuietly();
  }

  Future<void> _reload(bool quietly) async {
    if (!quietly) emit('action', {'id': 'refresh'});
    loading = true;
    quiet = quietly;
    changed();
    try {
      await read();
      loadedAt = _clock();
      if (!quietly) error = _errorFrom = null;
      over(Went.reading);
      await reread();
    } on ScError catch (e) {
      failed(e, Went.reading);
    } finally {
      loading = false;
      quiet = false;
      changed();
      emit('state', {...counts(), 'error': error != null});
    }
  }

  /// Reads all of it, and only then changes what is on screen.
  @protected
  Future<void> read();

  /// Reads what is open again: it may have changed too.
  @protected
  Future<void> reread() async {}

  /// How much there is, for the event line.
  @protected
  Map<String, Object?> counts() => const {};

  /// Runs [act], then reads everything again. What went wrong stays on
  /// screen after that read. True when it worked.
  @protected
  Future<bool> perform(
    String id,
    Future<void> Function() act, [
    Map<String, Object?> data = const {},
  ]) async {
    emit('action', {'id': id, ...data});
    busy = true;
    final done = _doing = Completer();
    changed();
    try {
      return await _perform(act);
    } finally {
      loading = busy = false;
      done.complete();
      changed();
    }
  }

  Future<bool> _perform(Future<void> Function() act) async {
    while (loading) {
      await _reading;
    }
    loading = true;
    notice = error = _errorFrom = null;
    look = false;
    changed();
    ScError? bad;
    try {
      await act();
    } on ScError catch (e) {
      bad = e;
    }
    loading = false;
    await reload(quietly: true);
    if (bad != null) failed(bad, Went.doing);
    return bad == null;
  }

  DateTime? _movedAt;

  /// What was pressed is gone or means something else from now on.
  void moved() => _movedAt = now();

  /// That was a moment ago: a second click, or a key held down, is not a
  /// second wish.
  bool tooSoon(String id, {DateTime? since}) {
    bool soon(DateTime? at) =>
        at != null && now().difference(at).inMilliseconds.abs() <= 700;
    if (!soon(_movedAt) && !soon(since)) return false;
    emit('ignored', {'id': id});
    return true;
  }

  /// The row that was pressed last, and when.
  (String, DateTime)? _row;

  /// A press on the row [id] of a list opens it, or closes the one that is
  /// open. The second press of a double click does nothing: it would close
  /// what the first one opened.
  void pressRow(String id, void Function() act) {
    final last = _row;
    if (last != null && last.$1 == id && tooSoon(id, since: last.$2)) return;
    _row = (id, now());
    act();
  }

  void dismiss() {
    emit('action', {'id': 'dismiss'});
    notice = null;
    changed();
  }

  /// Something is open beside or over the lists.
  bool get isOpen => false;

  /// One step back towards the lists.
  void back() {}

  /// Every control on screen, in reading order.
  List<Control> controls();

  /// The rail's and the bars' controls.
  @protected
  List<Control> frameControls() => [
    Control('refresh', 'button', 'Refresh', enabled: !loading || quiet),
    if (notice != null) const Control('dismiss', 'button', 'Dismiss'),
  ];

  /// The whole screen as one JSON-ready map.
  Map<String, Object?> dumpState();

  @protected
  Map<String, Object?> common(String screen) => {
    'schema': uiSchema,
    'screen': screen,
    'loading': loading,
    'loaded_at': loadedAt?.toUtc().toIso8601String(),
    'error': error,
    'notice': notice,
    'controls': [for (final c in controls()) c.toJson()],
  };
}

/// The lines of one changed file, read when it is opened. An answer to an
/// older question is thrown away.
class OpenLines {
  String? path;

  /// Null while they are being read; [without] says why there are none.
  List<DiffLine>? lines;
  String? without;

  /// The same as `sc` gave them, to see whether they are still true.
  String? text;
  int _ask = 0;

  int get added => lines?.where((l) => l.kind == LineKind.added).length ?? 0;
  int get removed =>
      lines?.where((l) => l.kind == LineKind.removed).length ?? 0;

  void show(String? path) {
    _ask++;
    this.path = path;
    lines = without = text = null;
  }

  /// Reads them with [ask]. False when something else was opened, or they
  /// were asked for again, meanwhile.
  Future<bool> read(
    Future<Patch> Function(String path) ask,
    void Function(ScError e) failed,
  ) async {
    final mine = ++_ask;
    Patch p;
    try {
      p = await ask(path!);
    } on ScError catch (e) {
      if (mine != _ask) return false;
      failed(e);
      p = const Patch(without: 'unreadable');
    }
    if (mine != _ask) return false;
    without = p.without;
    text = p.text;
    lines = parseDiff(p.text);
    return true;
  }

  Map<String, Object?> toJson() => {
    'path': path,
    'loading': lines == null,
    'added': added,
    'removed': removed,
    'without': without,
  };
}

/// State of the "Changes" screen: what changed here, what was committed,
/// and the lines of whichever is chosen. Every action goes through here and
/// emits one event line; `sc` does it and has the last word.
class ChangesModel extends ScreenModel {
  ChangesModel(this.source, {super.clock, super.onEvent});

  final ScSource source;

  Status? status;
  List<Commit> commits = const [];

  /// What is listed: the changes, after the conflicts whose file is at
  /// another place now or as it was before, so that those can be settled too.
  List<Change> changes = const [];

  /// The changed file that is open; [openCommit] or this, never both.
  String? selected;

  static String changeId(String path) => 'change:$path';
  static String fileId(String path) => 'file:$path';
  static String commitId(String id) => 'commit:${short(id)}';
  static String short(String id) =>
      id.substring(0, id.length < 12 ? id.length : 12);

  // ---- reading ----

  static const _page = 20;
  int _historyLimit = _page;

  /// There are older commits than the ones listed.
  bool olderCommits = false;

  /// Status and history always come from the same read.
  @override
  Future<void> read() async {
    final newStatus = await source.status();
    // One more than is shown, to know whether there are more.
    final newCommits = await source.log(limit: _historyLimit + 1);
    final moves = await source.journal();
    final newConflicts = newStatus.merging == null
        ? const <Conflict>[]
        : await source.conflicts();
    final was = status, offered = undoes;
    status = newStatus;
    olderCommits = newCommits.length > _historyLimit;
    commits = newCommits.take(_historyLimit).toList();
    conflicts = newConflicts;
    _waiting = {
      for (final c in newConflicts)
        if (!c.byHand) c.path,
    };
    final there = {for (final c in newStatus.changes) c.path};
    changes = [
      for (final p in _waiting)
        if (!there.contains(p))
          Change(
            path: p,
            change:
                newConflicts.any((c) => c.path == p && c.kind == 'both-moved')
                ? 'moved'
                : 'unchanged',
            visibility: '',
          ),
      ...newStatus.changes,
    ];
    _last = _lastOf(moves, newStatus);
    if (_offered(newStatus) != _offered(was) && message == _offered(was)) {
      message = '';
    }
    if (_waiting.isEmpty && message.isEmpty) message = _offered(newStatus);
    if (newStatus.merging == null || was == null || !_same(newStatus, was)) {
      // What was asked was about the merge before.
      confirmingAbort = false;
      confirmingTake = null;
    }
    // Undo became Redo, or is about another commit.
    if (was != null && (undoes != offered || newStatus.head != was.head)) {
      moved();
    }
    if (changes.isEmpty) filter = '';
    if (shownConflict == null) confirmingTake = null;
    if (selected != null && !changes.any((c) => c.path == selected)) _close();
  }

  @override
  Future<void> reread() async {
    if (selected != null) await _read();
  }

  @override
  Map<String, Object?> counts() => {'changes': changes.length};

  bool _older = false;
  bool get canShowOlder => !held && !_older;

  /// Lists more of the history.
  Future<void> showOlder() async {
    if (!canShowOlder) return;
    emit('action', {'id': 'older'});
    _historyLimit += 5 * _page;
    _older = true;
    changed();
    while (loading) {
      await _reading;
    }
    await reload(quietly: true);
    _older = false;
    changed();
  }

  // ---- what is open ----

  /// The commit that is open, once `sc` told about it.
  CommitDetail? detail;
  String? openCommit;

  /// The file of [openCommit] whose lines are shown.
  String? openFile;

  final _open = OpenLines();

  /// The lines of the open file, or why there are none.
  List<DiffLine>? get lines => _open.lines;
  String? get without => _open.without;
  int get added => _open.added;
  int get removed => _open.removed;

  /// Every open is one more: an answer to an older one is thrown away.
  int _ask = 0;

  /// The file whose lines are shown, here or in a commit.
  String? get shownPath => selected ?? openFile;

  /// Something is open beside the lists.
  @override
  bool get isOpen => selected != null || openCommit != null;

  Change? get shownChange {
    final from = selected != null ? changes : detail?.changes;
    return from?.where((c) => c.path == shownPath).firstOrNull;
  }

  Conflict? get shownConflict =>
      conflicts.where((c) => c.path == selected).firstOrNull;

  /// Selects one changed file, or clears the selection when [path] is null.
  void select(String? path) {
    emit('action', {'id': path == null ? 'clear-selection' : changeId(path)});
    _close();
    selected = path;
    _open.show(path);
    over(Went.opening);
    changed();
    if (path != null) _read();
  }

  /// Opens a commit: who, when, why, and its files.
  Future<void> showCommit(String id) async {
    emit('action', {'id': commitId(id)});
    _close();
    openCommit = id;
    over(Went.opening);
    changed();
    final ask = _ask;
    try {
      final d = await source.show(id);
      if (ask != _ask) return;
      detail = d;
    } on ScError catch (e) {
      if (ask != _ask) return;
      openCommit = null;
      failed(e, Went.opening);
    }
    changed();
  }

  /// Opens one file of the open commit.
  void showFile(String path) {
    emit('action', {'id': fileId(path)});
    openFile = path;
    _open.show(path);
    over(Went.opening);
    changed();
    _read();
  }

  /// One step back: from a file to its commit, else to the lists.
  @override
  void back() {
    emit('action', {'id': 'back'});
    if (openFile != null) {
      openFile = null;
      _open.show(null);
      over(Went.opening);
    } else {
      _close();
    }
    changed();
  }

  void _close() {
    _ask++;
    // In a narrow window the lists and what is open are in one place: the
    // second press of a double click is not for what came there.
    moved();
    over(Went.opening);
    selected = openCommit = openFile = null;
    detail = null;
    confirmingTake = null;
    _open.show(null);
  }

  Future<void> _read() async {
    final commit = openCommit;
    var bad = false;
    final done = await _open.read(
      (path) async => commit != null
          ? await source.patchIn(commit, path)
          // Nothing is at that place any more.
          : shownChange?.change == 'moved'
          ? const Patch()
          : await source.patch(path),
      (e) {
        bad = true;
        failed(e, Went.opening);
      },
    );
    if (!done) return;
    if (!bad) over(Went.opening);
    changed();
    emit('state', {'open': _open.path, ..._open.toJson()}..remove('path'));
  }

  // ---- filter ----

  String filter = '';

  /// A short list needs none.
  bool get canFilter => filter.isNotEmpty || changes.length > 8;

  void setFilter(String text) {
    if (text == filter) return;
    filter = text;
    changed();
  }

  /// The changes that [filter] leaves: part of the path, or the whole word
  /// for how it changed or who may see it.
  List<Change> get listed {
    final all = changes;
    final f = filter.trim().toLowerCase();
    if (f.isEmpty) return all;
    return [
      for (final c in all)
        if (c.path.toLowerCase().contains(f) ||
            c.change == f ||
            c.visibility == f)
          c,
    ];
  }

  /// How many changes each visibility has, in a fixed order.
  Map<String, int> get byVisibility {
    final n = <String, int>{};
    for (final c in status?.changes ?? const <Change>[]) {
      n[c.visibility] = (n[c.visibility] ?? 0) + 1;
    }
    return {
      for (final v in ['public', 'private', 'never'])
        if (n[v] case final k?) v: k,
    };
  }

  // ---- doing ----

  /// What is to be said about the changes here.
  String message = '';

  /// Set: `sc` refused the commit only because private files need the vault,
  /// and whether some were among the changes. It reads all there are, so
  /// they need not be.
  bool? _needsVault;

  bool get _listsPrivate => changes.any((c) => c.visibility == 'private');

  /// The commit can go on without them. No longer, when the ones that were
  /// listed are gone.
  bool get canSkipPrivate => switch (_needsVault) {
    null => false,
    true => _listsPrivate,
    false => true,
  };

  /// There is something to commit, so something to say.
  bool get canSay =>
      (status?.changes.isNotEmpty ?? false) || status?.merging != null;

  bool get canCommit =>
      !held && message.trim().isNotEmpty && _waiting.isEmpty && canSay;

  void typeMessage(String text) {
    if (text == message) return;
    message = text;
    changed();
  }

  /// What was typed, for when this repository is opened again: not the words
  /// that were filled in for a merge, which may be over by then.
  String get draft => message == _offered(status) ? '' : message;

  /// Records every change here, under your name. `sc` refuses what may not
  /// be recorded, and says why; then the message stays. What this screen has
  /// not listed yet stops it too: a new file may be one that all can read.
  Future<void> commit({bool skipPrivate = false}) async {
    if (!canCommit || tooSoon('commit')) return;
    final said = message;
    // All as it was when the button was pressed: what is read between that and
    // the commit was not seen.
    final seen = status!;
    final read = _open.text, path = selected;
    _needsVault = null;
    Committed? done;
    final ok = await perform(
      skipPrivate ? 'commit-public' : 'commit',
      () async {
        final now = await source.status();
        // Another commit is what the listed files are compared with now.
        if (now.branch != seen.branch ||
            now.merging != seen.merging ||
            now.mergingCommit != seen.mergingCommit ||
            now.head != seen.head) {
          moved();
          throw const ScError(
            'commit',
            0,
            'The branch was changed since you last looked, so nothing was '
                'committed. Look again.',
          );
        }
        (String, String, String) all(Change c) =>
            (c.path, c.change, c.visibility);
        final known = {for (final c in seen.changes) all(c)};
        final unseen = [
          for (final c in now.changes)
            if (!known.contains(all(c))) c.path,
        ];
        // The lines that are open are what one goes by.
        if (unseen.isEmpty &&
            path != null &&
            read != null &&
            seen.changes.any((c) => c.path == path) &&
            (await source.patch(path)).text != read) {
          unseen.add(path);
        }
        if (unseen.isNotEmpty) {
          moved();
          throw ScError(
            'commit',
            0,
            'Nothing was committed. New or changed since you last looked: '
                '${_some(unseen)}. Look again, then commit.',
          );
        }
        done = await source.commit(said.trim(), skipPrivate: skipPrivate);
        // What was typed meanwhile is for the next one.
        if (message == said) message = '';
      },
    );
    if (done case final d? when ok) {
      // `sc` counts every private file, also those with nothing new.
      final held = !skipPrivate
          ? 0
          : seen.changes.where((c) => c.visibility == 'private').length;
      final left = held == 0
          ? ''
          : ', without ${countOf(held, 'private file', 'private files')}';
      notice = [
        if (seen.merging case final other?)
          'Merged $other into ${seen.branch}$left.'
        else
          'Committed ${countOf(d.files, 'file', 'files').toLowerCase()}$left.',
        if (d.review.isNotEmpty)
          'Before you share this, look at ${_some(d.review)}: public, and may '
              'name a server or be too large to check in full.',
      ].join(' ');
      look = d.review.isNotEmpty;
    } else if (error?.contains('--skip-private') ?? false) {
      _needsVault = _listsPrivate;
    }
    changed();
  }

  static String _some(List<String> paths) => paths.length <= 3
      ? paths.join(', ')
      : '${paths.take(3).join(', ')} and ${paths.length - 3} more';

  Move? _last;

  /// What Undo would take back: `commit` or `merge`; `undo` when it would
  /// bring back what was undone; null when there is nothing it should touch.
  /// A branch just made is not offered: undoing that empties it.
  String? get undoes => _undoes(status, _last);

  /// The last move here, by what an undo of it means: the undo of an undo
  /// brought the move before them back, so that is what goes next.
  static Move? _lastOf(List<Move> moves, Status s) {
    final here = [
      for (final m in moves)
        if (m.branch == s.branch) m,
    ];
    final real = here.lastIndexWhere((m) => m.action != 'undo');
    if (here.isEmpty || (here.length - 1 - real).isOdd) return here.lastOrNull;
    if (real < 0) return null;
    return Move(
      branch: s.branch,
      action: here[real].action,
      now: here.last.now,
    );
  }

  static String? _undoes(Status? s, Move? l) {
    if (l == null || l.now != s?.head || s?.merging != null) return null;
    return switch (l.action) {
      'commit' || 'merge' || 'undo' => l.action,
      'fast-forward' => 'merge',
      _ => null,
    };
  }

  String get undoWords => switch (undoes) {
    'undo' => 'Redo',
    final a? => 'Undo last $a',
    null => 'Undo',
  };

  Future<void> undo() async {
    final offered = undoes;
    if (offered == null || held || tooSoon('undo')) return;
    final seen = status!;
    final said = commits.firstOrNull?.message ?? '';
    final what = offered;
    final ok = await perform('undo', () async {
      // `sc undo` takes back whatever came last, also what came since.
      final now = await source.status();
      final last = _lastOf(await source.journal(), now);
      if (now.branch != seen.branch ||
          now.head != seen.head ||
          _undoes(now, last) != offered) {
        moved();
        throw const ScError(
          'undo',
          0,
          'The branch was changed since you last looked, so nothing was '
              'undone. Look again.',
        );
      }
      await source.undo();
      moved();
    });
    if (ok) {
      // Ready to be said better, or once more.
      if (what == 'commit' && message.isEmpty) {
        message = said;
      } else if (what == 'undo' && message == commits.firstOrNull?.message) {
        message = '';
      }
      notice = what == 'undo'
          ? 'Brought back what was undone.'
          : 'The last $what is undone. No file was touched: what it held is '
                'under Changes again.';
      changed();
    }
  }

  // ---- merging ----

  /// Files of the merge in progress that both sides changed.
  List<Conflict> conflicts = const [];

  /// Those that still need a decision.
  Set<String> _waiting = const {};
  int get waiting => _waiting.length;
  bool isConflict(String path) => _waiting.contains(path);

  bool confirmingAbort = false;

  /// The side whose taking waits for a yes, because the file was edited.
  String? confirmingTake;

  /// The file's lines when that was asked, and its size and time: what the
  /// yes is about. (Not every file has lines.)
  String? _askedOf;
  Future<String>? _askedStamp;

  static String _offered(Status? s) =>
      s?.merging == null ? '' : 'Merge ${s!.merging} into ${s.branch}';

  /// Not before the lines of an edited file are here: they are what would be
  /// replaced.
  bool canTake(Conflict c) =>
      !held && confirmingTake == null && (!c.edited || _open.text != null);

  /// Whether both are in the same merge: one that was left and begun anew
  /// holds other sides and other edits.
  static bool _same(Status a, Status b) =>
      a.branch == b.branch &&
      a.head == b.head &&
      a.merging == b.merging &&
      a.mergingCommit == b.mergingCommit;

  /// The merge on screen is still the one here, or nothing is done.
  Future<void> _sameMerge(Status seen, String not) async {
    if (_same(await source.status(), seen)) return;
    moved();
    throw ScError(
      'merge',
      0,
      'This is another merge than the one you looked at, so nothing was $not. '
          'Look again.',
    );
  }

  /// Takes a side for the whole file. One that was edited since the merge is
  /// only asked about: [takeYes] does it.
  Future<void> resolve(String take) async {
    final c = shownConflict;
    if (c == null || !canTake(c) || tooSoon('take-$take')) return;
    if (c.edited) {
      emit('action', {'id': 'take-$take'});
      confirmingTake = take;
      _askedOf = _open.text;
      _askedStamp = source.stamp(c.path);
      changed();
      return;
    }
    await _take(c, take);
  }

  Future<void> takeYes() async {
    final c = shownConflict, take = confirmingTake;
    if (c == null || take == null || held || tooSoon('take-yes')) return;
    await _take(c, take);
  }

  void takeNo() {
    if (held) return;
    emit('action', {'id': 'take-no'});
    confirmingTake = null;
    changed();
  }

  Future<void> _take(Conflict c, String take) async {
    final done = c.kind == 'both-moved'
        ? 'Kept both copies of ${c.path}.'
        : switch (take) {
            _ when take == c.deletedBy =>
              'Deleted ${c.path}, as ${_side(take)} did.',
            'ours' => 'Kept what ${status!.branch} had in ${c.path}.',
            'theirs' => 'Took what ${status!.merging} has in ${c.path}.',
            _ => 'Kept both sides in ${c.path}.',
          };
    final id = confirmingTake == null ? 'take-$take' : 'take-yes';
    final seen = status!, asked = _askedOf, stamp = _askedStamp;
    final ok = await perform(id, () async {
      await _sameMerge(seen, 'replaced');
      if (c.edited
          ? (await source.patch(c.path)).text != asked ||
                await source.stamp(c.path) != await stamp
          : (await source.conflicts()).any(
              (n) => n.path == c.path && n.edited,
            )) {
        throw ScError(
          'resolve',
          0,
          '${c.path} was edited since you last looked, so nothing was '
              'replaced. Look again.',
        );
      }
      await source.resolve(c.path, take);
    });
    confirmingTake = null;
    if (ok) notice = done;
    changed();
  }

  /// Asks whether to leave the merge: edits made while merging go with it.
  void abortMerge() {
    if (status?.merging == null || held) return;
    emit('action', {'id': 'abort-merge'});
    confirmingAbort = true;
    changed();
  }

  Future<void> abortMergeYes() async {
    if (!confirmingAbort || held || tooSoon('abort-merge-yes')) return;
    final seen = status!, other = seen.merging;
    if (await perform('abort-merge-yes', () async {
      await _sameMerge(seen, 'left');
      await source.abortMerge();
    })) {
      notice = [
        'Left the merge with $other.',
        if (changes.isEmpty)
          'Files are as they were before it.'
        else
          'What is in no commit is still here, under Changes.',
      ].join(' ');
      changed();
    }
  }

  void keepMerging() {
    if (held) return;
    emit('action', {'id': 'keep-merging'});
    confirmingAbort = false;
    changed();
  }

  String _side(String take) =>
      take == 'ours' ? status!.branch : status!.merging!;

  /// The sides that can be taken of [c], and what the buttons say.
  List<(String, String)> takes(Conflict c) => c.kind == 'both-moved'
      ? const [('ours', 'Keep both copies')]
      : [
          for (final side in ['ours', 'theirs'])
            (
              side,
              side == c.deletedBy
                  ? 'Delete it, as ${_side(side)} did'
                  : '${side == 'ours' ? 'Keep' : 'Take'} ${_side(side)}',
            ),
          if (c.kind == 'text') ('both', 'Keep both'),
        ];

  // ---- for agents ----

  /// Every control on screen, in reading order. In a narrow window what is
  /// open covers the lists; they are still here, and `back` shows them.
  @override
  List<Control> controls() => [
    ...frameControls(),
    if (status?.merging != null)
      if (confirmingAbort) ...[
        Control('keep-merging', 'button', 'Keep merging', enabled: !held),
        Control('abort-merge-yes', 'button', abortYes, enabled: !held),
      ] else
        Control('abort-merge', 'button', 'Leave the merge', enabled: !held),
    if (canSay) ...[
      const Control('message', 'textfield', messageLabel),
      Control('commit', 'button', 'Commit all', enabled: canCommit),
      if (canSkipPrivate)
        Control(
          'commit-public',
          'button',
          'Commit without the private files',
          enabled: canCommit,
        ),
    ],
    if (canFilter) const Control('filter', 'textfield', filterLabel),
    for (final c in listed)
      Control(
        changeId(c.path),
        'row',
        [
          '${isConflict(c.path) ? 'conflict' : c.change} ${c.path}',
          if (c.visibility.isNotEmpty) c.visibility,
        ].join(', '),
      ),
    if (undoes != null) Control('undo', 'button', undoWords, enabled: !held),
    for (final c in commits) Control(commitId(c.id), 'row', c.message),
    if (olderCommits)
      Control('older', 'button', 'Show older', enabled: canShowOlder),
    if (isOpen) const Control('back', 'button', 'Back'),
    if (shownConflict case final c?) ...[
      for (final (take, words) in takes(c))
        Control('take-$take', 'button', words, enabled: canTake(c)),
      if (confirmingTake != null) ...[
        Control('take-no', 'button', 'Keep the edits', enabled: !held),
        Control('take-yes', 'button', 'Yes, replace them', enabled: !held),
      ],
    ],
    if (openFile == null)
      for (final c in detail?.changes ?? const <Change>[])
        Control(
          fileId(c.path),
          'row',
          '${c.change} ${c.path}, ${c.visibility}',
        ),
    if (lines?.isNotEmpty ?? false) const Control('diff', 'text', 'Lines'),
  ];

  static const takeAsks = 'This file was edited since the merge. Replace that?';
  static const abortYes = 'Leave, and undo what was edited since';
  static const messageLabel = 'What did you change, and why?';
  static const filterLabel = 'Filter by name, or type private, added…';

  /// The whole screen as one JSON-ready map. Paths and messages only, never
  /// file contents: `open.read` is the command that prints those.
  @override
  Map<String, Object?> dumpState() => {
    ...common('changes'),
    'folder': status?.root,
    'branch': status?.branch,
    'head': status?.head,
    'merging': status?.merging,
    'selected': selected,
    'message': message,
    'filter': filter,
    'undoes': undoes,
    'conflicts': [
      for (final c in conflicts)
        {
          'path': c.path,
          'kind': c.kind,
          'places': c.regions.length,
          'marks': c.marks,
          'edited': c.edited,
          'settled': c.byHand,
          'hint': c.hint,
          'ours_by': c.oursBy,
          'theirs_by': c.theirsBy,
        },
    ],
    'open': shownPath == null
        ? null
        : {
            ..._open.toJson(),
            'commit': openCommit,
            'read': openCommit == null
                ? ['sc', 'diff', '--path=$shownPath']
                : ['sc', 'show', openCommit, '--patch', '--path=$shownPath'],
          },
    'commit': detail == null
        ? null
        : {
            'commit': detail!.commit.id,
            'message': detail!.commit.message,
            'by': detail!.commit.by,
            'time': detail!.commit.time,
            'files': [
              for (final c in detail!.changes)
                {
                  'id': fileId(c.path),
                  'path': c.path,
                  'change': c.change,
                  'visibility': c.visibility,
                },
            ],
          },
    'changes': [
      for (final c in changes)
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
    'older_commits': olderCommits,
  };
}

/// The last part of a path, whichever way its slashes lean.
String nameOf(String folder) {
  final parts = folder.split(RegExp(r'[/\\]')).where((p) => p.isNotEmpty);
  return parts.isEmpty ? folder : parts.last;
}
