// All the screens as one: which is showing, of which repository, and what an
// agent reads. Kept apart from widgets.
import 'dart:async';

import 'package:flutter/foundation.dart';

import 'agents_model.dart';
import 'branches_model.dart';
import 'code_model.dart';
import 'env_model.dart';
import 'folders_model.dart';
import 'landing_model.dart';
import 'model.dart';
import 'private_model.dart';
import 'sc_source.dart';
import 'unsaved.dart';

/// Which screen is showing.
enum Screen {
  code('Code'),
  changes('Changes'),
  branches('Branches'),
  agents('Agents'),
  landing('Landing'),
  environment('Environment'),
  imports('Imports'),
  private('Private files');

  const Screen(this.title);
  final String title;
  String get id => 'screen:$name';
}

/// What the screens show of one repository.
typedef Models = ({
  CodeModel code,
  ChangesModel changes,
  BranchesModel branches,
  AgentsModel agents,
  LandingModel landing,
  EnvModel environment,
  ImportsModel imports,
  PrivateModel private,
});

/// All the screens: what the running app shows, and what an agent reads.
class AppModel extends ChangeNotifier {
  /// [open] makes the screens of another repository; with it and [folders]
  /// the app can go to one.
  AppModel(
    Models models, {
    this.screen = Screen.changes,
    this.folders,
    this.open,
    this.asked,
    this.keeper,
  }) : _models = models {
    _wire();
    folders?.onOpen = goTo;
  }

  final FoldersModel? folders;

  /// Keeps what is typed until it is saved. Null: only as long as this runs.
  final Keeper? keeper;
  final Models Function(String folder)? open;
  Models _models;
  Screen screen;

  /// The folder that was opened: its name shows even when nothing in it can
  /// be read.
  String? asked;

  /// The repository's folder.
  String? get folder => changes.status?.root ?? asked;

  /// The folders are showing, instead of [screen].
  bool choosing = false;

  ChangesModel get changes => _models.changes;
  BranchesModel get branches => _models.branches;
  CodeModel get code => _models.code;
  AgentsModel get agents => _models.agents;
  LandingModel get landing => _models.landing;
  EnvModel get environment => _models.environment;
  ImportsModel get imports => _models.imports;
  PrivateModel get private => _models.private;

  List<ScreenModel> get _all => [
    code,
    changes,
    branches,
    agents,
    landing,
    environment,
    imports,
    private,
  ];

  /// Everything that can change what is on screen.
  Listenable get parts => Listenable.merge([..._all, ?folders]);

  void _wire() {
    for (final m in <BranchWork>[branches, agents]) {
      m.onMerged = ({required clean}) {
        // What is left to decide is decided there.
        if (!clean) {
          changes.moved();
          show(Screen.changes);
        }
        changes.readAgain();
      };
      // The rail is about the same branch, however it came to be another.
      m.onRead = () {
        final s = changes.status;
        if (s?.branch != m.current || s?.merging != m.merging) {
          changes.readAgain();
        }
      };
    }
    imports.onChanged = changes.readAgain;
    landing
      ..onMoved = changes.readAgain
      // What is left to decide is decided there.
      ..onClash = () {
        changes.moved();
        show(Screen.changes);
      };
    for (final m in [code, code.debug, changes, agents]) {
      m.addListener(_typed);
    }
    _seen();
  }

  void _seen() {
    agents.showing = !choosing && screen == Screen.agents;
    landing.showing = !choosing && screen == Screen.landing;
  }

  ScreenModel get now => choosing
      ? folders!
      : switch (screen) {
          Screen.code => code,
          Screen.changes => changes,
          Screen.branches => branches,
          Screen.agents => agents,
          Screen.landing => landing,
          Screen.environment => environment,
          Screen.imports => imports,
          Screen.private => private,
        };

  /// Reads what is showing. The rail says which repository and branch on
  /// every screen, so those are read each time too.
  Future<void> refresh() => _read((m) => m.refresh());

  Future<void> refreshQuietly() => _read((m) => m.refreshQuietly());

  Future<void> _read(Future<void> Function(ScreenModel m) read) async {
    if (_starting) return;
    final repo = _models;
    await read(now);
    // After a read of it that [now] may have asked for: that is waited for.
    if (!choosing && screen != Screen.changes) await changes.readAgain();
    if (repo != _models) return;
    if (changes.status?.root case final r?) folders?.recent.add(r);
  }

  String? get error => now.error;

  Future<void> show(Screen s) async {
    if (choosing && !canKeep) return;
    // What was asked for among the folders is not wanted any more.
    if (choosing) folders?.wish();
    choosing = false;
    screen = s;
    _seen();
    notifyListeners();
    await refresh();
  }

  /// Another repository can be gone to. Not while something is being done in
  /// this one: how that went would never be told. Nor before it is known
  /// which one to start with.
  bool get canChoose => folders != null && !_starting && !_atWork;

  bool get _atWork => code.saving || agents.starting || _all.any((m) => m.busy);

  /// What was being typed in each, for when it is opened again.
  final _drafts = <String, Draft>{};

  Draft get _draft {
    final d = (
      message: changes.draft,
      task: agents.draft,
      docs: code.unsaved,
      current: code.current,
    );
    return _came == null ? d : both(d, _came!);
  }

  /// What another window left of the repository showing, until that is opened
  /// anew: no kept text takes its place meanwhile.
  Draft? _came;

  // ---- what is typed is kept, also when the app dies ----

  /// The repository showing, as [keeper] knows it.
  String? _kept;

  /// The same for those in [_drafts].
  final _keptAs = <String, String?>{};
  Timer? _soon;

  /// What was given to [keeper] last, and the repositories of which it could
  /// not keep what was given.
  String _given = '';
  final _unkept = <String>{};

  /// The lines to stop at that it has of the repository showing, and those it
  /// had of one that is about to be opened.
  String _stops = '';
  final _stopsOf = <String, String>{};

  static String _mark(Draft d) => [
    d.message,
    d.task.task,
    ...d.task.waiting,
    '',
    d.current,
    for (final x in d.docs.values) ...[x.path, x.hash, x.at, x.text.length],
  ].join('\n');

  /// Something changed, maybe what is typed. Only what came in the last
  /// [_pause] is not kept yet.
  void _typed() {
    if (_kept == null || _soon != null || !_isNew) return;
    _soon = Timer(_pause, _keepNow);
  }

  bool get _isNew => _mark(_draft) != _given || code.debug.kept != _stops;

  /// A second, or ten times what the last one took, up to ten seconds: very
  /// long text is written less often, so that typing in it stays quick.
  Duration _pause = const Duration(seconds: 1);

  /// Keeps all that is typed, also what comes while that is written, and tries
  /// again what could not be kept. [safe] says how it went.
  Future<void> _keepAll() async {
    Future<void> last;
    do {
      await _keepNow();
      for (final f in [..._drafts.keys]) {
        // As it is by now: it may have been opened meanwhile.
        final to = _keptAs[f], d = _drafts[f];
        if (d == null || !_unkept.contains(to)) continue;
        await _keep(to!, d);
      }
      // Again: another repository may be showing by now.
      await _keepNow();
      last = _written;
      await last;
    } while (!identical(last, _written) || _kept != null && _isNew);
  }

  /// No longer than a person waits for an app to close.
  static const _patience = Duration(seconds: 5);

  /// The disk did not answer in that time, and has not since.
  bool _stuck = false;

  Future<void> _tryKeep() {
    final all = _keepAll();
    return all.timeout(
      _patience,
      onTimeout: () {
        _stuck = true;
        all.whenComplete(() {
          _stuck = false;
          notifyListeners();
        });
      },
    );
  }

  /// False when what is typed is nowhere but here.
  Future<bool> _keepNow() async {
    _soon?.cancel();
    _soon = null;
    final d = _draft, to = _kept;
    if (to == null) return d.isEmpty;
    if (code.debug.kept case final s when s != _stops) {
      _stops = s;
      _written = Future.wait([_written, keeper!.keepStops(to, s)]);
    }
    final mark = _mark(d);
    if (mark == _given && !_unkept.contains(to)) return true;
    _given = mark;
    return _keep(to, d);
  }

  /// Done when all that was given to [keeper] so far is written, or is not.
  Future<void> _written = Future.value();

  Future<bool> _keep(String folder, Draft d) {
    final write = _write(folder, d);
    _written = Future.wait([_written, write]);
    return write;
  }

  Future<bool> _write(String folder, Draft d) async {
    final took = Stopwatch()..start();
    final did = await keeper!.keep(folder, d);
    _pause = Duration(
      milliseconds: (took.elapsedMilliseconds * 10).clamp(1000, 10000),
    );
    if (did ? _unkept.remove(folder) : _unkept.add(folder)) _sayKept(did);
    return did;
  }

  static const _notKept =
      'What you type is not kept until you save it: its folder cannot be '
      'written, the disk is full, or it is over 64 million letters. Save '
      'it, or it is gone when the app ends.';

  /// Says at once that it is not kept, and takes that back when it is.
  void _sayKept(bool did) {
    if (leaving && !did) changes.moved();
    // (Another screen may be showing by then.)
    final m = did ? _saidIn : now;
    _saidIn = did ? null : m;
    if (m == null || did && m.notice != _notKept) return;
    m
      ..notice = did ? null : _notKept
      ..look = !did;
    notifyListeners();
  }

  ScreenModel? _saidIn;

  /// Takes the repository in [folder] from [keeper], with what was left there
  /// when the app ended.
  Future<void> _claim(String folder) async {
    final d = await keeper?.claim(folder);
    _stopsOf[folder] = await keeper?.stops(folder) ?? '';
    if (d == null) return;
    if (folder == _kept) {
      _came = _came == null ? d : both(_came!, d);
      // Text from before that may have been written over it meanwhile.
      unawaited(_keepNow());
    } else {
      final had = _drafts[folder];
      final all = _drafts[folder] = had == null ? d : both(had, d);
      _keptAs[folder] = folder;
      if (had != null) unawaited(_keep(folder, all));
    }
    if (d.docs.isNotEmpty) _back[folder] = d.docs.length;
  }

  /// How many files came back in each, until that was said.
  final _back = <String, int>{};

  void _takeBack(String folder) {
    if (keeper != null) _kept = folder;
    _given = '';
    _came = null;
    code.debug.takeBack(_stopsOf.remove(folder) ?? '');
    _stops = code.debug.kept;
    final d = _drafts.remove(folder);
    if (d == null) return;
    changes.message = d.message;
    agents.draft = d.task;
    code.takeBack(d.docs, d.current);
    if (_back.remove(folder) case final n?) {
      code
        ..notice =
            'The app ended with ${n == 1 ? 'a file' : '$n files'} not saved. '
            'What you typed is back, and still not saved.'
        ..look = true;
    }
  }

  // ---- closing the app ----

  /// The app was asked to close, and asks what to do with what is not saved.
  Completer<bool>? _leaving;
  bool get leaving => _leaving != null;

  /// Files not saved here, and in repositories that were open before.
  List<String> get unsavedHere => [...code.unsaved.keys];
  Map<String, List<String>> get unsavedElsewhere => {
    for (final MapEntry(key: f, value: d) in _drafts.entries)
      if (d.docs.isNotEmpty) f: [...d.docs.keys],
  };

  /// All of it is kept until the app opens again.
  bool get safe =>
      !_stuck &&
      _unkept.isEmpty &&
      (_kept != null || _draft.isEmpty) &&
      _drafts.entries.every((e) => _keptAs[e.key] != null || e.value.isEmpty);

  /// Whether the app may close now. Asks when something is not saved.
  Future<bool> mayClose() async {
    if (_leaving case final asked?) return asked.future;
    // A save under way ends first, if it does.
    await Future.wait([for (final d in code.docs.values) d.writing])
        .timeout(_patience, onTimeout: () => const []);
    await _tryKeep();
    if (_leaving case final asked?) return asked.future;
    if (safe && unsavedHere.isEmpty && unsavedElsewhere.isEmpty) return true;
    final asked = _leaving = Completer<bool>();
    changes.asks('leave', unsavedHere.length);
    notifyListeners();
    return asked.future;
  }

  void _leave({required bool go}) {
    final asked = _leaving;
    _leaving = null;
    notifyListeners();
    asked?.complete(go);
  }

  void stay() => _leave(go: false);

  /// Closes the app. What is not saved is there when it opens again, if it is
  /// [safe].
  Future<void> leaveAnyway() async {
    // The second press of a double click was on other words.
    if (changes.tooSoon(leaveAnywayId)) return;
    if (safe) {
      await _tryKeep();
      if (_leaving == null) return;
      if (!safe) return _askOn();
    }
    _leave(go: true);
  }

  /// The question stays, in other words: something is not kept.
  void _askOn() {
    changes.moved();
    notifyListeners();
  }

  /// A file here was changed by someone else too: that is settled first.
  bool get canSaveAll =>
      unsavedHere.isNotEmpty &&
      !code.docs.values.any((d) => d.dirty && d.moved);

  Future<void> saveAndLeave() async {
    if (!canSaveAll || code.saving) return;
    final did = await code.saveAll(again: 'close it again');
    if (_leaving == null) return;
    if (did && code.unsaved.isEmpty) {
      await _tryKeep();
      if (_leaving == null) return;
      if (safe) return _leave(go: true);
      if (code.unsaved.isEmpty) return _askOn();
    }
    choosing = false;
    screen = Screen.code;
    _seen();
    _leave(go: false);
  }

  /// A task of the repository in [folder] could not start after another one
  /// was opened: it waits there, or is given back at once when that one is
  /// showing again.
  void _lost(String folder, String task, ScError why) {
    if (this.folder == folder) {
      agents.giveBack(task, why);
    } else if (_drafts[folder] case final d?) {
      _drafts[folder] = (
        message: d.message,
        task: givenBack(d.task, task, why),
        docs: d.docs,
        current: d.current,
      );
      if (_keptAs[folder] case final k?) unawaited(_keep(k, _drafts[folder]!));
    }
  }

  /// Which one to start with is not known yet: nothing is read.
  bool _starting = false;

  /// Starts with [repo], or with the folders when that is none.
  Future<void> start(String? repo) async {
    final f = folders;
    if (f == null) return refresh();
    _starting = true;
    final String? at;
    final bool inOne, there;
    try {
      at = repo == null ? null : await f.disk.real(repo);
      inOne = at != null && await seemsInOne(at, f.disk);
      // (One that does not answer is not said to be gone.)
      there = at == null || inOne || (await f.disk.exists(at) ?? true);
      if (inOne) {
        final here = asked ?? at;
        await _claim(here);
        _takeBack(here);
      }
    } finally {
      _starting = false;
    }
    if (inOne) {
      unawaited(_sayLeft());
      return refresh();
    }
    // One that is no repository yet can become one.
    if (at != null && there) f.at = at;
    await chooseFolder();
    if (!there) f.missing(repo!);
  }

  /// Says once, as the app starts, what waits for other repositories.
  Future<void> _sayLeft() async {
    final all = await keeper?.left() ?? const <Left>[];
    if (all.isEmpty) return;
    final where = {
      for (final l in all)
        l.folder == null ? 'one that cannot be told' : nameOf(l.folder!),
    };
    now
      ..notice = [
        now.notice,
        'What you typed and did not save waits for ${where.join(', ')}. '
            'Press the name of the repository above to open or delete it.',
      ].nonNulls.join(' ')
      ..look = true;
    notifyListeners();
  }

  /// Shows the folders, to go to another repository.
  Future<void> chooseFolder() async {
    if (!canChoose) return;
    choosing = true;
    _seen();
    // Start beside this one: the next is often there.
    final f = folders!, r = folder;
    f.begin(r == null ? f.at : f.disk.above(r) ?? r);
    notifyListeners();
    await folders!.refresh();
  }

  /// There is one to go back to: not when the app started without any.
  bool get canKeep => changes.status != null || changes.error != null;

  /// Back to the repository that was showing. It may have changed meanwhile.
  void keepFolder() {
    // The second press of a double click on the name is on this one.
    if (folders?.tooSoon('keep-folder') ?? false) return;
    folders?.wish();
    choosing = false;
    _seen();
    notifyListeners();
    unawaited(refreshQuietly());
  }

  /// Goes to the repository in [folder].
  Future<void> goTo(String named) async {
    // Links and other ways to write it lead to the same one.
    final still = folders?.wish();
    final folder = await folders?.disk.real(named) ?? named;
    if (still != null && !still()) return;
    await _claim(folder);
    if (still != null && !still()) return;
    final old = _all;
    if (_atWork) return;
    unawaited(_keepNow());
    if (folder == _kept) _stopsOf[folder] = _stops;
    final left = unsavedHere, from = this.folder;
    if (from case final f?) {
      _drafts[f] = _draft;
      _keptAs[f] = _kept;
      agents.onLost = (task, why) => _lost(f, task, why);
    }
    for (final m in <BranchWork>[branches, agents]) {
      m
        ..onMerged = null
        ..onRead = null;
    }
    imports.onChanged = null;
    landing
      ..showing = false
      ..onMoved = null
      ..onClash = null;
    _models = open!(folder);
    _takeBack(folder);
    if (left.isNotEmpty && from != folder) {
      final said =
          '${_named(left)} ${left.length == 1 ? 'is' : 'are'} not saved in '
          '${nameOf(from!)}. What you typed waits there.';
      now
        ..notice = [now.notice, said].nonNulls.join(' ')
        ..look = true;
    }
    // A double click opens it, and is not also for what is under it there.
    for (final m in _all) {
      m.moved();
    }
    asked = folder;
    choosing = false;
    _wire();
    notifyListeners();
    for (final m in old) {
      m.dispose();
    }
    await refresh();
  }

  static String _named(List<String> files) =>
      files.length > 3 ? '${files.length} files' : files.join(', ');

  @override
  void dispose() {
    _soon?.cancel();
    for (final m in [..._all, ?folders]) {
      m.dispose();
    }
    super.dispose();
  }

  /// What the question before closing can be answered with.
  static const saveAndLeaveId = 'save-and-close', stayId = 'stay';
  static const leaveAnywayId = 'close-anyway';
  String get leaveAnywayWords =>
      safe ? 'Close, save later' : 'Close and lose it';

  Map<String, Object?> dumpState() {
    final d = now.dumpState();
    if (leaving) {
      return {
        ...d,
        'folder': folder,
        'branch': changes.status?.branch ?? d['branch'],
        // Nothing else can be pressed meanwhile.
        'leaving': {
          'unsaved': unsavedHere,
          'elsewhere': unsavedElsewhere,
          'kept': safe,
        },
        'controls': [
          Control(
            saveAndLeaveId,
            'button',
            'Save and close',
            enabled: canSaveAll,
          ).toJson(),
          Control(leaveAnywayId, 'button', leaveAnywayWords).toJson(),
          const Control(stayId, 'button', 'Go back').toJson(),
        ],
      };
    }
    return {
      ...d,
      'folder': folder,
      'branch': changes.status?.branch ?? d['branch'],
      'controls': [
        if (folders != null)
          if (!choosing)
            Control(
              'open-folder',
              'button',
              'Open another repository',
              enabled: canChoose,
            ).toJson()
          else if (canKeep)
            const Control('keep-folder', 'button', 'Back').toJson(),
        if (!choosing)
          for (final s in Screen.values) Control(s.id, 'tab', s.title).toJson(),
        ...d['controls']! as List<Object?>,
      ],
    };
  }
}
