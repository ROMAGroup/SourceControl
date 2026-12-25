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
import 'sc_source.dart';

/// Which screen is showing.
enum Screen {
  code('Code'),
  changes('Changes'),
  branches('Branches'),
  agents('Agents'),
  landing('Landing'),
  environment('Environment'),
  imports('Imports');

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
});

/// What was typed in a repository and is nowhere else yet.
typedef _Unsaved = ({
  String message,
  TaskDraft task,
  Map<String, Doc> docs,
  String? current,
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
  }) : _models = models {
    _wire();
    folders?.onOpen = goTo;
  }

  final FoldersModel? folders;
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

  List<ScreenModel> get _all => [
    code,
    changes,
    branches,
    agents,
    landing,
    environment,
    imports,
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
  final _drafts = <String, _Unsaved>{};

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
    } finally {
      _starting = false;
    }
    if (inOne) return refresh();
    // One that is no repository yet can become one.
    if (at != null && there) f.at = at;
    await chooseFolder();
    if (!there) f.missing(repo!);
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
    final old = _all;
    if (_atWork) return;
    if (this.folder case final f?) {
      _drafts[f] = (
        message: changes.draft,
        task: agents.draft,
        docs: {
          for (final d in code.docs.values)
            if (d.dirty) d.path: d,
        },
        current: code.current,
      );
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
    if (_drafts[folder] case final d?) {
      changes.message = d.message;
      agents.draft = d.task;
      code.takeBack(d.docs, d.current);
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

  @override
  void dispose() {
    for (final m in [..._all, ?folders]) {
      m.dispose();
    }
    super.dispose();
  }

  Map<String, Object?> dumpState() {
    final d = now.dumpState();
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
