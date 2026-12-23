// All the screens as one: which is showing, of which repository, and what an
// agent reads. Kept apart from widgets.
import 'package:flutter/foundation.dart';

import 'branches_model.dart';
import 'model.dart';

/// Which screen is showing.
enum Screen {
  changes('Changes'),
  branches('Branches');

  const Screen(this.title);
  final String title;
  String get id => 'screen:$name';
}

/// What the screens show of one repository.
typedef Models = ({ChangesModel changes, BranchesModel branches});

/// All the screens: what the running app shows, and what an agent reads.
class AppModel extends ChangeNotifier {
  AppModel(this._models, {this.screen = Screen.changes}) {
    _wire();
  }

  final Models _models;
  Screen screen;

  ChangesModel get changes => _models.changes;
  BranchesModel get branches => _models.branches;

  List<ScreenModel> get _all => [changes, branches];

  /// Everything that can change what is on screen.
  Listenable get parts => Listenable.merge(_all);

  void _wire() {
    branches.onMerged = ({required clean}) {
      // What is left to decide is decided there.
      if (!clean) {
        changes.moved();
        show(Screen.changes);
      }
      changes.readAgain();
    };
    // The rail is about the same branch, however it came to be another.
    branches.onRead = () {
      final s = changes.status;
      if (s?.branch != branches.current || s?.merging != branches.merging) {
        changes.readAgain();
      }
    };
  }

  ScreenModel get now => switch (screen) {
    Screen.changes => changes,
    Screen.branches => branches,
  };

  /// Reads what is showing. The rail says which repository and branch on
  /// every screen, so those are read each time too.
  Future<void> refresh() => _read((m) => m.refresh());

  Future<void> refreshQuietly() => _read((m) => m.refreshQuietly());

  Future<void> _read(Future<void> Function(ScreenModel m) read) async {
    await read(now);
    if (screen != Screen.changes) await changes.refreshQuietly();
  }

  String? get error => now.error;

  Future<void> show(Screen s) async {
    screen = s;
    notifyListeners();
    await refresh();
  }

  @override
  void dispose() {
    for (final m in _all) {
      m.dispose();
    }
    super.dispose();
  }

  Map<String, Object?> dumpState() {
    final d = now.dumpState();
    return {
      ...d,
      'folder': changes.status?.root,
      'branch': changes.status?.branch ?? d['branch'],
      'controls': [
        for (final s in Screen.values) Control(s.id, 'tab', s.title).toJson(),
        ...d['controls']! as List<Object?>,
      ],
    };
  }
}
