// All the screens and the switch between them: what the running app shows,
// and what an agent reads.
import 'package:flutter/foundation.dart';

import 'agents_model.dart';
import 'code_model.dart';
import 'env_model.dart';
import 'model.dart';

/// Which screen is showing.
enum Screen {
  code('Code'),
  changes('Changes'),
  agents('Agents'),
  environment('Environment'),
  imports('Imports');

  const Screen(this.title);
  final String title;
  String get id => 'screen:$name';
}

class AppModel extends ChangeNotifier {
  AppModel({
    required this.code,
    required this.changes,
    required this.agents,
    required this.environment,
    required this.imports,
    this.screen = Screen.code,
  });
  final CodeModel code;
  final ChangesModel changes;
  final AgentsModel agents;
  final EnvModel environment;
  final ImportsModel imports;
  Screen screen;

  Future<void> refresh() => switch (screen) {
    Screen.code => code.refresh(),
    Screen.changes => changes.refresh(),
    Screen.agents => agents.refresh(),
    Screen.environment => environment.refresh(),
    Screen.imports => imports.refresh(),
  };

  String? get error => switch (screen) {
    Screen.code => code.error,
    Screen.changes => changes.error,
    Screen.agents => agents.error,
    Screen.environment => environment.error,
    Screen.imports => imports.error,
  };

  Future<void> show(Screen s) async {
    screen = s;
    notifyListeners();
    await refresh();
  }

  Map<String, Object?> dumpState() {
    final d = switch (screen) {
      Screen.code => code.dumpState(),
      Screen.changes => changes.dumpState(),
      Screen.agents => agents.dumpState(),
      Screen.environment => environment.dumpState(),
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
