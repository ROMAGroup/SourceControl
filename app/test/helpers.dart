// What the tests of the whole app share: a repository to show, and ways to
// read the screen as an agent does.
import 'package:flutter/semantics.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_model.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/branches_model.dart';
import 'package:sc_app/code_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/env_model.dart';
import 'package:sc_app/landing_model.dart';
import 'package:sc_app/landing_source.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/private_model.dart';
import 'package:sc_app/private_source.dart';
import 'package:sc_app/sc_source.dart';

DateTime fixedClock() => DateTime.utc(2026, 12, 22, 6);

/// A second passes each time it is looked at: nobody presses twice.
DateTime Function() slowly() {
  var t = fixedClock();
  return () => t = t.add(const Duration(seconds: 1));
}

FakeScSource repoOf() =>
    FakeScSource(
        statusValue: const Status(
          branch: 'main',
          head: 'aaaa',
          merging: null,
          root: '/games/one',
          changes: [],
        ),
        others: const [
          Forecast(
            branch: 'agent/robot-1222-aaaaaa',
            tip: 'bbbb',
            by: 'robot for sam',
            base: '8def2f8eb675247ac1c640ef',
            outcome: 'would-merge',
          ),
          Forecast(
            branch: 'jump',
            tip: 'cccc',
            by: 'kim',
            base: 'aaaa',
            outcome: 'would-conflict',
            conflicts: ['src/jump.rs'],
          ),
        ],
        patches: const {
          'agent/robot-1222-aaaaaa src/menu.rs': Patch(
            text: '--- a/src/menu.rs\n+++ b/src/menu.rs\n@@ -0,0 +1 @@\n+freeze\n',
          ),
        },
      )
      ..brings.addAll(const {
        'agent/robot-1222-aaaaaa': [
          Change(path: 'src/menu.rs', change: 'added', visibility: 'public'),
          Change(path: 'art/menu.png', change: 'added', visibility: 'private'),
        ],
        'jump': [
          Change(path: 'src/jump.rs', change: 'modified', visibility: 'public'),
        ],
      });

AppModel appOf(
  ScSource repo, {
  Screen screen = Screen.changes,
  AgentsSource? agents,
  void Function(String)? onEvent,
}) => AppModel(
  modelsOf(repo, agents: agents, onEvent: onEvent),
  screen: screen,
);

Models modelsOf(
  ScSource repo, {
  AgentsSource? agents,
  void Function(String)? onEvent,
  DateTime Function()? clock,
  CodeSource? code,
  LandingSource? landing,
  PrivateSource? private,
}) {
  final a = agents ?? FakeAgentsSource(), c = code ?? FakeCodeSource();
  final time = clock ?? slowly();
  return (
    code: CodeModel(c, repo, clock: time, onEvent: onEvent),
    changes: ChangesModel(repo, clock: clock ?? slowly(), onEvent: onEvent),
    branches: BranchesModel(repo, clock: clock ?? slowly(), onEvent: onEvent),
    agents: AgentsModel(a, repo, clock: clock ?? slowly(), onEvent: onEvent),
    landing: LandingModel(
      landing ?? FakeLandingSource(),
      clock: clock ?? slowly(),
      onEvent: onEvent,
    ),
    environment: EnvModel(c, clock: time, onEvent: onEvent),
    imports: ImportsModel(a, clock: clock ?? slowly(), onEvent: onEvent),
    private: PrivateModel(
      private ?? FakePrivateSource(),
      clock: time,
      onEvent: onEvent,
    ),
  );
}

/// Every identifier on screen, and those of what can be tapped.
({Set<String> all, Set<String> tappable}) onScreen(WidgetTester tester) {
  final all = <String>{};
  final tappable = <String>{};
  void visit(SemanticsNode n) {
    final data = n.getSemanticsData();
    if (data.identifier.isNotEmpty) all.add(data.identifier);
    if (data.hasAction(SemanticsAction.tap)) {
      expect(
        data.identifier,
        isNotEmpty,
        reason: 'tappable "${data.label}" has no identifier',
      );
      tappable.add(data.identifier);
    }
    n.visitChildren((c) {
      visit(c);
      return true;
    });
  }

  for (final view in tester.binding.renderViews) {
    visit(view.owner!.semanticsOwner!.rootSemanticsNode!);
  }
  return (all: all, tappable: tappable);
}

Finder at(String id) => find.bySemanticsIdentifier(id);

Set<Object?> dumped(AppModel m) => {
  for (final c in m.dumpState()['controls']! as List) (c as Map)['id'],
};
