// What the tests of every screen share: the app on fake data and a fixed
// clock, and what is on screen by identifier.
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_model.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/branches_model.dart';
import 'package:sc_app/code_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/env_model.dart';
import 'package:sc_app/landing_model.dart';
import 'package:sc_app/landing_source.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/private_model.dart';
import 'package:sc_app/private_source.dart';
import 'package:sc_app/sc_source.dart';

DateTime fixedClock() => DateTime.utc(2026, 12, 22, 6);

/// A second passes each time it is looked at: nobody presses twice.
DateTime Function() steps() {
  var t = fixedClock();
  return () => t = t.add(const Duration(seconds: 1));
}

FakeScSource noChanges() => FakeScSource(
  statusValue: const Status(
    branch: 'main',
    head: null,
    merging: null,
    changes: [],
  ),
);

AppModel appOf({
  AgentsSource? agents,
  CodeSource? code,
  ScSource? changes,
  PrivateSource? private,
  bool forAgent = false,
  Screen screen = Screen.agents,
  void Function(String)? onEvent,
}) {
  final a = agents ?? FakeAgentsSource();
  final c = code ?? FakeCodeSource();
  final s = changes ?? noChanges();
  return AppModel((
    code: CodeModel(c, s, clock: fixedClock, onEvent: onEvent),
    changes: ChangesModel(s, clock: fixedClock, onEvent: onEvent),
    branches: BranchesModel(s, clock: fixedClock, onEvent: onEvent),
    agents: AgentsModel(a, s, clock: fixedClock, onEvent: onEvent),
    landing: LandingModel(
      FakeLandingSource(),
      clock: fixedClock,
      onEvent: onEvent,
    ),
    environment: EnvModel(c, clock: fixedClock, onEvent: onEvent),
    imports: ImportsModel(a, clock: fixedClock, onEvent: onEvent),
    private: PrivateModel(
      private ?? FakePrivateSource(),
      forAgent: forAgent,
      clock: steps(),
      onEvent: onEvent,
    ),
  ), screen: screen);
}

void big(WidgetTester tester, {Size size = const Size(1200, 1400)}) {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
}

/// Shows [m] with everything read.
Future<void> open(WidgetTester tester, AppModel m) async {
  await tester.pumpWidget(ScApp.all(app: m));
  await m.refresh();
  await tester.pumpAndSettle();
}

Finder id(String s) => find.bySemanticsIdentifier(s);

/// Types into the box with this identifier.
Future<void> typeIn(WidgetTester tester, String box, String text) async {
  if (box == 'editor') {
    // Not a text box of Flutter's: written as a screen reader or an agent
    // does, over all there is.
    tester.semantics.setText(
      find.semantics.byPredicate((n) => n.identifier == box),
      text,
    );
    await tester.pumpAndSettle();
    return;
  }
  await tester.enterText(
    find.descendant(of: id(box), matching: find.byType(EditableText)),
    text,
  );
  await tester.pumpAndSettle();
}

/// The text on screen in the editor, with its cursors.
Buffer written(WidgetTester tester) =>
    tester.widget<CodeEditor>(find.byType(CodeEditor)).buffer;

bool editorHasFocus(WidgetTester tester) =>
    tester.state<CodeEditorState>(find.byType(CodeEditor)).focus.hasFocus;

/// Types [text] on the keyboard, letter by letter, as the system hands it to
/// the editor.
Future<void> write(WidgetTester tester, String text) async {
  for (final c in text.split('')) {
    final e = tester.state<CodeEditorState>(find.byType(CodeEditor));
    final now = '${e.currentTextEditingValue.text}$c';
    e.updateEditingValue(
      TextEditingValue(
        text: now,
        selection: TextSelection.collapsed(offset: now.length),
      ),
    );
    await tester.pump(const Duration(milliseconds: 20));
  }
}

Future<void> press(
  WidgetTester tester,
  LogicalKeyboardKey key, {
  bool control = false,
  bool shift = false,
  bool alt = false,
}) async {
  final held = [
    if (control) LogicalKeyboardKey.control,
    if (shift) LogicalKeyboardKey.shift,
    if (alt) LogicalKeyboardKey.alt,
  ];
  for (final k in held) {
    await tester.sendKeyDownEvent(k);
  }
  await tester.sendKeyEvent(key);
  for (final k in held.reversed) {
    await tester.sendKeyUpEvent(k);
  }
  await tester.pumpAndSettle();
}

Future<void> tap(WidgetTester tester, String what) async {
  await tester.ensureVisible(id(what));
  await tester.tap(id(what));
  await tester.pumpAndSettle();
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

Set<Object?> dumped(AppModel m) => {
  for (final c in m.dumpState()['controls']! as List) (c as Map)['id'],
};

/// What is on screen is what the state dump says, by identifier.
void sameAsDump(WidgetTester tester, AppModel m) {
  final ids = onScreen(tester);
  expect(m.dumpState()['screen'], m.screen.name);
  expect(ids.tappable, isNotEmpty);
  expect(dumped(m), containsAll(ids.tappable));
  expect(ids.all.difference({'where', 'branch', 'error'}), dumped(m));
}
