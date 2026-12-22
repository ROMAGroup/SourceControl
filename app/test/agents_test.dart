// The Agents and Imports screens and the tabs, driven the way an agent does:
// by semantics id, checked in the state dump. No pixels.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_model.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/sc_source.dart';

// Shaped like `sc agent list --json`, `sc agent show --json` and
// `sc origins list --json`.
const runsJson = '''[
{"id":"robot-1222-aaaaaa","harness":"robot","task":"Add a pause menu","outcome":"done",
 "branch":"agent/robot-1222-aaaaaa","base":"8def2f8eb675247ac1c640ef","summary":"Added it.",
 "files":[{"path":"src/menu.rs","change":"added"}],"more_files":2,
 "shell":false,"private":false,"started":1797574103},
{"id":"robot-1222-bbbbbb","harness":"robot","task":"Tidy up","outcome":"refused",
 "branch":"agent/robot-1222-bbbbbb","base":"8def2f8eb675247ac1c640ef","summary":"",
 "why":"it weakens a test","files":[],"left_out":["notes/plan.md"],"more_left_out":4,
 "shell":true,"private":true,"started":1797574000}]''';
const reachedJson = '''[
{"time":1,"tool":"web_fetch","target":"https://docs.example/a","outcome":"ok"},
{"time":2,"tool":"web_fetch","target":"https://bad.example/","outcome":"refused","why":"not on your list"}]''';
const importsJson = '''[
{"record":"lib/x/sc-origin.json","edited":["a.rs"],"missing":[],
 "origin":{"url":"https://github.com/o/x","license":{"spdx":"MIT"},"files":{"a.rs":"1","b.rs":"2"}}},
{"record":"art/sc-origin.json","edited":[],"missing":["p.png"],"concern":"no licence was found",
 "origin":{"url":"https://github.com/o/art","files":{"p.png":"1"}}}]''';

List<T> parse<T>(String json, T Function(Map<String, Object?>) one) => [
  for (final e in jsonDecode(json) as List<Object?>)
    one(e! as Map<String, Object?>),
];

FakeAgentsSource fake() => FakeAgentsSource(
  runsValue: parse(runsJson, AgentRun.fromJson),
  harnessesValue: const [
    Harness('claude', installed: false),
    Harness('robot', installed: true),
    Harness('other', installed: true),
  ],
  reachedValue: parse(reachedJson, Reached.fromJson),
  importsValue: parse(importsJson, Import.fromJson),
);

DateTime fixedClock() => DateTime.utc(2026, 12, 22, 6);

AppModel appOf(
  AgentsSource source, {
  Screen screen = Screen.agents,
  void Function(String)? onEvent,
}) => AppModel(
  changes: ChangesModel(
    FakeScSource(
      statusValue: const Status(
        branch: 'main',
        head: null,
        merging: null,
        changes: [],
      ),
    ),
    clock: fixedClock,
    onEvent: onEvent,
  ),
  agents: AgentsModel(source, clock: fixedClock, onEvent: onEvent),
  imports: ImportsModel(source, clock: fixedClock, onEvent: onEvent),
  screen: screen,
);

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

void main() {
  void big(WidgetTester tester, {Size size = const Size(1200, 1400)}) {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
  }

  for (final s in Screen.values) {
    testWidgets('${s.title}: the screen and the state dump hold the same ids', (
      tester,
    ) async {
      big(tester);
      final handle = tester.ensureSemantics();
      final m = appOf(fake(), screen: s);
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await tester.pumpAndSettle();
      final ids = onScreen(tester);
      expect(m.dumpState()['screen'], s.name);
      expect(ids.tappable, isNotEmpty);
      expect(dumped(m), containsAll(ids.tappable));
      expect(ids.all.difference({'where', 'branch'}), dumped(m));
      handle.dispose();
    });
  }

  testWidgets('an agent moves between screens by id', (tester) async {
    big(tester);
    final m = appOf(fake(), screen: Screen.changes);
    await tester.pumpWidget(ScApp.all(app: m));
    await tester.tap(find.bySemanticsIdentifier('screen:agents'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['screen'], 'agents');
    expect(find.text('2 agent runs'), findsOneWidget);
    await tester.tap(find.bySemanticsIdentifier('screen:imports'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['imports'], hasLength(2));
    expect(find.text('2 imports'), findsOneWidget);
  });

  testWidgets('starting a run: type, choose a harness, press Start', (
    tester,
  ) async {
    big(tester);
    final events = <Map<String, Object?>>[];
    final source = fake();
    final m = appOf(
      source,
      onEvent: (l) => events.add(jsonDecode(l) as Map<String, Object?>),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();

    // Nothing to do yet, so nothing starts.
    await tester.tap(find.bySemanticsIdentifier('start'));
    await tester.pumpAndSettle();
    expect(source.started, isEmpty);
    // One that is not installed cannot be chosen.
    expect(find.bySemanticsIdentifier('harness:claude'), findsNothing);

    await tester.enterText(find.byType(EditableText), '  --help me  ');
    await tester.tap(find.bySemanticsIdentifier('harness:other'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['task'], '  --help me  ');
    await tester.tap(find.bySemanticsIdentifier('start'));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();

    expect(source.started, [('--help me', 'other')]);
    final d = m.dumpState();
    expect((d['task'], d['working'], d['error']), ('', 0, null));
    expect(
      tester.widget<EditableText>(find.byType(EditableText)).controller.text,
      '',
    );
    // The log says that a run started, not what was asked.
    expect(events.where((e) => e['id'] == 'start').single['harness'], 'other');
    expect(jsonEncode(events), isNot(contains('--help me')));
  });

  testWidgets('a run that cannot start says why and gives the task back', (
    tester,
  ) async {
    big(tester);
    final source = fake();
    final m = appOf(source);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    source.error = const ScError('agent', 2, 'sc: robot is not signed in');
    await tester.enterText(find.byType(EditableText), 'Do it');
    await tester.pump();
    await tester.tap(find.bySemanticsIdentifier('start'));
    await tester.pump(const Duration(seconds: 2));
    await tester.pumpAndSettle();
    expect(m.dumpState()['error'], 'sc: robot is not signed in');
    expect(m.dumpState()['task'], 'Do it');
    expect(find.text('Do it'), findsOneWidget);
    expect(m.agents.runs, hasLength(2), reason: 'what was shown stays');
  });

  testWidgets('choosing a run shows what it did, reached and left out', (
    tester,
  ) async {
    big(tester);
    final m = appOf(fake());
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    await tester.tap(find.bySemanticsIdentifier('run:robot-1222-aaaaaa'));
    await tester.pumpAndSettle();
    expect(find.text('src/menu.rs'), findsOneWidget);
    expect(find.text('and 2 more'), findsOneWidget);
    expect(find.text('robot · 3 files changed'), findsOneWidget);
    expect(find.text('sc merge agent/robot-1222-aaaaaa'), findsOneWidget);

    await tester.tap(find.bySemanticsIdentifier('run:robot-1222-bbbbbb'));
    await tester.pumpAndSettle();
    expect(find.text('it weakens a test'), findsOneWidget);
    expect(find.text('notes/plan.md'), findsOneWidget);
    expect(find.text('and 4 more'), findsOneWidget);
    expect(
      find.text('refused: https://bad.example/ (not on your list)'),
      findsOneWidget,
    );
    expect(find.textContaining('sc merge'), findsNothing);
    final d = m.dumpState();
    expect(d['selected'], 'robot-1222-bbbbbb');
    expect(
      (d['runs']! as List)[1],
      allOf(
        containsPair('needs_you', true),
        containsPair('left_out', ['notes/plan.md']),
        containsPair('more_left_out', 4),
        containsPair('shell', true),
        containsPair('private', true),
      ),
    );
    expect((d['reached']! as List)[1], containsPair('why', 'not on your list'));
  });

  testWidgets('imports show the licence, edits, and what needs a look', (
    tester,
  ) async {
    big(tester);
    final m = appOf(fake(), screen: Screen.imports);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(find.text('MIT'), findsOneWidget);
    expect(find.text('lib/x/'), findsOneWidget);
    expect(find.text('2 files, 1 edited here'), findsOneWidget);
    expect(find.text('No licence found'), findsOneWidget);
    expect(find.text('1 file, 1 missing'), findsOneWidget);
    expect(
      find.text('Before you ship it: no licence was found'),
      findsOneWidget,
    );
  });

  testWidgets('no agent program installed: it says what to do', (tester) async {
    big(tester);
    final m = appOf(FakeAgentsSource());
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(
      find.textContaining('No agent program is installed'),
      findsOneWidget,
    );
    expect(find.bySemanticsIdentifier('start'), findsNothing);
    expect(find.text('No agent has worked here yet.'), findsOneWidget);
    final start = (m.dumpState()['controls']! as List)
        .cast<Map<Object?, Object?>>()
        .where((c) => c['id'] == 'start');
    expect(start, isEmpty, reason: 'the dump offers only what is on screen');
  });

  testWidgets('long words and a narrow window do not overflow', (tester) async {
    big(tester, size: const Size(420, 700));
    final long = 'a/very/long/path/' * 20;
    final j = (jsonDecode(runsJson) as List).first as Map<String, Object?>;
    final source = fake()
      ..runsValue = [
        AgentRun.fromJson({
          ...j,
          'task': long,
          'summary': long,
          'branch': long,
        }),
      ]
      ..importsValue = [
        Import(
          record: long,
          url: long,
          license: 'LicenseRef-$long',
          files: 1,
          edited: 0,
          missing: 0,
          concern: long,
        ),
      ];
    final m = appOf(source);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(source.runsValue.single.id);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await m.show(Screen.imports);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  testWidgets('the keyboard reaches every tab and choice', (tester) async {
    big(tester);
    final m = appOf(fake(), screen: Screen.changes);
    await tester.pumpWidget(ScApp.all(app: m));
    // Refresh, Changes, then Agents.
    for (var i = 0; i < 3; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    }
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(m.screen, Screen.agents);
  });

  test('sc beside the program is found; --sc and SC_BIN still win', () {
    final dir = Directory.systemTemp.createTempSync('sc-app-');
    addTearDown(() => dir.deleteSync(recursive: true));
    final program = '${dir.path}/sourcecontrol';
    expect(scBeside(program, windows: false), isNull);
    File('${dir.path}/sc.exe').createSync();
    expect(scBeside(program, windows: false), isNull);
    final sc = scBeside(program, windows: true);
    expect(sc, endsWith('sc.exe'));
    Options o(List<String> a, [Map<String, String> env = const {}]) =>
        Options.parse(a, env, windows: true, beside: sc);
    expect(o([]).sc, sc);
    expect(o([], {'SC_BIN': 'e'}).sc, 'e');
    expect(o(['--sc', 's'], {'SC_BIN': 'e'}).sc, 's');
  });

  test('an import is named by where it is', () {
    String place(String record) => Import(
      record: record,
      url: '',
      license: null,
      files: 0,
      edited: 0,
      missing: 0,
      concern: null,
    ).place;
    expect(place('art/ui/sc-origin.json'), 'art/ui/');
    expect(place('art/a.png.sc-origin.json'), 'art/a.png');
    expect(place('sc-origin.json'), 'the whole repository');
  });

  test('--screen picks the screen; another name is refused', () {
    Options o(List<String> a) => Options.parse(a, const {}, windows: false);
    expect(o([]).screen, Screen.changes);
    expect(o(['--screen', 'imports']).screen, Screen.imports);
    expect(() => o(['--screen', 'x']), throwsFormatException);
  });

  // The real sc runs a real program as the harness; no network.
  test(
    'starts a run and reads it back through sc',
    () async {
      final real = Platform.environment['SC_BIN']!;
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final home = Directory('${dir.path}/home')..createSync();
      final repo = Directory('${dir.path}/repo')..createSync();
      final robot = File('${dir.path}/robot')
        ..writeAsStringSync(
          '#!/bin/sh\ncat > task.txt\necho made > new.txt\necho all done\n',
        );
      final sc = File('${dir.path}/sc')
        ..writeAsStringSync(
          '#!/bin/sh\nSC_HOME="${home.path}" exec "$real" "\$@"\n',
        );
      Process.runSync('chmod', ['+x', robot.path, sc.path]);
      File('${home.path}/harnesses.json').writeAsStringSync(
        jsonEncode({
          'robot': {
            'program': robot.path,
            'args': <String>[],
            'output': 'text',
          },
        }),
      );
      Future<void> run(List<String> a) async {
        final r = await Process.run(sc.path, a, workingDirectory: repo.path);
        expect(r.exitCode, 0, reason: '${r.stderr}');
      }

      await run(['init']);
      File('${repo.path}/.sc-visibility').writeAsStringSync('public **\n');
      await run(['commit', '-m', 'first', '--person', 'tester']);

      final m = appOf(
        CliAgentsSource(CliScSource(sc: sc.path, repo: repo.path)),
      );
      await m.refresh();
      expect(m.error, isNull);
      m.agents.choose('robot');
      m.agents.setTask('--make a file');
      await m.agents.start(settle: Duration.zero);
      expect(m.error, isNull);
      final r = m.agents.runs.single;
      expect(r.outcome, 'done', reason: r.why);
      expect(r.task, '--make a file');
      expect(r.files, containsAll(['new.txt', 'task.txt']));
      expect(r.summary, 'all done');
      await m.agents.select(r.id);
      expect(m.agents.reached, isEmpty);
      await m.show(Screen.imports);
      expect(m.error, isNull);
      expect(m.imports.imports, isEmpty);
    },
    skip: Platform.environment['SC_BIN'] == null
        ? 'set SC_BIN to run against a real sc'
        : false,
  );
}
