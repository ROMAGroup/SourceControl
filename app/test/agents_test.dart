// The Agents and Imports screens and the tabs, driven the way an agent does:
// by semantics id, checked in the state dump. No pixels.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/sc_source.dart';

import 'common.dart';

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
    Harness('other', installed: true),
    Harness('robot', installed: true, usual: true),
  ],
  reachedValue: parse(reachedJson, Reached.fromJson),
  importsValue: parse(importsJson, Import.fromJson),
);

void main() {
  testWidgets('without an sc to run, every screen says what to do', (t) async {
    final none = NoScSource(repo: '.');
    final m = appOf(
      agents: CliAgentsSource(none),
      code: CliCodeSource(none),
      changes: none,
    );
    await t.pumpWidget(ScApp.all(app: m));
    for (final s in Screen.values) {
      await m.show(s);
      await t.pumpAndSettle();
      expect(m.dumpState()['error'], contains('Put it beside'), reason: s.name);
      expect(find.textContaining('Nothing could be read here'), findsWidgets);
      expect(find.textContaining('Press Refresh to read'), findsNothing);
    }
  });

  testWidgets('an agent moves between screens by id', (tester) async {
    big(tester);
    final m = appOf(agents: fake(), screen: Screen.changes);
    await tester.pumpWidget(ScApp.all(app: m));
    await tester.tap(find.bySemanticsIdentifier('screen:agents'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['screen'], 'agents');
    expect(m.dumpState()['runs'], hasLength(2));
    await tester.tap(find.bySemanticsIdentifier('screen:imports'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['imports'], hasLength(2));
  });

  testWidgets('starting a run: type, choose a harness, press Start', (
    tester,
  ) async {
    big(tester);
    final events = <Map<String, Object?>>[];
    final source = fake();
    final m = appOf(
      agents: source,
      onEvent: (l) => events.add(jsonDecode(l) as Map<String, Object?>),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();

    // Nothing to do yet, so nothing starts.
    await tester.tap(find.bySemanticsIdentifier('start'));
    await tester.pumpAndSettle();
    expect(source.started, isEmpty);
    expect(m.dumpState()['harness'], 'robot', reason: 'the usual one');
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
    final m = appOf(agents: source);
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
    final m = appOf(agents: fake());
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

  testWidgets('a run is looked at line by line, merged, or stopped', (
    tester,
  ) async {
    big(tester);
    final base = (jsonDecode(runsJson) as List).first as Map<String, Object?>;
    final source = fake()
      ..diffValue = '--- src/menu.rs\n+added line\n-gone line\n'
      ..runsValue = [
        AgentRun.fromJson({
          ...base,
          'sent_back': 2,
          'notes': ['the agent changed how this project is tested'],
          'checks': [
            {'name': 'build', 'passed': true, 'seconds': 1.25, 'job': 'x'},
            {'name': 'test', 'passed': false, 'seconds': 3, 'job': 'y'},
          ],
        }),
        AgentRun.fromJson({
          ...base,
          'id': 'robot-2',
          'outcome': 'running',
          'files': <Object?>[],
          'more_files': 0,
        }),
      ];
    final repo = noChanges();
    final m = appOf(agents: source, changes: repo);
    await open(tester, m);
    await tap(tester, 'run:robot-1222-aaaaaa');
    expect(find.text('test failed in 3.0 s'), findsOneWidget);
    expect(find.textContaining('mended 2 times'), findsOneWidget);
    expect(find.text('Look at this first'), findsOneWidget);
    expect(m.agents.run!.needsYou, true);
    expect(id('stop-run'), findsNothing);
    await tap(tester, 'show-diff');
    expect(find.text('+added line'), findsOneWidget);
    source.inTheWay = 'You and the agent changed the same lines';
    repo.statusValue = const Status(
      branch: 'main',
      head: null,
      merging: 'agent/robot-1222-aaaaaa',
      changes: [],
    );
    await tap(tester, 'merge-run');
    expect(
      tester.getSemantics(id('branch')).label,
      'Branch main, merging',
      reason: 'the rail knows at once',
    );
    expect(source.merges, ['agent/robot-1222-aaaaaa']);
    expect(m.dumpState()['error'], contains('the same lines'));
    source.inTheWay = null;
    await tap(tester, 'merge-run');
    expect(m.dumpState()['error'], isNull);

    await tap(tester, 'run:robot-2');
    expect(id('merge-run'), findsNothing);
    expect(find.text('+added line'), findsNothing);
    await tap(tester, 'stop-run');
    expect(source.stopped, ['robot-2']);
  });

  testWidgets('imports show the licence, edits, and what needs a look', (
    tester,
  ) async {
    big(tester);
    final m = appOf(agents: fake(), screen: Screen.imports);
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
    final m = appOf(agents: FakeAgentsSource(), screen: Screen.agents);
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
    final m = appOf(agents: source);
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
    final m = appOf(agents: fake(), screen: Screen.changes);
    await tester.pumpWidget(ScApp.all(app: m));
    // Refresh, Code, Changes, Branches, then Agents.
    for (var i = 0; i < 5; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    }
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(m.screen, Screen.agents);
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
    expect(o([]).screen, Screen.code);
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
      final env = {'SC_HOME': home.path};
      final win = Platform.isWindows;
      final robot = File('${dir.path}/robot${win ? '.bat' : ''}')
        ..writeAsStringSync(
          win
              ? '@findstr "^" > task.txt\r\n@echo made> new.txt\r\n'
                    '@echo all done\r\n'
              : '#!/bin/sh\ncat > task.txt\necho made > new.txt\n'
                    'echo all done\n',
        );
      if (!win) Process.runSync('chmod', ['+x', robot.path]);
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
        final r = await Process.run(
          real,
          a,
          workingDirectory: repo.path,
          environment: env,
        );
        expect(r.exitCode, 0, reason: '${r.stderr}');
      }

      await run(['init']);
      File('${repo.path}/.sc-visibility').writeAsStringSync('public **\n');
      await run(['commit', '-m', 'first', '--person', 'tester']);

      final m = appOf(
        agents: CliAgentsSource(
          CliScSource(sc: real, repo: repo.path, environment: env),
        ),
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
      await m.agents.showDiff();
      expect(m.agents.diff, contains('+made'));
      expect(File('${repo.path}/new.txt').existsSync(), false);
      await m.agents.merge();
      expect(m.agents.error, isNull);
      expect(
        File('${repo.path}/new.txt').readAsStringSync(),
        win ? 'made\r\n' : 'made\n',
      );
      await m.show(Screen.imports);
      expect(m.error, isNull);
      expect(m.imports.imports, isEmpty);
    },
    skip: Platform.environment['SC_BIN'] == null
        ? 'set SC_BIN to run against a real sc'
        : false,
  );
}
