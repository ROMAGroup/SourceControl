// The Agents and Imports screens and the tabs, driven the way an agent does:
// by semantics id, checked in the state dump. No pixels.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_model.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/diff.dart';
import 'package:sc_app/folders_model.dart';
import 'package:sc_app/landing_source.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/parts.dart';
import 'package:sc_app/private_source.dart';
import 'package:sc_app/sc_source.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/theme.dart';

import 'helpers.dart' as h;
import 'helpers.dart' hide appOf;

// Shaped like `sc agent list --json`, `sc agent show --json` and
// `sc origins list --json`.
const runsJson = '''[
{"id":"robot-1222-aaaaaa","harness":"robot","task":"Add a pause menu","outcome":"done",
 "branch":"agent/robot-1222-aaaaaa","base":"8def2f8eb675247ac1c640ef","summary":"Added it.",
 "files":[{"path":"src/menu.rs","change":"added"}],"more_files":2,
 "shell":false,"commands":false,"private":false,"started":1797574103},
{"id":"robot-1222-bbbbbb","harness":"robot","task":"Tidy up","outcome":"refused",
 "branch":"agent/robot-1222-bbbbbb","base":"8def2f8eb675247ac1c640ef","summary":"",
 "why":"it weakens a test","files":[],"left_out":["notes/plan.md"],"more_left_out":4,
 "shell":true,"commands":true,"whole_computer":true,"private":true,"started":1797574000}]''';
const reachedJson = '''[
{"time":1,"tool":"web_fetch","target":"https://docs.example/a","outcome":"ok"},
{"time":2,"tool":"web_fetch","target":"https://bad.example/","outcome":"refused","why":"not on your list"}]''';
const importsJson = '''[
{"record":"lib/x/sc-origin.json","edited":["a.rs"],"missing":[],
 "origin":{"source":"github","url":"https://github.com/o/x","license":{"spdx":"MIT"},"files":{"a.rs":"1","b.rs":"2"}}},
{"record":"art/sc-origin.json","edited":[],"missing":["p.png"],"concern":"no licence was found",
 "origin":{"source":"github","url":"https://github.com/o/art","files":{"p.png":"1"}}}]''';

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

/// Answers when the test says so.
class SlowSource extends FakeAgentsSource {
  SlowSource(FakeAgentsSource f)
    : super(
        runsValue: f.runsValue,
        harnessesValue: f.harnessesValue,
        reachedValue: f.reachedValue,
        importsValue: f.importsValue,
      );
  final reachedOf = <String, Completer<List<Reached>>>{};
  Completer<void>? list, run, look;
  int reads = 0;

  /// What a run reached cannot be read.
  bool unread = false;

  @override
  Future<List<Newer>> newer([String? record]) async {
    await look?.future;
    return super.newer(record);
  }

  @override
  Future<List<AgentRun>> runs() async {
    reads++;
    final now = runsValue;
    await list?.future;
    return now;
  }

  @override
  Future<List<Reached>> reached(String run) async {
    if (unread) throw const ScError('agent', 2, 'no such file');
    return reachedOf[run]?.future ?? super.reached(run);
  }

  @override
  Future<void> start(String task, String harness) async {
    started.add((task, harness));
    await run?.future;
  }
}

/// Stopping a run leaves [then] of it.
class StopSource extends FakeAgentsSource {
  StopSource(FakeAgentsSource f, this.then)
    : super(runsValue: f.runsValue, harnessesValue: f.harnessesValue);
  final AgentRun then;

  @override
  Future<void> stop(String run) async {
    stopped.add(run);
    runsValue = [
      for (final r in runsValue)
        if (r.id == run) then else r,
    ];
  }
}

/// What a merge would do takes until the test says so.
class SlowForecast extends FakeScSource {
  SlowForecast(FakeScSource f)
    : super(statusValue: f.statusValue, others: f.others, patches: f.patches);
  Completer<void>? gate;

  @override
  Future<Forecast> forecast(String branch) async {
    await gate?.future;
    return super.forecast(branch);
  }
}

/// An update brings what [got] says, whatever a look found.
class OtherGot extends FakeAgentsSource {
  OtherGot(this.got, {super.importsValue, super.newerValue});
  final Newer got;

  @override
  Future<Newer> update(String record) async {
    updated.add(record);
    return got;
  }
}

/// Its history takes a moment, as a program does.
class SlowLog extends FakeScSource {
  SlowLog(Status s) : super(statusValue: s);

  @override
  Future<List<Commit>> log({int limit = 20}) async {
    await Future<void>.delayed(const Duration(milliseconds: 20));
    return super.log(limit: limit);
  }
}

const lib = 'lib/x/sc-origin.json', art = 'art/sc-origin.json';

Import importOf(String record, {String commit = 'c1'}) => Import(
  record: record,
  url: 'https://github.com/o/x',
  license: 'MIT',
  files: 3,
  edited: 0,
  missing: 0,
  concern: null,
  commit: commit,
);

Newer newerOf(
  String record, {
  String commit = 'c2',
  int changes = 2,
  List<String> conflicts = const [],
  List<String> warnings = const [],
}) => Newer(
  record: record,
  commit: commit,
  changes: changes,
  conflicts: conflicts,
  warnings: warnings,
);

/// Imports, and that a look was taken at what is newer for them.
Future<ImportsModel> looked(
  FakeAgentsSource source, {
  DateTime Function()? clock,
}) async {
  final m = modelsOf(repoOf(), agents: source, clock: clock).imports;
  await m.refresh();
  await m.lookForNewer();
  return m;
}

Status statusAt(
  String root, {
  String branch = 'main',
  List<Change> changes = const [],
}) => Status(
  branch: branch,
  head: 'aaaa',
  merging: null,
  root: root,
  changes: changes,
);

AgentRun runLike(Map<String, Object?> other) => AgentRun.fromJson({
  ...(jsonDecode(runsJson) as List).first as Map<String, Object?>,
  ...other,
});

const a = 'robot-1222-aaaaaa', b = 'robot-1222-bbbbbb';

AppModel appOf(
  AgentsSource source, {
  Screen screen = Screen.agents,
  ScSource? repo,
  void Function(String)? onEvent,
}) =>
    h.appOf(repo ?? repoOf(), agents: source, screen: screen, onEvent: onEvent);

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
      expect(ids.all.difference({'folder', 'branch'}), dumped(m));
      handle.dispose();
    });
  }

  testWidgets('without an sc to run, every screen says what to do', (t) async {
    final none = NoScSource(repo: '.');
    final m = AppModel(
      modelsOf(
        none,
        agents: CliAgentsSource(none),
        code: CliCodeSource(none),
        landing: CliLandingSource(none),
        private: CliPrivateSource(none),
      ),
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
    final m = appOf(fake(), screen: Screen.changes);
    await tester.pumpWidget(ScApp.all(app: m));
    await tester.tap(find.bySemanticsIdentifier('screen:agents'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['screen'], 'agents');
    expect(find.text('Runs'), findsOneWidget);
    await tester.tap(find.bySemanticsIdentifier('screen:imports'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['imports'], hasLength(2));
    expect(find.text('Brought in from elsewhere'), findsOneWidget);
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
    // All its files, from the branch itself.
    expect(find.text('src/menu.rs'), findsOneWidget);
    expect(find.text('art/menu.png'), findsOneWidget);
    expect(
      find.textContaining('robot · 3 files changed · 3 days ago'),
      findsOneWidget,
    );
    expect(find.text(a), findsOneWidget);
    expect(find.text('Merge into main'), findsOneWidget);
    expect(find.text('Merges into main without a clash.'), findsOneWidget);

    await tester.tap(find.bySemanticsIdentifier('run:robot-1222-bbbbbb'));
    await tester.pumpAndSettle();
    expect(find.text('it weakens a test'), findsOneWidget);
    expect(find.text('notes/plan.md'), findsOneWidget);
    expect(find.text('and 4 more'), findsOneWidget);
    expect(
      find.textContaining('could run commands that reach this whole computer'),
      findsOneWidget,
    );
    expect(
      find.text('refused: https://bad.example/ (not on your list)'),
      findsOneWidget,
    );
    expect(at('merge'), findsNothing);
    final d = m.dumpState();
    expect(d['selected'], 'robot-1222-bbbbbb');
    expect(
      (d['runs']! as List)[1],
      allOf(
        containsPair('needs_you', true),
        containsPair('left_out', ['notes/plan.md']),
        containsPair('more_left_out', 4),
        containsPair('commands', true),
        containsPair('whole_computer', true),
        containsPair('private', true),
      ),
    );
    expect((d['reached']! as List)[1], containsPair('why', 'not on your list'));
  });

  testWidgets('a run whose branch is gone still names what it changed', (
    tester,
  ) async {
    big(tester);
    final m = appOf(fake(), repo: repoOf()..others = const []);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    await tester.tap(at('run:robot-1222-aaaaaa'));
    await tester.pumpAndSettle();
    expect(find.text('src/menu.rs'), findsOneWidget);
    expect(find.text('and 2 more'), findsOneWidget);
    expect(find.textContaining('no branch named'), findsOneWidget);
    expect(at('merge'), findsNothing);
    expect(m.error, isNull, reason: 'the rest of the screen is fine');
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

  test('what an older choice reached never shows under a newer one', () async {
    final source = SlowSource(fake());
    final m = appOf(source).agents;
    await m.refresh();
    final slow = source.reachedOf[a] = Completer();
    final first = m.select(a);
    expect(m.reached, isNull, reason: 'not read is not "Nothing"');
    await m.select(b);
    expect(m.reached, hasLength(2));
    slow.complete(const []);
    await first;
    expect(m.reached, hasLength(2));

    // The same when a refresh reads it.
    await m.select(a);
    final again = source.reachedOf[a] = Completer();
    final read = m.refresh();
    await pumpEventQueue();
    await m.select(b);
    again.complete(const []);
    await read;
    expect(m.selected, b);
    expect(m.reached, hasLength(2));
  });

  test('a run that ends during a read is read once more', () async {
    final source = SlowSource(fake());
    final m = appOf(source).agents;
    await m.refresh();
    source
      ..run = Completer()
      ..runsValue = [
        runLike({'outcome': 'running'}),
      ];
    m.setTask('x');
    final started = m.start(settle: Duration.zero);
    await pumpEventQueue();
    expect((m.working, m.runs.single.outcome), (1, 'running'));

    source.list = Completer();
    final read = m.refresh();
    await pumpEventQueue();
    expect(m.loading, isTrue);
    source
      ..runsValue = [
        runLike({'outcome': 'done'}),
      ]
      ..run!.complete();
    await pumpEventQueue();
    source.list!.complete();
    await read;
    await started;
    expect((m.working, m.runs.single.outcome), (0, 'done'));
  });

  test('one read at a time; whoever asks meanwhile gets that one', () async {
    final source = SlowSource(fake())..list = Completer();
    final m = appOf(source).agents;
    final both = [m.refresh(), m.refresh()];
    await pumpEventQueue();
    source.list!.complete();
    await Future.wait(both);
    expect(source.reads, 1);
  });

  test('why a start failed stays until it is seen', () async {
    final source = SlowSource(fake())..run = Completer();
    final m = appOf(source);
    await m.refresh();
    m.agents.setTask('Do it');
    final started = m.agents.start(settle: Duration.zero);
    await pumpEventQueue();
    m.agents.setTask('Something else');
    await m.show(Screen.imports);
    source.run!.completeError(const ScError('agent', 2, 'not signed in'));
    await started;
    expect(m.dumpState()['error'], isNull);
    await m.show(Screen.agents);
    // The box holds another task by now, so the reason holds this one.
    expect(
      m.dumpState()['error'],
      'not signed in It comes back after you start the one in the box: Do it',
    );
    expect(m.agents.task, 'Something else');
    await m.agents.refresh();
    expect(m.dumpState()['error'], isNull);
  });

  test('a run that ends after its screen is gone is left alone', () async {
    final source = SlowSource(fake())..run = Completer();
    final m = appOf(source).agents;
    await m.refresh();
    m.setTask('x');
    final started = m.start(settle: Duration.zero);
    await pumpEventQueue();
    m.dispose();
    source.run!.complete();
    await started;
  });

  testWidgets('names cannot hide what they are, or add lines of their own', (
    tester,
  ) async {
    big(tester);
    final source = fake()
      ..runsValue = [
        runLike({
          'task': 'one\ntwo',
          'files': [
            {'path': 'invoice\u202egnp.sh'},
          ],
          'left_out': ['a\u200bb'],
        }),
      ]
      ..reachedValue = const [
        Reached(
          tool: 't',
          target: 'https://a/\u202eb',
          outcome: 'ok',
          why: null,
        ),
      ];
    final names = ['invoice\u202egnp.sh', 'x\nTo take it: sc merge evil'];
    final repo = repoOf()
      ..brings['agent/$a'] = [
        for (final n in names)
          Change(path: n, change: 'added', visibility: 'public'),
      ];
    final m = appOf(source, repo: repo);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pumpAndSettle();
    expect(
      find.textContaining('invoice<U+202E>gnp.sh', findRichText: true),
      findsOneWidget,
    );
    expect(
      find.textContaining(
        'x<U+000A>To take it: sc merge evil',
        findRichText: true,
      ),
      findsOneWidget,
    );
    expect(find.text('a<U+200B>b'), findsOneWidget);
    expect(find.text('https://a/<U+202E>b'), findsOneWidget);
    expect(find.text('one two'), findsOneWidget, reason: 'in the row');
    expect(find.text('one\ntwo'), findsOneWidget, reason: 'in the details');
    final d = (m.dumpState()['runs']! as List).single as Map;
    expect((d['files'] as List).first, 'invoice\u202egnp.sh');
  });

  test('words for showing', () {
    expect(
      oneLine('a\r\nb\u0085c\u2028d\u{e0041}\u{605}'),
      'a b<U+0085>c<U+2028>d<U+E0041><U+0605>',
    );
    expect(paragraphs('a\u202e\r\nb\tc'), 'a<U+202E>\nb  c');
    expect(oneLine('été 中文'), 'été 中文');
    expect(
      when(DateTime(2026, 1, 2, 3, 4).millisecondsSinceEpoch ~/ 1000),
      '2026-01-02 03:04',
    );
  });

  testWidgets('a page that was not there is no visit that went well', (
    tester,
  ) async {
    big(tester);
    final m = appOf(
      fake()
        ..reachedValue = parse(
          '[{"tool":"web_fetch","target":"https://a/","outcome":"ok","status":404},'
          '{"tool":"web_fetch","target":"https://b/","outcome":"ok","status":200}]',
          Reached.fromJson,
        ),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pumpAndSettle();
    expect(find.text('got 404: https://a/'), findsOneWidget);
    expect(find.text('https://b/'), findsOneWidget);
    expect(
      (m.dumpState()['reached']! as List).first,
      containsPair('status', 404),
    );
  });

  testWidgets('files left out are said in words, and in the colour', (
    tester,
  ) async {
    big(tester);
    final m = appOf(
      fake()
        ..runsValue = [
          runLike({
            'left_out': ['.env'],
          }),
          runLike({'id': b}),
        ],
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    Color colour(String text) =>
        tester.widget<Badge>(find.widgetWithText(Badge, text)).color;
    expect(colour('Done, files left out'), Tokens.light.review);
    expect(colour('Done'), Tokens.light.good);
    expect(m.agents.runs.map((r) => r.needsYou), [true, false]);
  });

  testWidgets('a screen reader can press the task box and write', (
    tester,
  ) async {
    big(tester);
    final handle = tester.ensureSemantics();
    final m = appOf(fake());
    await tester.pumpWidget(ScApp.all(app: m));
    final box = find.semantics.byPredicate(
      (n) => !n.isMergedIntoParent && n.getSemanticsData().identifier == 'task',
    );
    final data = box.evaluate().single.getSemanticsData();
    expect(data.label, 'What should the agent do?');
    expect(data.flagsCollection.isTextField, isTrue);
    tester.semantics.tap(box);
    await tester.pumpAndSettle();
    final field = tester.widget<EditableText>(find.byType(EditableText));
    expect(field.focusNode.hasFocus, isTrue);
    handle.dispose();
  });

  testWidgets('thousands of runs and imports build only what is near', (
    tester,
  ) async {
    big(tester, size: const Size(1200, 800));
    final m = appOf(
      fake()
        ..runsValue = [
          for (var i = 0; i < 3000; i++) runLike({'id': 'r$i', 'task': 't$i'}),
        ]
        ..importsValue = [
          for (var i = 0; i < 3000; i++)
            Import(
              record: 'i$i/sc-origin.json',
              url: 'u',
              license: 'MIT',
              files: 1,
              edited: 0,
              missing: 0,
              concern: null,
            ),
        ],
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(
      tester.widgetList(find.byType(Badge)).length,
      inInclusiveRange(5, 60),
    );
    await m.show(Screen.imports);
    await tester.pumpAndSettle();
    expect(
      tester.widgetList(find.byType(Badge)).length,
      inInclusiveRange(5, 60),
    );
  });

  testWidgets('in a narrow window a chosen run covers the list, and Back '
      'returns', (tester) async {
    big(tester, size: const Size(420, 800));
    final m = appOf(fake());
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    await tester.ensureVisible(at('run:$a'));
    await tester.tap(at('run:$a'));
    await tester.pumpAndSettle();
    expect(find.text('Reached outside'), findsOneWidget);
    expect(at('run:$a').hitTestable(), findsNothing);
    await tester.tap(at('back'));
    await tester.pumpAndSettle();
    expect(at('run:$a').hitTestable(), findsOneWidget);
    expect(m.agents.selected, isNull);
  });

  testWidgets('an import whose record cannot be read is said so, not hidden', (
    tester,
  ) async {
    big(tester);
    final m = appOf(
      fake()
        ..importsValue = [
          ...parse(importsJson, Import.fromJson),
          ...parse(
            '[{"record":"bad/sc-origin.json","edited":[],"missing":[],'
            '"concern":null,"error":"not a record","origin":{"url":"","files":{}}}]',
            Import.fromJson,
          ),
        ],
      screen: Screen.imports,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(find.text('Cannot be read'), findsOneWidget);
    expect(find.text('Its record says nothing: not a record'), findsOneWidget);
    expect(find.text('MIT'), findsOneWidget);
    expect(
      (m.dumpState()['imports']! as List).last,
      containsPair('error', 'not a record'),
    );
  });

  testWidgets('a run that works is watched while its screen shows', (
    tester,
  ) async {
    {
      final source = SlowSource(fake())
        ..runsValue = [
          runLike({
            'outcome': 'running',
            'files': <Object?>[],
            'more_files': 0,
          }),
        ];
      final m = appOf(source);
      unawaited(m.show(Screen.agents));
      await tester.pump();
      expect(source.reads, 1);
      await tester.pump(AgentsModel.watchEvery);
      expect(source.reads, 2, reason: 'a look, and nothing is new');
      source.runsValue = [runLike(const {})];
      await tester.pump(AgentsModel.watchEvery);
      expect(m.agents.runs.single.outcome, 'done');
      final after = source.reads;
      await tester.pump(AgentsModel.watchEvery * 5);
      expect(source.reads, after, reason: 'nothing works any more');

      source.runsValue = [
        runLike({'outcome': 'running'}),
      ];
      unawaited(m.refresh());
      await tester.pump();
      unawaited(m.show(Screen.imports));
      await tester.pump();
      final hidden = source.reads;
      await tester.pump(AgentsModel.watchEvery * 5);
      expect(source.reads, hidden, reason: 'nobody looks');
      unawaited(m.show(Screen.agents));
      await tester.pump();
      m.dispose();
      final gone = source.reads;
      await tester.pump(AgentsModel.watchEvery * 5);
      expect(source.reads, gone);
    }
  });

  testWidgets("a run's work is merged from its own screen", (tester) async {
    big(tester);
    final repo = repoOf();
    final m = appOf(fake(), repo: repo);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pumpAndSettle();
    await tester.tap(at('merge'));
    await tester.pumpAndSettle();
    expect(repo.did, ['merge agent/$a']);
    expect(m.agents.notice, startsWith('Merged agent/$a into main.'));
  });

  testWidgets('newer files: look, then update one; what needs you is said', (
    tester,
  ) async {
    big(tester);
    final source = fake()
      ..newerValue = parse('''
[{"record":"lib/x/sc-origin.json","written":["n.rs"],"removed":[],"merged":["a.rs"],
  "conflicts":["b.rs"],"warnings":["licence changed from MIT to GPL-3.0"]},
 {"record":"art/sc-origin.json","written":[],"removed":[],"merged":[],"conflicts":[],
  "warnings":[],"error":"no such repository"}]''', Newer.fromJson);
    final m = appOf(source, screen: Screen.imports);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(at('update:lib/x/sc-origin.json'), findsNothing);
    await tester.tap(at('look'));
    await tester.pumpAndSettle();
    expect(source.updated, isEmpty, reason: 'looking changes nothing');
    expect(
      m.now.notice,
      'Newer files for 1 import. Could not look for 1 import.',
    );
    expect(
      find.text('Could not look for newer files: no such repository'),
      findsOneWidget,
    );
    expect(at('update:art/sc-origin.json'), findsNothing);
    await tester.tap(at('update:lib/x/sc-origin.json'));
    await tester.pumpAndSettle();
    expect(source.updated, ['lib/x/sc-origin.json']);
    expect(m.now.look, isTrue);
    expect(
      m.now.notice,
      'Updated lib/x/. 1 file needs you: your edits and the new ones meet in '
      'b.rs. Worth a look: licence changed from MIT to GPL-3.0.',
    );
    expect(at('update:lib/x/sc-origin.json'), findsNothing);
  });

  testWidgets('all of a long task can be read, in a small window with large '
      'text too', (tester) async {
    big(tester, size: const Size(420, 800));
    tester.platformDispatcher.textScaleFactorTestValue = 1.6;
    addTearDown(tester.platformDispatcher.clearAllTestValues);
    final task = [
      for (var i = 0; i < 40; i++) 'Step $i, in a few words of its own.',
    ].join('\n');
    final m = appOf(
      fake()
        ..runsValue = [
          runLike({'task': task}),
        ],
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pumpAndSettle();
    final whole = tester.widget<Text>(find.text(task));
    expect(whole.maxLines, isNull);
    expect(tester.getSize(find.text(task)).height, greaterThan(800));
    // How it ended and the way back stay above it.
    expect(at('back').hitTestable(), findsOneWidget);
    expect(find.text('Done').hitTestable(), findsOneWidget);
  });

  // Where there is no button to stop at, the keyboard could not scroll.
  for (final narrow in [false, true]) {
    testWidgets('the keyboard scrolls what is only to be read, '
        '${narrow ? 'narrow' : 'wide'}', (tester) async {
      big(tester, size: narrow ? const Size(420, 700) : const Size(1200, 700));
      final m = appOf(
        fake()
          ..runsValue = [
            runLike({
              'outcome': 'no-changes',
              'files': <Object?>[],
              'more_files': 0,
              'summary': 'A line of it.\n' * 90,
            }),
          ]
          ..importsValue = [
            for (var i = 0; i < 40; i++)
              Import(
                record: 'x$i/sc-origin.json',
                url: 'https://files.example/x$i',
                source: 'web',
                license: 'MIT',
                files: 1,
                edited: 0,
                missing: 0,
                concern: null,
              ),
          ],
      );
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await m.agents.select(a);
      await tester.pumpAndSettle();

      Future<void> readDown(String last) async {
        expect(find.text(last).hitTestable(), findsNothing);
        final reading = find.byType(Reading);
        bool stopped() {
          final at = FocusManager.instance.primaryFocus?.context;
          return at?.findAncestorWidgetOfExactType<Reading>() != null;
        }

        for (var i = 0; i < 20 && !stopped(); i++) {
          await tester.sendKeyEvent(LogicalKeyboardKey.tab);
          await tester.pumpAndSettle();
        }
        expect(stopped(), isTrue, reason: 'Tab stops at it');
        await tester.sendKeyEvent(LogicalKeyboardKey.pageDown);
        await tester.pumpAndSettle();
        final scroll = tester.state<ScrollableState>(
          find.descendant(of: reading, matching: find.byType(Scrollable)).first,
        );
        expect(scroll.position.pixels, greaterThan(100));
        await tester.sendKeyEvent(LogicalKeyboardKey.home);
        await tester.pumpAndSettle();
        expect(scroll.position.pixels, 0);
        await tester.sendKeyEvent(LogicalKeyboardKey.end);
        await tester.pumpAndSettle();
        expect(find.text(last).hitTestable(), findsOneWidget);
      }

      await readDown('Reached outside');
      await m.show(Screen.imports);
      await tester.pumpAndSettle();
      await readDown('from https://files.example/x39');
    });
  }

  testWidgets('a run that works does not say what only its end tells', (
    tester,
  ) async {
    big(tester);
    final m = appOf(
      fake()
        ..reachedValue = const []
        ..runsValue = [
          runLike({
            'outcome': 'running',
            'files': <Object?>[],
            'more_files': 0,
            'commands': true,
          }),
        ],
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pump();
    expect(find.textContaining('changed ·'), findsNothing);
    expect(find.textContaining('can run commands'), findsOneWidget);
    expect(find.text('Nothing'), findsNothing);
    expect(find.text('Nothing yet'), findsOneWidget);
    expect(find.text('Press Refresh for the latest.'), findsOneWidget);
    // Its watch ends with it.
    m.dispose();
    await tester.pumpWidget(const SizedBox());
  });

  testWidgets('what a run reached is told apart, one from the next', (
    tester,
  ) async {
    big(tester);
    final m = appOf(fake());
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pumpAndSettle();
    final one = tester.getRect(
      find.text('refused: https://bad.example/ (not on your list)'),
    );
    final other = tester.getRect(find.text('https://docs.example/a'));
    expect(other.top - one.bottom, greaterThanOrEqualTo(6));
  });

  testWidgets('what fits its box is no stop for the keyboard', (tester) async {
    big(tester);
    final m = appOf(fake(), screen: Screen.imports);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    for (var i = 0; i < 12; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pumpAndSettle();
      final at = FocusManager.instance.primaryFocus?.context;
      expect(at?.findAncestorWidgetOfExactType<Reading>(), isNull);
    }
  });

  testWidgets('a screen reader hears the names of the choices and headings', (
    tester,
  ) async {
    big(tester);
    final handle = tester.ensureSemantics();
    final m = appOf(fake());
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(b);
    await tester.pumpAndSettle();
    // Not "check mark robot": that it is chosen is said as such.
    expect(find.text('✓ robot'), findsOneWidget);
    expect(
      tester.getSemantics(at('harness:robot')),
      isSemantics(label: 'robot', isChecked: true),
    );
    for (final s in ['Why', 'Not on the branch', 'Reached outside']) {
      expect(
        tester.getSemantics(find.text(s)),
        isSemantics(label: s, isHeader: true),
      );
    }
    handle.dispose();
  });

  testWidgets('a long address and a long licence are there to read', (
    tester,
  ) async {
    big(tester, size: const Size(420, 800));
    const url =
        'https://github.com/an-organisation-with-a-long-name/'
        'particle-effects-library/tree/8def2f8eb675247ac1c640ef/src/effects';
    const licence = 'MIT AND BSD-3-Clause AND Apache-2.0 AND Zlib';
    final m = appOf(
      fake()
        ..importsValue = const [
          Import(
            record: 'x/sc-origin.json',
            url: url,
            license: licence,
            files: 1,
            edited: 0,
            missing: 0,
            concern: null,
          ),
        ],
      screen: Screen.imports,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    for (final s in ['from $url', 'Licence: $licence']) {
      final p = tester.renderObject<RenderParagraph>(
        find.descendant(of: find.text(s), matching: find.byType(RichText)),
      );
      expect(p.didExceedMaxLines, isFalse, reason: s);
    }
  });

  testWidgets('why a record cannot be read is said once', (tester) async {
    big(tester);
    final m = appOf(
      fake()
        ..importsValue = [
          ...parse(importsJson, Import.fromJson),
          ...parse(
            '[{"record":"bad/sc-origin.json","edited":[],"missing":[],'
            '"concern":null,"error":"not a record","origin":{"url":"","files":{}}}]',
            Import.fromJson,
          ),
        ]
        ..newerValue = parse('''
[{"record":"bad/sc-origin.json","written":[],"removed":[],"merged":[],
  "conflicts":[],"warnings":[],"error":"not a record"}]''', Newer.fromJson),
      screen: Screen.imports,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.imports.lookForNewer();
    await tester.pumpAndSettle();
    expect(find.textContaining('not a record'), findsOneWidget);
  });

  test('no other repository is opened while a start may still fail', () async {
    final source = SlowSource(fake())..run = Completer();
    final m = AppModel(
      modelsOf(repoOf(), agents: source),
      screen: Screen.agents,
      folders: FoldersModel(const RealDisk(), Recent(null), make: (_) async {}),
    );
    await m.refresh();
    m.agents.setTask('x');
    final started = m.agents.start(settle: const Duration(milliseconds: 20));
    expect(m.canChoose, isFalse);
    m.agents.setTask('y');
    expect(m.agents.ready, isFalse, reason: 'one start at a time');
    await Future<void>.delayed(const Duration(milliseconds: 60));
    expect(m.canChoose, isTrue);
    expect(m.agents.ready, isTrue);
    source.run!.complete();
    await started;
  });

  group('a task that fails when another repository is open', () {
    late SlowSource source;
    late AppModel m;
    late Future<void> started;

    /// Starts "Do it" in one, and goes to two.
    Future<void> leave() async {
      source = SlowSource(fake())..run = Completer();
      m = AppModel(
        modelsOf(
          FakeScSource(statusValue: statusAt('/games/one')),
          agents: source,
        ),
        screen: Screen.agents,
        open: (folder) => modelsOf(
          FakeScSource(statusValue: statusAt(folder)),
          agents: fake(),
        ),
      );
      await m.refresh();
      m.agents.setTask('Do it');
      started = m.agents.start(settle: Duration.zero);
      await pumpEventQueue();
    }

    Future<void> fail() {
      source.run!.completeError(const ScError('agent', 2, 'not signed in'));
      return started;
    }

    test('waits in its own, with the reason', () async {
      await leave();
      await m.goTo('/games/two');
      m.agents.setTask('Of two');
      await fail();
      expect((m.agents.task, m.error), ('Of two', null));
      await m.show(Screen.changes);
      await m.goTo('/games/one');
      expect((m.agents.task, m.error), ('Do it', null));
      await m.show(Screen.agents);
      expect(m.error, 'not signed in');
    });

    test('never takes the place of another one typed there', () async {
      await leave();
      m.agents.setTask('Then this');
      await m.goTo('/games/two');
      await fail();
      // The reason waits too when nobody was there to see it.
      await m.show(Screen.changes);
      await m.goTo('/games/one');
      await m.goTo('/games/two');
      await m.goTo('/games/one');
      await m.show(Screen.agents);
      expect(m.agents.task, 'Then this');
      expect(
        m.error,
        'not signed in It comes back after you start the one in the box: Do it',
      );
    });

    test('is given back at once when its own is showing again', () async {
      await leave();
      await m.goTo('/games/two');
      await m.goTo('/games/one');
      expect((m.agents.task, m.error), ('', null));
      await fail();
      await pumpEventQueue();
      expect((m.agents.task, m.error), ('Do it', 'not signed in'));
    });
  });

  test('of two tasks that could not start neither is lost', () {
    const why = ScError('agent', 2, 'no');
    var d = givenBack(
      (task: 'typed', waiting: const [], why: null),
      'one',
      why,
    );
    d = givenBack(d, 'two', why);
    expect(d.task, 'typed');
    expect(d.waiting, ['one', 'two']);
    expect(d.why!.message, allOf(contains('box: one'), contains('two')));
  });

  test(
    'a task given back while another is typed comes once there is room',
    () async {
      final source = SlowSource(fake())..run = Completer();
      final m = appOf(source);
      await m.refresh();
      m.agents.setTask('first');
      final started = m.agents.start(settle: Duration.zero);
      m.agents.setTask('second');
      source.run!.completeError(const ScError('agent', 2, 'not signed in'));
      await started;
      await m.refresh();
      expect((m.agents.task, m.error), ('second', null));
      expect(m.dumpState()['waiting'], ['first']);
      source.run = null;
      await m.agents.start(settle: Duration.zero);
      expect(source.started.last.$1, 'second');
      expect(m.agents.task, 'first');
      expect(m.dumpState()['waiting'], isEmpty);
    },
  );

  test('tasks that wait stay with their repository, and in order', () async {
    final m = AppModel(
      modelsOf(FakeScSource(statusValue: statusAt('/games/one'))),
      open: (folder) => modelsOf(FakeScSource(statusValue: statusAt(folder))),
    );
    await m.refresh();
    const why = ScError('agent', 2, 'no');
    m.agents.setTask('typed');
    await m.agents.giveBack('one', why);
    await m.agents.giveBack('two', why);
    await m.goTo('/games/two');
    expect(m.agents.waiting, isEmpty);
    await m.goTo('/games/one');
    expect(m.agents.waiting, ['one', 'two']);
    m.agents.setTask(' ');
    await m.agents.refresh();
    expect((m.agents.task, m.agents.waiting.single), ('one', 'two'));
    m.agents.setTask('');
    await m.agents.giveBack('three', why);
    expect((m.agents.task, m.agents.waiting.single), ('three', 'two'));
  });

  test('a task given back during a read is in the box at once', () async {
    final source = SlowSource(fake());
    final m = appOf(source).agents;
    await m.refresh();
    source.list = Completer();
    final read = m.refresh();
    await pumpEventQueue();
    var told = 0;
    m.addListener(() => told++);
    final back = m.giveBack('first', const ScError('agent', 2, 'no'));
    expect((m.task, told), ('first', 1));
    source.list!.complete();
    await Future.wait([read, back]);
  });

  test('a run from an older sc could run commands, for all we know', () {
    expect(runLike({'commands': null}).commands, isTrue);
    expect(runLike({'commands': false}).commands, isFalse);
  });

  test('a box with only a blank in it is empty', () {
    const why = ScError('agent', 2, 'no');
    final d = givenBack(
      (task: ' \n', waiting: const [], why: null),
      'one',
      why,
    );
    expect((d.task, d.why!.message), ('one', 'no'));
  });

  test('Agents is not showing under the folders', () async {
    final m = AppModel(
      modelsOf(repoOf(), agents: fake()),
      screen: Screen.agents,
      open: (_) => modelsOf(repoOf()),
      folders: FoldersModel(
        const RealDisk(),
        Recent(null),
        make: (_) async {},
        clock: slowly(),
      ),
    );
    await m.refresh();
    expect(m.agents.showing, isTrue);
    await m.chooseFolder();
    expect(m.agents.showing, isFalse);
    m.keepFolder();
    expect(m.agents.showing, isTrue);
  });

  testWidgets('typing never takes the place of a task that just came back', (
    tester,
  ) async {
    big(tester);
    final source = SlowSource(fake());
    final m = appOf(source);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    m.agents.setTask('typed');
    await m.agents.giveBack('first', const ScError('agent', 2, 'no'));
    await tester.pumpAndSettle();
    expect(
      find.text('1 task that did not start waits for the box'),
      findsOneWidget,
    );
    m.agents.setTask('');
    source
      ..reachedOf[a] = Completer()
      ..list = Completer();
    final read = m.refresh();
    await tester.pump();
    source.list!.complete();
    await tester.pump();
    await tester.pump();
    final box = tester.widget<EditableText>(find.byType(EditableText));
    expect(box.controller.text, 'first', reason: 'while the rest is read');
    source.reachedOf[a]!.complete(const []);
    await read;
    await tester.pumpAndSettle();
  });

  test('a second click on a run, or on Back, merges nothing', () async {
    final repo = repoOf();
    final m = modelsOf(repo, agents: fake(), clock: fixedClock).agents;
    await m.refresh();
    await m.select(a);
    expect(m.canMerge, isTrue);
    await m.merge();
    expect(repo.did, isEmpty);
    // Back is in the place of nothing that acts either.
    var now = fixedClock();
    final late = modelsOf(repo, agents: fake(), clock: () => now).agents;
    await late.refresh();
    await late.select(a);
    await late.showFile('src/menu.rs');
    now = now.add(const Duration(seconds: 1));
    expect(late.tooSoon('x'), isFalse);
    late.back();
    expect(late.tooSoon('x'), isTrue);
  });

  test('that one run could not be read is not said of the next', () async {
    final source = SlowSource(fake())..unread = true;
    final m = appOf(source);
    await m.refresh();
    await m.agents.select(a);
    expect(m.agents.unreached, isTrue);
    source.unread = false;
    source.reachedOf[b] = Completer();
    final next = m.agents.select(b);
    await pumpEventQueue();
    expect(m.agents.unreached, isFalse, reason: 'it is still read');
    source.reachedOf[b]!.complete(const []);
    await next;
    source.unread = true;
    await m.refresh();
    expect(m.agents.unreached, isTrue);
    source.runsValue = const [];
    await m.refresh();
    expect(m.agents.unreached, isFalse, reason: 'no run is open');
  });

  test('why a start failed outlasts another thing that goes wrong', () async {
    final source = SlowSource(fake())..run = Completer();
    final m = appOf(source);
    await m.refresh();
    await m.agents.select(a);
    m.agents.setTask('x');
    final started = m.agents.start(settle: Duration.zero);
    source.unread = true;
    source.run!.completeError(const ScError('agent', 2, 'not signed in'));
    await started;
    expect(m.error, 'not signed in');
  });

  test('the rail follows when only a merge began', () async {
    final repo = repoOf();
    final m = appOf(fake(), repo: repo);
    await m.refresh();
    repo.statusValue = const Status(
      branch: 'main',
      head: 'aaaa',
      merging: 'jump',
      root: '/games/one',
      changes: [],
    );
    await m.agents.refresh();
    await pumpEventQueue();
    expect(m.changes.status!.merging, 'jump');
  });

  test('a task waits in its repository until that is opened again', () async {
    final m = AppModel(
      modelsOf(FakeScSource(statusValue: statusAt('/games/one'))),
      open: (folder) => modelsOf(FakeScSource(statusValue: statusAt(folder))),
    );
    await m.refresh();
    m.agents.setTask('half a task');
    await m.goTo('/games/two');
    expect(m.agents.task, isEmpty);
    await m.goTo('/games/one');
    expect(m.agents.task, 'half a task');
  });

  testWidgets('Ctrl+Enter starts none while another is starting', (
    tester,
  ) async {
    big(tester);
    final source = SlowSource(fake())..run = Completer();
    final m = appOf(source);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    Future<void> submit(String text) async {
      await tester.enterText(find.byType(EditableText), text);
      await tester.pump();
      await tester.sendKeyDownEvent(LogicalKeyboardKey.control);
      await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.control);
      await tester.pump();
    }

    await submit('one');
    await submit('two');
    expect(source.started, [('one', 'robot')]);
    expect(m.agents.task, 'two', reason: 'it stays in the box');
    await tester.pump(const Duration(seconds: 2));
    source.run!.complete();
    await tester.pumpAndSettle();
  });

  test('no run starts while everything is read again', () async {
    final source = SlowSource(fake());
    final m = appOf(source).agents;
    await m.refresh();
    m.setTask('x');
    source.list = Completer();
    final read = m.refresh();
    await pumpEventQueue();
    await m.start(settle: Duration.zero);
    expect(source.started, isEmpty);
    expect(m.task, 'x');
    source.list!.complete();
    await read;
  });

  testWidgets('a run that sc lists late still comes', (tester) async {
    final source = SlowSource(fake())
      ..runsValue = const []
      ..run = Completer();
    final m = appOf(source);
    await m.refresh();
    m.agents.setTask('x');
    unawaited(m.agents.start());
    await tester.pump(const Duration(seconds: 2));
    expect(m.agents.runs, isEmpty);
    source.runsValue = [
      runLike({'outcome': 'running'}),
    ];
    await tester.pump(AgentsModel.watchEvery);
    await tester.pump();
    expect(m.agents.runs, hasLength(1));
    source
      ..runsValue = [runLike(const {})]
      ..run!.complete();
    await tester.pump();
    expect(m.agents.working, 0);
    final after = source.reads;
    await tester.pump(AgentsModel.watchEvery * 3);
    expect(source.reads, after, reason: 'nothing works any more');
  });

  testWidgets('the work of the open run comes when its watch sees the end', (
    tester,
  ) async {
    final source = SlowSource(fake())
      ..runsValue = [
        runLike({'outcome': 'running', 'files': <Object?>[], 'more_files': 0}),
      ];
    final m = appOf(source);
    await m.refresh();
    await m.agents.select(a);
    expect(m.agents.files, isNull);
    source.runsValue = [runLike(const {})];
    await tester.pump(AgentsModel.watchEvery);
    await tester.pump();
    expect(m.agents.files, hasLength(2));
    expect(m.agents.canMerge, isTrue);
  });

  testWidgets('the rail follows when the watch finds another branch', (
    tester,
  ) async {
    final source = SlowSource(fake())
      ..runsValue = [
        runLike({'outcome': 'running'}),
      ];
    final repo = repoOf();
    final m = appOf(source, repo: repo);
    await m.refresh();
    expect(m.changes.status!.branch, 'main');
    repo.statusValue = statusAt('/games/one', branch: 'other');
    source.runsValue = [runLike(const {})];
    await tester.pump(AgentsModel.watchEvery);
    await tester.pump();
    expect(m.agents.current, 'other');
    expect(m.changes.status!.branch, 'other');
    expect(m.dumpState()['branch'], 'other');
  });

  test('the first read of Agents knows the repository too', () async {
    final m = appOf(fake(), repo: SlowLog(statusAt('/games/one')));
    await m.refresh();
    expect(m.dumpState()['folder'], '/games/one');
  });

  testWidgets('how its work fared stands beside it, and what to look at', (
    tester,
  ) async {
    big(tester);
    final m = appOf(
      fake()
        ..runsValue = [
          runLike({
            'sent_back': 2,
            'notes': ['the agent changed how this project\u202e is tested'],
            'checks': [
              {
                'name': 'bu\u202eild',
                'passed': true,
                'seconds': 1.25,
                'job': 'x',
              },
              {'name': 'test', 'passed': false, 'seconds': 3, 'job': 'y'},
            ],
          }),
          runLike({
            'id': 'plain',
            'merged': true,
            'no_commands': 'no sandbox',
            'files': <Object?>[],
          }),
          runLike({
            'id': 'said',
            'notes': ['it was not built (no sandbox): look'],
            'no_commands': 'no sandbox',
          }),
        ],
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await tester.pumpAndSettle();
    expect(find.textContaining('ild passed in 1.3 s'), findsOneWidget);
    expect(find.textContaining('\u202e'), findsNothing);
    final failed = tester.widget<Text>(find.text('test failed in 3.0 s'));
    expect(failed.style!.color, Tokens.light.error);
    expect(find.textContaining('sent back 2 times'), findsOneWidget);
    expect(find.text('Look at this first'), findsOneWidget);
    expect(find.textContaining('the agent changed how'), findsOneWidget);
    expect(find.text('Done, look first'), findsNWidgets(3));
    expect((m.dumpState()['runs']! as List).first, {
      ...(m.dumpState()['runs']! as List).first as Map,
      'needs_you': true,
      'checks': {'bu\u202eild': true, 'test': false},
      'sent_back': 2,
      'merged': false,
    });
    await m.agents.select('plain');
    await tester.pumpAndSettle();
    for (final none in ['Checked', 'Look at this first']) {
      expect(find.text(none), findsNothing);
    }
    expect(find.textContaining('sent back'), findsNothing);
    expect(find.textContaining(' · merged'), findsOneWidget);
    expect(find.text('no sandbox'), findsOneWidget);
    expect((m.dumpState()['runs']! as List).last, {
      ...(m.dumpState()['runs']! as List).last as Map,
      'no_commands': 'no sandbox',
    });
    await m.agents.select('said');
    await tester.pumpAndSettle();
    expect(find.textContaining('no sandbox'), findsOneWidget);
  });

  group('stopping a run', () {
    final works = runLike({
      'outcome': 'running',
      'files': <Object?>[],
      'more_files': 0,
    });

    test('says what became of its work, and no more', () async {
      const none = {'files': <Object?>[], 'more_files': 0};
      for (final (then, says) in [
        (
          {'outcome': 'stopped', 'why': 'someone stopped it'},
          'What it did so far is on its branch.',
        ),
        ({'outcome': 'stopped', 'why': null}, 'may not be all it did'),
        (
          {
            'outcome': 'stopped',
            'why': 'someone stopped it',
            'notes': ['the agent changed how this project is tested'],
          },
          'The run says what to look at first.',
        ),
        (
          {...none, 'outcome': 'stopped', 'why': 'someone stopped it'},
          'It had changed nothing.',
        ),
        ({...none, 'outcome': 'stopped', 'why': null}, 'could not say'),
        (
          {
            'outcome': 'stopped',
            'left_out': ['key.pem'],
          },
          'Not all it did is on its branch',
        ),
        ({...none, 'outcome': 'refused'}, 'It ended: Refused.'),
        ({'outcome': 'done'}, 'It ended: Done.'),
        ({...none, 'outcome': 'running'}, 'It is being stopped.'),
      ]) {
        final m = appOf(StopSource(fake()..runsValue = [works], runLike(then)));
        await m.agents.refresh();
        await m.agents.select(a);
        await m.agents.stop();
        expect(m.agents.notice, contains(says), reason: '$then');
        expect(
          m.agents.look,
          !says.contains('nothing') &&
              !says.contains('so far') &&
              !says.contains('being'),
          reason: '$then',
        );
        m.dispose();
      }
    });

    testWidgets('its button waits while something else is done', (t) async {
      big(t);
      final handle = t.ensureSemantics();
      final source = SlowSource(fake()..runsValue = [works]);
      final m = appOf(source);
      await t.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await m.agents.select(a);
      await t.pumpAndSettle();
      expect(onScreen(t).tappable, contains('stop-run'));
      expect(dumped(m), containsAll(onScreen(t).tappable));
      source.list = Completer();
      final reading = m.agents.refresh();
      await t.pump();
      expect(m.agents.held, isTrue);
      expect(t.widget<Btn>(find.widgetWithText(Btn, 'Stop')).onPressed, isNull);
      final stop = m.agents.controls().firstWhere((c) => c.id == 'stop-run');
      expect(stop.enabled, isFalse);
      await m.agents.stop();
      source.list!.complete();
      await reading;
      expect(source.stopped, isEmpty);
      handle.dispose();
      m.dispose();
      await t.pumpWidget(const SizedBox());
    });

    test('Merge that comes late takes no click meant for it', () async {
      var now = fixedClock();
      final source = fake()..runsValue = [works];
      final repo = SlowForecast(repoOf());
      final m = modelsOf(repo, agents: source, clock: () => now).agents;
      await m.refresh();
      await m.select(a);
      now = now.add(const Duration(seconds: 9));
      source.runsValue = [runLike(const {})];
      repo.gate = Completer();
      final reading = m.refresh();
      await Future<void>.delayed(Duration.zero);
      now = now.add(const Duration(seconds: 2));
      expect(m.canMerge, isFalse);
      repo.gate!.complete();
      await reading;
      expect(m.canMerge, isTrue);
      await m.merge();
      expect(repo.did, isEmpty);
      expect(m.tooSoon('switch'), isFalse, reason: 'nothing else moved');
      now = now.add(const Duration(seconds: 1));
      await m.merge();
      expect(repo.did, ['merge agent/robot-1222-aaaaaa']);
    });

    testWidgets('ends it, once and only from its own view', (tester) async {
      big(tester);
      final source = StopSource(
        fake()
          ..runsValue = [
            works,
            runLike({'id': 'ended'}),
          ],
        runLike({'outcome': 'stopped'}),
      );
      final m = appOf(source);
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await tester.pumpAndSettle();
      expect(at('stop-run'), findsNothing);
      await m.agents.select('ended');
      await tester.pumpAndSettle();
      expect(at('stop-run'), findsNothing);
      await m.agents.stop();
      await m.agents.select(a);
      await tester.pumpAndSettle();
      expect(source.stopped, isEmpty);
      await tester.tap(at('stop-run'));
      await tester.pumpAndSettle();
      expect(source.stopped, [a]);
      expect(m.agents.notice, startsWith('Stopped.'));
      m.dispose();
      await tester.pumpWidget(const SizedBox());
    });

    test('of another computer is not offered', () async {
      final source = fake()
        ..runsValue = [
          runLike({'outcome': 'running', 'open': true}),
        ];
      final m = appOf(source).agents;
      await m.refresh();
      await m.select(a);
      expect(m.controls().where((c) => c.id == 'stop-run'), isEmpty);
      await m.stop();
      expect(source.stopped, isEmpty);
    });

    test('is nobody\'s second click, and nor is Merge in its place', () async {
      final source = fake()..runsValue = [works];
      final repo = repoOf();
      var now = fixedClock();
      final m = modelsOf(repo, agents: source, clock: () => now).agents;
      await m.refresh();
      await m.select(a);
      await m.stop();
      expect(source.stopped, isEmpty, reason: 'the click that opened it');
      now = now.add(const Duration(seconds: 1));
      source.runsValue = [runLike(const {})];
      await m.refresh();
      expect(m.canMerge, isTrue);
      await m.merge();
      expect(repo.did, isEmpty);
    });

    test('that fails says why', () async {
      final source = fake()..runsValue = [works];
      final m = appOf(source).agents;
      await m.refresh();
      await m.select(a);
      source.error = const ScError('agent', 2, 'it ended by itself');
      await m.stop();
      expect((m.error, m.notice), ('it ended by itself', null));
    });
  });

  test('the usual agent program is chosen, and yours stays', () async {
    final source = fake()
      ..harnessesValue = const [
        Harness('claude', installed: false, usual: true),
        Harness('robot', installed: true),
        Harness('other', installed: true),
      ];
    final m = appOf(source).agents;
    await m.refresh();
    expect(m.harness, 'robot', reason: 'the usual one is not here');
    m.choose('other');
    source.harnessesValue = const [
      Harness('robot', installed: true, usual: true),
      Harness('other', installed: true),
    ];
    await m.refresh();
    expect(m.harness, 'other');
    final fresh = appOf(
      fake()
        ..harnessesValue = const [
          Harness('robot', installed: true),
          Harness('other', installed: true, usual: true),
        ],
    ).agents;
    await fresh.refresh();
    expect(fresh.harness, 'other');
  });

  testWidgets('what a merged run brought is still there to read', (
    tester,
  ) async {
    big(tester);
    final repo = repoOf();
    final m = appOf(fake(), repo: repo);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    await m.agents.merge();
    await tester.pumpAndSettle();
    expect(m.agents.mergeWords, startsWith('All of it is already in'));
    expect(m.agents.files, hasLength(2));
    final work = m.dumpState()['work']! as Map;
    expect(work['from'], '8def2f8eb675247ac1c640ef', reason: 'its start');
    expect(at('merge'), findsNothing);
  });

  test('Merge waits a moment when another merge just ended', () async {
    var now = fixedClock();
    Status on(String? merging) => Status(
      branch: 'main',
      head: 'aaaa',
      merging: merging,
      changes: const [],
    );
    final repo = repoOf()..statusValue = on('jump');
    final m = modelsOf(repo, agents: fake(), clock: () => now).agents;
    await m.refresh();
    await m.select(a);
    now = now.add(const Duration(seconds: 9));
    repo.statusValue = on(null);
    await m.refresh();
    expect(m.canMerge, isTrue);
    await m.merge();
    expect(repo.did, isEmpty);
    now = now.add(const Duration(seconds: 1));
    await m.merge();
    expect(repo.did, ['merge agent/robot-1222-aaaaaa']);
  });

  test(
    'files that another branch lacks are not those of a merged run',
    () async {
      final repo = repoOf();
      Forecast to(String base, String outcome) => Forecast(
        branch: 'agent/robot-1222-aaaaaa',
        tip: 'bbbb',
        base: base,
        outcome: outcome,
      );
      String from(AgentsModel m) =>
          (m.dumpState()['work']! as Map)['from'] as String;
      repo.others = [to('older', 'would-merge')];
      final m = modelsOf(repo, agents: fake()).agents;
      await m.refresh();
      await m.select(a);
      expect(from(m), 'older', reason: 'what a merge into this one brings');
      repo.others = [to('bbbb', 'up-to-date')];
      await m.refresh();
      expect(from(m), '8def2f8eb675247ac1c640ef', reason: 'its own start');
      // Nor is the start of one that of the next.
      final source = fake();
      source.runsValue = [
        ...source.runsValue,
        runLike({'id': 'next', 'base': 'itsown'}),
      ];
      final two = modelsOf(repo, agents: source).agents;
      await two.refresh();
      await two.select(a);
      await two.select('next');
      expect(from(two), 'itsown');
    },
  );

  testWidgets('a merge that clashes leads from Agents to Changes', (
    tester,
  ) async {
    final repo = repoOf();
    final m = appOf(
      fake()
        ..runsValue = [
          runLike({'branch': 'jump'}),
        ],
      repo: repo,
    );
    await m.refresh();
    await m.agents.select(a);
    await m.agents.merge();
    await tester.pump();
    expect(repo.did, ['merge jump']);
    expect(m.screen, Screen.changes);
    expect(m.changes.status!.merging, 'jump');
  });

  testWidgets('why a run ended is set apart, and said once', (tester) async {
    big(tester);
    final m = appOf(
      fake()
        ..runsValue = [
          runLike({'why': 'Press Merge now.', 'summary': 'Added it.'}),
          runLike({
            'id': 'same',
            'why': 'Out of it.\n',
            'summary': 'Out of it.',
          }),
          runLike({'id': 'empty', 'why': ' '}),
        ],
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    Finder apart(String text) => find.ancestor(
      of: find.text(text),
      matching: find.byWidgetPredicate(
        (w) =>
            w is Container &&
            w.decoration is BoxDecoration &&
            (w.decoration! as BoxDecoration).border ==
                Border(left: BorderSide(color: Tokens.light.line, width: 3)),
      ),
    );
    await m.agents.select(a);
    await tester.pumpAndSettle();
    expect(apart('Press Merge now.'), findsOneWidget);
    expect(apart('Added it.'), findsOneWidget);
    await m.agents.select('same');
    await tester.pumpAndSettle();
    expect(find.text('Why'), findsNothing);
    expect(find.text('Out of it.'), findsOneWidget);
    await m.agents.select('empty');
    await tester.pumpAndSettle();
    expect(find.text('Why'), findsNothing);
  });

  testWidgets('what a run reached cannot be read: it says so until it can', (
    tester,
  ) async {
    big(tester);
    final source = SlowSource(fake());
    final m = appOf(source);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    source.unread = true;
    await m.agents.select(a);
    await tester.pumpAndSettle();
    expect(m.error, 'no such file');
    await tester.tap(at('file:src/menu.rs'));
    await tester.pumpAndSettle();
    await tester.tap(at('back'));
    await tester.pumpAndSettle();
    expect(find.text('Could not be read.'), findsOneWidget);
    expect(find.text('Reading…'), findsNothing);
    expect(m.dumpState()['unreached'], isTrue);
    source.unread = false;
    await m.refresh();
    await tester.pumpAndSettle();
    expect(find.textContaining('Could not be read.'), findsNothing);
    expect(find.text('https://docs.example/a'), findsOneWidget);
    expect((m.error, m.dumpState()['unreached']), (null, false));
  });

  testWidgets('its work is read all the same', (tester) async {
    big(tester);
    final source = SlowSource(fake());
    final repo = repoOf();
    final m = appOf(source, repo: repo);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.agents.select(a);
    source.unread = true;
    repo.brings['agent/$a'] = const [];
    await m.refresh();
    await tester.pumpAndSettle();
    expect(m.agents.files, isEmpty, reason: 'read again');
    expect(m.error, 'no such file');
    expect(
      find.text('Could not be read. This is from before:'),
      findsOneWidget,
    );
    expect(find.text('https://docs.example/a'), findsOneWidget);
  });

  group('an update', () {
    test('of something else than was shown is not done', () async {
      for (final now in [
        newerOf(lib, commit: 'c3'),
        newerOf(lib, changes: 3),
        newerOf(lib, conflicts: ['a.rs']),
        newerOf(lib, warnings: ['its licence changed from MIT to none']),
      ]) {
        final source = fake()
          ..importsValue = [importOf(lib), importOf(art)]
          ..newerValue = [newerOf(lib), newerOf(art)];
        final m = await looked(source, clock: fixedClock);
        source.newerValue = [now, newerOf(art, commit: 'c9')];
        await m.update(m.imports!.first);
        expect(source.updated, isEmpty);
        expect(m.error, contains('changed since you looked'));
        expect(m.newer![lib], same(now), reason: 'the new facts show');
        expect(m.newer![art]!.commit, 'c2', reason: 'nobody asked about it');
        // The button means something else: a second click is not for that.
        expect(m.tooSoon('x'), isTrue);
      }
    });

    test('goes on after a second look', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [newerOf(lib)];
      final m = await looked(source);
      source.newerValue = [newerOf(lib, commit: 'c3')];
      await m.update(m.imports!.single);
      await m.update(m.imports!.single);
      expect(source.updated, [lib]);
      expect(m.error, isNull);
      expect(m.notice, startsWith('Updated lib/x/. See what changed'));
      expect(m.look, isFalse);
    });

    test('of what is not newer any more is not done', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [newerOf(lib)];
      final m = await looked(source);
      source
        ..importsValue = [importOf(lib, commit: 'c2')]
        ..newerValue = [newerOf(lib, changes: 0)];
      await m.update(m.imports!.single);
      expect(source.updated, isEmpty);
      expect(m.error, startsWith('There is nothing newer for lib/x/ any more'));
      expect(m.canUpdate(m.imports!.single), isFalse);
    });

    test('says why when it cannot look again', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [newerOf(lib)];
      final m = await looked(source);
      source.newerValue = const [Newer(record: lib, error: 'no network')];
      await m.update(m.imports!.single);
      expect(source.updated, isEmpty);
      expect(m.error, 'Nothing was updated: no network');
      expect(m.canUpdate(m.imports!.single), isFalse);
    });

    test('of a licence that changed again since is not done', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [
          newerOf(lib, changes: 0, warnings: ['MIT to GPL']),
        ];
      final m = await looked(source);
      source.newerValue = [
        newerOf(lib, changes: 0, warnings: ['MIT to none']),
      ];
      await m.update(m.imports!.single);
      expect(source.updated, isEmpty);
      expect(m.error, contains('changed since you looked'));
    });

    test('that changed no file does not say Updated', () async {
      final m = await looked(
        OtherGot(
          newerOf(lib, changes: 0),
          importsValue: [importOf(lib)],
          newerValue: [newerOf(lib)],
        ),
      );
      await m.update(m.imports!.single);
      expect(
        m.notice,
        'No file changed in lib/x/, only the record of where it came from. '
        'See what changed on the Changes screen, then commit it.',
      );
    });

    test('that came to another commit than was shown says so', () async {
      final m = await looked(
        OtherGot(
          newerOf(lib, commit: 'cccccccccccc3333'),
          importsValue: [importOf(lib)],
          newerValue: [newerOf(lib)],
        ),
      );
      await m.update(m.imports!.single);
      expect(
        m.notice,
        contains('It is now at cccccccccccc, another commit than the one'),
      );
      expect(m.look, isTrue);
    });

    test('is nobody\'s second click', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [newerOf(lib)];
      final m = await looked(source, clock: fixedClock);
      m.moved();
      await m.update(m.imports!.single);
      expect(source.updated, isEmpty);
    });

    test('puts another button in its place, which then waits', () async {
      final source = fake()
        ..importsValue = [importOf(lib), importOf(art)]
        ..newerValue = [newerOf(lib), newerOf(art)];
      final m = await looked(source, clock: fixedClock);
      await m.update(m.imports!.first);
      expect(m.tooSoon('x'), isTrue);
      await m.update(m.imports!.last);
      expect(source.updated, [lib]);
    });

    test('is seen on Changes', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [newerOf(lib)];
      final repo = repoOf();
      final m = appOf(source, repo: repo, screen: Screen.imports);
      await m.refresh();
      await m.imports.lookForNewer();
      repo.statusValue = statusAt(
        '/games/one',
        changes: const [
          Change(path: 'lib/x/n.rs', change: 'added', visibility: 'public'),
        ],
      );
      await m.imports.update(m.imports.imports!.single);
      await pumpEventQueue();
      expect(m.changes.changes, hasLength(1));
    });

    testWidgets('cannot be pressed while something else is done', (
      tester,
    ) async {
      big(tester);
      final source = SlowSource(fake()..importsValue = [importOf(lib)])
        ..newerValue = [newerOf(lib)];
      final m = appOf(source, screen: Screen.imports);
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await m.imports.lookForNewer();
      await tester.pumpAndSettle();
      Btn button() => tester.widget<Btn>(find.widgetWithText(Btn, 'Update'));
      expect(button().onPressed, isNotNull);
      source.look = Completer();
      final again = m.imports.lookForNewer();
      await tester.pump();
      expect(button().onPressed, isNull);
      source.look!.complete();
      await again;
      await tester.pumpAndSettle();
      expect(button().onPressed, isNotNull);
    });

    testWidgets('says before it is pressed what needs a look', (tester) async {
      big(tester);
      final m = appOf(
        fake()
          ..importsValue = [importOf(lib)]
          ..newerValue = [
            newerOf(
              lib,
              conflicts: ['lib/x/a.rs', 'lib/x/b.rs'],
              warnings: ['its licence changed from MIT to GPL-3.0'],
            ),
          ],
        screen: Screen.imports,
      );
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await m.imports.lookForNewer();
      await tester.pumpAndSettle();
      expect(at('update:$lib'), findsOneWidget);
      expect(
        find.text(
          '2 files need you: your edits and the new ones meet in '
          'lib/x/a.rs, lib/x/b.rs.',
        ),
        findsOneWidget,
      );
      expect(
        find.text('Worth a look: its licence changed from MIT to GPL-3.0.'),
        findsOneWidget,
      );
      expect(
        (m.dumpState()['imports']! as List).single,
        allOf(
          containsPair('newer_conflicts', ['lib/x/a.rs', 'lib/x/b.rs']),
          containsPair('newer_warnings', [
            'its licence changed from MIT to GPL-3.0',
          ]),
        ),
      );
    });

    testWidgets('of the licence alone is told, and offered for its record', (
      tester,
    ) async {
      big(tester);
      const gpl = 'its licence changed from MIT to\nGPL-3.0';
      final source = fake()
        ..importsValue = [importOf(lib), importOf(art)]
        ..newerValue = [
          newerOf(lib, changes: 0, warnings: [gpl]),
          // At the same commit there is nothing to bring in.
          newerOf(art, commit: 'c1', changes: 0, warnings: ['not a branch']),
        ];
      final m = appOf(source, screen: Screen.imports);
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await m.imports.lookForNewer();
      await tester.pumpAndSettle();
      expect(
        m.imports.notice,
        'No newer files. 2 imports have something worth a look.',
      );
      expect(m.imports.look, isTrue);
      expect(
        find.text('Worth a look: its licence changed from MIT to GPL-3.0.'),
        findsOneWidget,
        reason: 'on one line, so that it cannot add lines of its own',
      );
      expect(find.text('Worth a look: not a branch.'), findsOneWidget);
      expect(
        find.text('No newer files: only its record changes.'),
        findsOneWidget,
      );
      expect(at('update:$art'), findsNothing);
      await tester.tap(at('update:$lib'));
      await tester.pumpAndSettle();
      expect(source.updated, [lib]);
      expect(
        m.imports.notice,
        startsWith('No file changed in lib/x/, only the record'),
      );
    });

    test(
      'is not offered for an import that is gone or another by now',
      () async {
        final source = fake()
          ..importsValue = [
            importOf(lib),
            importOf(art),
            importOf('sc-origin.json'),
          ]
          ..newerValue = [
            newerOf(lib),
            newerOf(art),
            newerOf('sc-origin.json'),
          ];
        final m = await looked(source);
        expect(m.newer, hasLength(3));
        source.importsValue = [importOf(lib, commit: 'c2'), importOf(art)];
        await m.refresh();
        expect(m.newer!.keys, [art]);
      },
    );

    test('counts from what the import is at now, not from the list', () async {
      final source = fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [newerOf(lib, commit: 'c3')];
      final m = modelsOf(repoOf(), agents: source).imports;
      await m.refresh();
      source.importsValue = [importOf(lib, commit: 'c2')];
      await m.lookForNewer();
      expect(m.notice, 'Newer files for 1 import.');
      expect(m.canUpdate(m.imports!.single), isTrue);
    });
  });

  testWidgets('a path where edits meet cannot hide what it is', (tester) async {
    big(tester);
    final m = appOf(
      fake()
        ..importsValue = [importOf(lib)]
        ..newerValue = [
          newerOf(lib, conflicts: ['a\u202Esr.exe']),
        ],
      screen: Screen.imports,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.imports.lookForNewer();
    await tester.pumpAndSettle();
    expect(find.textContaining('1 file needs you'), findsOneWidget);
    expect(find.textContaining('\u202E'), findsNothing);
  });

  test('an import that moves while it is looked at is not offered', () async {
    final source = SlowSource(fake()..importsValue = [importOf(lib)])
      ..newerValue = [newerOf(lib)]
      ..look = Completer();
    final m = modelsOf(repoOf(), agents: source).imports;
    await m.refresh();
    final look = m.lookForNewer();
    await pumpEventQueue();
    source.importsValue = [importOf(lib, commit: 'c2')];
    source.look!.complete();
    await look;
    expect(m.canUpdate(m.imports!.single), isFalse);
  });

  group('sc as a program', () {
    CliAgentsSource saying(String script) {
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final sc = File('${dir.path}/sc')
        ..writeAsStringSync('#!/bin/sh\n$script');
      Process.runSync('chmod', ['+x', sc.path]);
      return CliAgentsSource(CliScSource(sc: sc.path, repo: dir.path));
    }

    test('the program that was chosen gets the task', () async {
      final sc = saying('printf "%s\\n" "\$@" > args\necho "{}"\n');
      await sc.start('x', 'robot');
      final args = File('${sc.sc.repo}/args').readAsLinesSync();
      expect(args, ['agent', 'run', '-', '--harness', 'robot', '--json']);
    });

    test('a run is stopped by its id', () async {
      final sc = saying('printf "%s\\n" "\$@" > args\necho "{}"\n');
      await sc.stop('robot-1');
      final args = File('${sc.sc.repo}/args').readAsLinesSync();
      expect(args, ['agent', 'stop', 'robot-1', '--json']);
      final bad = saying('echo "sc: it is over" >&2\necho "{}"\nexit 1\n');
      await expectLater(bad.stop('robot-1'), throwsA(isA<ScError>()));
    });

    test('which agent program is the usual one is read', () {
      Harness of(Object? usual) =>
          Harness.fromJson({'name': 'x', 'program': '/x', 'default': usual});
      expect(
        [of(true).usual, of(false).usual, of(null).usual],
        [true, false, false],
      );
    });

    test('one record that cannot be read does not hide the others', () async {
      final found = await saying("cat <<'X'\n$importsJson\nX\nexit 1\n")
          .imports();
      expect(found, hasLength(2));
    });

    test('edits that meet are an answer, not a failure', () async {
      final sc = saying('''cat <<'X'
[{"record":"$lib","commit":"c2","written":[],"removed":[],"merged":[],
"conflicts":["a.rs"],"warnings":[]}]
X
exit 1
''');
      expect((await sc.newer()).single.conflicts, ['a.rs']);
      expect((await sc.update(lib)).conflicts, ['a.rs']);
    });

    test('the commit of an import and of what is newer is read', () {
      final i = Import.fromJson({
        'record': lib,
        'edited': <Object?>[],
        'missing': <Object?>[],
        'origin': {'url': 'u', 'commit': 'c1', 'files': <String, Object?>{}},
      });
      final n = Newer.fromJson({
        'record': lib,
        'commit': 'c2',
        for (final k in ['written', 'removed', 'merged', 'conflicts'])
          k: <Object?>[],
      });
      expect((i.commit, n.commit), ('c1', 'c2'));
    });

    test('a record is never read as an option', () async {
      final sc = saying(
        'printf "%s\\n" "\$@" > args\n'
        'echo \'[{"record":"-x/sc-origin.json","written":[],"removed":[],'
        '"merged":[],"conflicts":[]}]\'\n',
      );
      List<String> args() => File('${sc.sc.repo}/args').readAsLinesSync();
      await sc.update('-x/sc-origin.json');
      expect(args(), [
        'origins',
        'update',
        '--json',
        '--',
        '-x/sc-origin.json',
      ]);
      await sc.newer('-x/sc-origin.json');
      expect(args(), [
        'origins',
        'update',
        '--dry-run',
        '--json',
        '--',
        '-x/sc-origin.json',
      ]);
      await sc.newer();
      expect(args(), ['origins', 'update', '--dry-run', '--json']);
    });

    test('an sc from before these screens says what to do', () async {
      final old = saying(
        'echo "error: unrecognized subcommand \'\$1\'\n\nUsage: sc" >&2\n'
        'exit 2\n',
      );
      final m = modelsOf(repoOf(), agents: old);
      for (final s in [m.agents, m.imports]) {
        await s.refresh();
        expect(s.error, contains('is too old for this screen'));
        expect(s.error, contains('Install the newest one'));
        expect(s.error, isNot(contains('unrecognized')));
      }
    });

    test('a run that ended badly is no failed start; silence is', () async {
      await saying('echo "{}"; exit 1').start('x', 'robot');
      await expectLater(
        saying('echo why >&2; exit 2').start('x', 'robot'),
        throwsA(isA<ScError>().having((e) => e.message, 'message', 'why')),
      );
      await expectLater(
        saying('exit 0').start('x', 'robot'),
        throwsA(isA<ScError>()),
      );
    });

    test('a program that never reads a long task fails in words', () async {
      final long = 'x' * 2000000;
      await expectLater(
        saying('echo why >&2; exit 2').start(long, 'robot'),
        throwsA(isA<ScError>().having((e) => e.message, 'message', 'why')),
      );
      // It prints what is no text while the task still goes in.
      await expectLater(
        saying(r"printf '\377\376'; sleep 0.3; cat > /dev/null")
            .start(long, 'robot'),
        throwsA(isA<ScError>()),
      );
    });
  }, skip: Platform.isWindows ? 'the stand-in is a shell script' : false);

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

      final cli = CliScSource(sc: real, repo: repo.path, environment: env);
      final m = appOf(CliAgentsSource(cli), repo: cli);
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
      expect(m.agents.files!.map((f) => f.path), contains('new.txt'));
      await m.agents.showFile('new.txt');
      expect(m.agents.lines!.map((l) => l.text), contains(contains('made')));
      expect(File('${repo.path}/new.txt').existsSync(), false);
      await m.agents.merge();
      expect(m.agents.error, isNull);
      expect(
        File('${repo.path}/new.txt').readAsStringSync(),
        win ? 'made\r\n' : 'made\n',
      );
      // Merged, it still shows what it brought.
      expect(m.agents.files!.map((f) => f.path), contains('new.txt'));
      expect(m.agents.mergeWords, startsWith('All of it is already in'));
      await m.show(Screen.imports);
      expect(m.error, isNull);
      expect(m.imports.imports, isEmpty);
    },
    skip: Platform.environment['SC_BIN'] == null
        ? 'set SC_BIN to run against a real sc'
        : false,
  );
}
