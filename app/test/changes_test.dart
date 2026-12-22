// Agent-driven tests: find controls by semantics id, act, check the state
// dump and the event log. No pixels.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/sc_source.dart';

// Captured from `sc status --json` and `sc log --json`.
const statusJson =
    '{"branch":"main","changes":[{"change":"modified","class":"public","path":"a.txt"},{"change":"added","class":"private","path":"notes/plan.md"}],"head":"8def2f8eb675247ac1c640ef61276f9a7fb43b95200143fb50abdcd3fa1ae749","merging":null}';
const logJson =
    '[{"commit":{"by":{"person":"tester","agent":"builder"},"format":3,"message":"first","parents":[],"time":1797574103,"tree":"632a"},"id":"8def2f8eb675247ac1c640ef61276f9a7fb43b95200143fb50abdcd3fa1ae749"}]';

FakeScSource fake() => FakeScSource(
  statusValue: Status.fromJson(jsonDecode(statusJson) as Map<String, Object?>),
  commits: [
    for (final e in jsonDecode(logJson) as List<Object?>)
      Commit.fromJson(e! as Map<String, Object?>),
  ],
);

DateTime fixedClock() => DateTime.utc(2026, 12, 18, 6);

/// A read that stays open until the test closes it.
class SlowScSource extends FakeScSource {
  SlowScSource() : super(statusValue: fake().statusValue);
  final gate = Completer<void>();
  @override
  Future<Status> status() async {
    await gate.future;
    return super.status();
  }
}

/// Status works; history fails.
class NoLogSource extends FakeScSource {
  NoLogSource({required super.statusValue});
  @override
  Future<List<Commit>> log({int limit = 20}) async =>
      throw const ScError('log', 1, '');
}

/// A program that prints [output] whatever it is asked.
String fakeSc(String output, {int exit = 0}) {
  final dir = Directory.systemTemp.createTempSync('sc-app-');
  addTearDown(() => dir.deleteSync(recursive: true));
  final f = File('${dir.path}/sc')
    ..writeAsStringSync("#!/bin/sh\ncat <<'EOF'\n$output\nEOF\nexit $exit\n");
  Process.runSync('chmod', ['+x', f.path]);
  return f.path;
}

Future<String?> errorFrom(String sc) async {
  final m = ChangesModel(
    CliScSource(sc: sc, repo: Directory.systemTemp.path),
    clock: fixedClock,
  );
  await m.refresh();
  expect(m.loading, isFalse);
  return m.error;
}

void main() {
  test('parses sc JSON and dumps the whole screen', () async {
    final m = ChangesModel(fake(), clock: fixedClock);
    await m.refresh();
    final d = m.dumpState();
    expect(d['schema'], 'roma.ui-state/1');
    expect(d['branch'], 'main');
    expect(d['loaded_at'], '2026-12-18T06:00:00.000Z');
    expect((d['changes']! as List).map((c) => (c as Map)['visibility']), [
      'public',
      'private',
    ]);
    expect(
      (d['history']! as List).single,
      containsPair('by', 'tester, builder'),
    );
    expect((d['controls']! as List).map((c) => (c as Map)['id']), [
      'refresh',
      'message',
      'commit',
      'change:a.txt',
      'change:notes/plan.md',
      'commit:8def2f8eb675',
    ]);
    // Paths and messages only: the dump never carries file contents.
    expect(d.keys, isNot(contains('contents')));
  });

  testWidgets('an agent refreshes and selects by id; events are logged', (
    tester,
  ) async {
    final events = <Map<String, Object?>>[];
    final source = fake();
    final m = ChangesModel(
      source,
      clock: fixedClock,
      onEvent: (l) => events.add(jsonDecode(l) as Map<String, Object?>),
    );
    await tester.pumpWidget(ScApp(model: m));
    expect(find.text('Press Refresh to read this repository.'), findsOneWidget);

    await tester.tap(find.bySemanticsIdentifier('refresh'));
    await tester.pumpAndSettle();
    expect(source.calls, 1);
    expect(m.dumpState()['changes'], hasLength(2));

    await tester.tap(find.bySemanticsIdentifier('change:notes/plan.md'));
    await tester.pump();
    expect(m.dumpState()['selected'], 'notes/plan.md');

    expect(events.map((e) => '${e['event']} ${e['id'] ?? ''}'.trim()), [
      'action refresh',
      'state',
      'action change:notes/plan.md',
    ]);
    expect(events.every((e) => e['schema'] == 'roma.ui-state/1'), isTrue);
  });

  testWidgets('the screen and the state dump hold the same ids', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final m = ChangesModel(fake(), clock: fixedClock);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    await tester.pumpAndSettle();

    final dumped = {
      for (final c in m.dumpState()['controls']! as List) (c as Map)['id'],
    };
    final onScreen = <String>{};
    final ids = <String>{};
    void visit(SemanticsNode n) {
      final data = n.getSemanticsData();
      if (data.identifier.isNotEmpty) ids.add(data.identifier);
      if (data.hasAction(SemanticsAction.tap)) {
        expect(
          data.identifier,
          isNotEmpty,
          reason: 'tappable "${data.label}" has no identifier',
        );
        onScreen.add(data.identifier);
      }
      n.visitChildren((c) {
        visit(c);
        return true;
      });
    }

    for (final view in tester.binding.renderViews) {
      visit(view.owner!.semanticsOwner!.rootSemanticsNode!);
    }
    expect(onScreen, isNotEmpty);
    expect(dumped, containsAll(onScreen));
    expect(ids, {...dumped, 'branch'});
    handle.dispose();
  });

  testWidgets('an sc failure shows as an error with its words', (tester) async {
    final handle = tester.ensureSemantics();
    final m = ChangesModel(
      fake()..error = const ScError('status', 2, 'sc: not a repository'),
      clock: fixedClock,
    );
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    await tester.pump();
    expect(find.bySemanticsIdentifier('error'), findsOneWidget);
    expect(find.text('Error: sc: not a repository'), findsOneWidget);
    expect(
      tester.getSemantics(find.bySemanticsIdentifier('error')),
      isSemantics(label: 'Error: sc: not a repository', isLiveRegion: true),
    );
    handle.dispose();
    expect(m.dumpState()['error'], 'sc: not a repository');
  });

  test('a second refresh while one is running does nothing', () async {
    final events = <String>[];
    final source = SlowScSource();
    final m = ChangesModel(source, clock: fixedClock, onEvent: events.add);
    final first = m.refresh();
    final second = m.refresh();
    source.gate.complete();
    await Future.wait([first, second]);
    expect(source.calls, 1);
    expect(events.where((e) => e.contains('"refresh"')), hasLength(1));
  });

  test('a failed read keeps what was on screen, and its time', () async {
    var now = fixedClock();
    final source = fake();
    final m = ChangesModel(source, clock: () => now);
    await m.refresh();
    now = now.add(const Duration(hours: 1));
    source.error = const ScError('status', 3, '');
    await m.refresh();
    expect(m.error, 'sc status failed (exit 3).');
    expect(m.dumpState()['changes'], hasLength(2));
    expect(m.dumpState()['loaded_at'], '2026-12-18T06:00:00.000Z');
    source.error = null;
    await m.refresh();
    expect(m.error, isNull);
    expect(m.dumpState()['loaded_at'], '2026-12-18T07:00:00.000Z');
  });

  test('status never changes without its history', () async {
    final m = ChangesModel(
      NoLogSource(statusValue: fake().statusValue),
      clock: fixedClock,
    );
    await m.refresh();
    expect(m.error, 'sc log failed (exit 1).');
    expect(m.status, isNull);
  });

  test('a selected file that is no longer changed is let go', () async {
    final source = fake();
    final m = ChangesModel(source, clock: fixedClock);
    await m.refresh();
    m.select('a.txt');
    await m.refresh();
    expect(m.selected, 'a.txt');
    source.statusValue = const Status(
      branch: 'main',
      head: null,
      merging: null,
      changes: [],
    );
    await m.refresh();
    expect(m.selected, isNull);
  });

  testWidgets('a selected row is marked by more than colour', (tester) async {
    final m = ChangesModel(fake(), clock: fixedClock);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    m.select('a.txt');
    await tester.pumpAndSettle();
    FontWeight? weight(String path) =>
        tester.widget<Text>(find.text(path)).style?.fontWeight;
    expect(weight('a.txt'), FontWeight.w700);
    expect(weight('notes/plan.md'), isNull);
  });

  group('sc that cannot be read becomes words, not a crash', () {
    test('no such program', () async {
      expect(await errorFrom('/no/such/sc'), startsWith('Could not run /no'));
    });
    test('a program that is not SourceControl', () async {
      expect(await errorFrom(fakeSc('hello')), contains('Is '));
    });
    test('JSON in another shape', () async {
      const words = 'Could not read what sc status printed.';
      expect(await errorFrom(fakeSc('[]')), startsWith(words));
      expect(await errorFrom(fakeSc('{"branch":1}')), startsWith(words));
      expect(await errorFrom(fakeSc('{}')), startsWith(words));
    });
    test('a failure with nothing said', () async {
      expect(
        await errorFrom(fakeSc('', exit: 4)),
        'sc status failed (exit 4).',
      );
    });
    test('a failure in its own words', () async {
      final sc = fakeSc('');
      File(sc).writeAsStringSync('#!/bin/sh\necho "sc: no repo" >&2\nexit 2\n');
      expect(await errorFrom(sc), 'sc: no repo');
    });
    test('output that is not text', () async {
      final sc = fakeSc('');
      File(sc).writeAsStringSync("#!/bin/sh\nprintf '\\377\\376'\n");
      expect(await errorFrom(sc), startsWith('Could not read'));
    });
    test('a relative path never runs a program from the repository', () async {
      final repo = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => repo.deleteSync(recursive: true));
      Directory('${repo.path}/bin').createSync();
      File('${repo.path}/bin/sc').writeAsStringSync('#!/bin/sh\ntouch ran\n');
      Process.runSync('chmod', ['+x', '${repo.path}/bin/sc']);
      final m = ChangesModel(CliScSource(sc: 'bin/sc', repo: repo.path));
      await m.refresh();
      expect(File('${repo.path}/ran').existsSync(), isFalse);
      expect(m.error, startsWith('Could not run ${Directory.current.path}/'));
      // A bare name is still looked up on PATH.
      expect(CliScSource(sc: 'sc', repo: repo.path).sc, 'sc');
    });
  }, skip: Platform.isWindows ? 'the stand-in sc is a shell script' : false);

  group('options', () {
    Options parse(
      List<String> args, {
      Map<String, String> env = const {},
      bool windows = false,
    }) => Options.parse(args, env, windows: windows);
    final refused = throwsA(isA<FormatException>());

    test('defaults and flags', () {
      final d = parse([]);
      expect((d.sc, d.repo), ('sc', Directory.current.path));
      expect((d.agent, d.dumpState), (false, false));
      final o = parse(['--agent', '--repo', 'r', '--dump-state', '--sc', 's']);
      expect((o.sc, o.repo, o.agent, o.dumpState), ('s', 'r', true, true));
      expect(parse([], env: {'SC_BIN': 'e'}).sc, 'e');
      expect(parse(['--sc', 's'], env: {'SC_BIN': 'e'}).sc, 's');
    });
    test('a missing value or an unknown option is refused', () {
      expect(() => parse(['--repo']), refused);
      expect(() => parse(['--repo', '--agent']), refused);
      expect(() => parse(['--agnet']), refused);
    });
    test('Windows never falls back to its own sc', () {
      expect(() => parse([], windows: true), refused);
      expect(() => parse([], env: {'SC_BIN': ''}, windows: true), refused);
      expect(parse([], env: {'SC_BIN': 'e'}, windows: true).sc, 'e');
    });
  });

  testWidgets('an agent reads loading, selection and visibility by id', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final source = SlowScSource();
    final m = ChangesModel(source, clock: fixedClock);
    await tester.pumpWidget(ScApp(model: m));
    final read = m.refresh();
    await tester.pump();
    expect(m.dumpState()['loading'], isTrue);
    expect(find.text('Loading…'), findsOneWidget);
    Map<Object?, Object?> refresh() =>
        (m.dumpState()['controls']! as List).first as Map<Object?, Object?>;
    expect(refresh()['enabled'], isFalse);
    SemanticsNode node(String id) =>
        tester.getSemantics(find.bySemanticsIdentifier(id));
    expect(
      node('refresh'),
      isSemantics(isButton: true, isEnabled: false, hasTapAction: false),
    );
    source.gate.complete();
    await read;
    await tester.pumpAndSettle();
    expect(m.dumpState()['loading'], isFalse);
    expect(refresh()['enabled'], isTrue);
    expect(
      node('refresh'),
      isSemantics(isButton: true, isEnabled: true, hasTapAction: true),
    );

    expect(node('change:notes/plan.md').label, contains('private'));
    await tester.tap(find.bySemanticsIdentifier('change:a.txt'));
    await tester.pumpAndSettle();
    expect(node('change:a.txt'), isSemantics(isSelected: true));
    await tester.tap(find.bySemanticsIdentifier('change:a.txt'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['selected'], isNull);
    expect(node('change:a.txt'), isSemantics(isSelected: false));
    handle.dispose();
  });

  testWidgets('a merge in progress shows, on screen and in the dump', (
    tester,
  ) async {
    final source = fake()
      ..statusValue = const Status(
        branch: 'main',
        head: null,
        merging: 'topic',
        changes: [
          Change(path: 'a.txt', change: 'reclassified', visibility: 'private'),
        ],
      );
    final m = ChangesModel(source, clock: fixedClock);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(find.text('main, merging'), findsOneWidget);
    expect(find.text('reclassified'), findsOneWidget);
    expect(m.dumpState()['merging'], 'topic');
  });

  testWidgets('long words from sc never push Refresh off a narrow screen', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(640, 240);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final events = <String>[];
    final source = fake()
      ..statusValue = const Status(
        branch: 'claude/project-thread-4cy5bc-changes-screen-long-paths',
        head: null,
        merging: null,
        changes: [],
      );
    final m = ChangesModel(source, clock: fixedClock, onEvent: events.add);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    source.error = ScError('status', 1, 'a line\n' * 60);
    await m.refresh();
    await tester.pumpAndSettle();
    expect(events.where((e) => e.contains('"event":"error"')), hasLength(1));
    await tester.tap(find.bySemanticsIdentifier('refresh'));
    await tester.pumpAndSettle();
    expect(source.calls, 3);
  });

  test('a screen closed while a read runs is left alone', () async {
    final source = SlowScSource();
    final m = ChangesModel(source, clock: fixedClock);
    final read = m.refresh();
    m.dispose();
    source.gate.complete();
    await read;
  });

  testWidgets('the keyboard reaches and presses Refresh', (tester) async {
    final source = fake();
    await tester.pumpWidget(
      ScApp(model: ChangesModel(source, clock: fixedClock)),
    );
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(source.calls, 1);
  });

  // Runs against a real sc when SC_BIN points at one; skipped otherwise.
  test(
    'reads a real repository through sc',
    () async {
      final sc = Platform.environment['SC_BIN']!;
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
      Future<void> run(List<String> a) async {
        final r = await Process.run(sc, a, workingDirectory: dir.path);
        expect(r.exitCode, 0, reason: '${r.stderr}');
      }

      await run(['init']);
      File('${dir.path}/.sc-visibility').writeAsStringSync('public **\n');
      File('${dir.path}/a.txt').writeAsStringSync('hi\n');
      await run(['commit', '-m', 'first', '--person', 'tester']);
      File('${dir.path}/a.txt').writeAsStringSync('changed\n');

      final m = ChangesModel(CliScSource(sc: sc, repo: dir.path));
      await m.refresh();
      expect(m.error, isNull);
      expect(m.dumpState()['changes'], [
        {
          'id': 'change:a.txt',
          'path': 'a.txt',
          'change': 'modified',
          'visibility': 'public',
        },
      ]);
      expect(
        (m.dumpState()['history']! as List).single,
        containsPair('message', 'first'),
      );
    },
    skip: Platform.environment['SC_BIN'] == null
        ? 'set SC_BIN to run against a real sc'
        : false,
  );

  testWidgets('changes are committed with a message', (tester) async {
    final source = FakeScSource(
      statusValue: const Status(
        branch: 'main',
        head: null,
        merging: null,
        changes: [Change(path: 'a', change: 'added', visibility: 'public')],
      ),
    );
    final m = ChangesModel(source);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    await tester.pumpAndSettle();
    await m.commit();
    expect(source.committed, isEmpty, reason: 'it needs a message');
    await tester.enterText(find.byType(EditableText), ' Add a ');
    await tester.pumpAndSettle();
    source.error = const ScError('commit', 1, 'it holds a secret');
    await tester.tap(find.bySemanticsIdentifier('commit'));
    await tester.pumpAndSettle();
    expect(m.dumpState()['error'], 'it holds a secret');
    expect(m.dumpState()['message'], ' Add a ');
    source.error = null;
    await tester.tap(find.bySemanticsIdentifier('commit'));
    await tester.pumpAndSettle();
    expect(source.committed, ['Add a']);
    expect(m.dumpState()['message'], '');
    expect(m.dumpState()['changes'], isEmpty);
  });

  test('a message typed while committing is for the next commit', () async {
    final source = _Slow();
    final m = ChangesModel(source);
    await m.refresh();
    m.typeMessage('Add a');
    final done = m.commit();
    m.typeMessage('And b');
    source.wait.complete();
    await done;
    expect(source.committed, ['Add a']);
    expect(m.message, 'And b');
  });
}

class _Slow extends FakeScSource {
  _Slow() : super(statusValue: fake().statusValue);
  final wait = Completer<void>();
  @override
  Future<void> commit(String message) async {
    await wait.future;
    await super.commit(message);
  }
}
