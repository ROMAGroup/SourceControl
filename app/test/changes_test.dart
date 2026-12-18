// Agent-driven tests: find controls by semantics id, act, check the state
// dump and the event log. No pixels.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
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

  testWidgets('every control has an id that is in the state dump', (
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
    void visit(SemanticsNode n) {
      final data = n.getSemanticsData();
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
    handle.dispose();
  });

  testWidgets('an sc failure shows as an error with its words', (tester) async {
    final m = ChangesModel(
      fake()..error = const ScError('status', 2, 'sc: not a repository'),
      clock: fixedClock,
    );
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    await tester.pump();
    expect(find.bySemanticsIdentifier('error'), findsOneWidget);
    expect(find.text('Error: sc: not a repository'), findsOneWidget);
    expect(m.dumpState()['error'], 'sc: not a repository');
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
}
