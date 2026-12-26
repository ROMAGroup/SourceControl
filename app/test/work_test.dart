// Doing things on the Changes screen, as an agent or a person would: read
// the lines of a change, commit, undo, settle a merge. By semantics id,
// checked in the state dump and in what `sc` was asked.
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/sc_source.dart';
import 'package:sc_app/theme.dart';

DateTime clock() => DateTime.utc(2026, 12, 23, 12);
final id1 = 'a' * 64, id2 = 'b' * 64;

const patchA =
    '--- a/src/a.rs\n+++ b/src/a.rs\n@@ -3,2 +3,2 @@\n let x = 1;\n-old\n+new\n';

FakeScSource work({String? merging, List<Conflict> unsettled = const []}) =>
    FakeScSource(
      statusValue: Status(
        branch: 'main',
        head: id2,
        merging: merging,
        root: '/games/one',
        changes: const [
          Change(path: 'src/a.rs', change: 'modified', visibility: 'public'),
          Change(path: 'art.png', change: 'added', visibility: 'private'),
        ],
      ),
      commits: [
        Commit(
          id: id2,
          message: 'Second\n\nWhy it was done.',
          by: 'sam',
          time: 1797985543,
        ),
        Commit(id: id1, message: 'First', by: 'sam', time: 1797985000),
      ],
      patches: {
        'src/a.rs': const Patch(text: patchA),
        'art.png': const Patch(without: 'binary'),
        '$id2 src/a.rs': const Patch(text: patchA),
      },
      details: {
        id2: CommitDetail(
          commit: Commit(
            id: id2,
            message: 'Second\n\nWhy it was done.',
            by: 'sam',
            time: 1797985543,
          ),
          changes: const [
            Change(path: 'src/a.rs', change: 'modified', visibility: 'public'),
          ],
        ),
      },
      unsettled: unsettled,
      moves: [
        Move(branch: 'other', action: 'commit', now: id1),
        Move(branch: 'main', action: 'commit', now: id2),
      ],
    );

const clash = Conflict(
  path: 'src/a.rs',
  kind: 'text',
  regions: [Region(ours: 'ours here\n', theirs: 'theirs here\n')],
  oursBy: ['sam: jump higher'],
  theirsBy: ['kim: jump lower'],
);

const wide = Size(1204, 760), narrow = Size(420, 760);

Future<ChangesModel> open(
  WidgetTester tester,
  FakeScSource source, {
  Size size = wide,
  void Function(String)? onEvent,
}) async {
  tester.view.physicalSize = size;
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
  final m = ChangesModel(source, clock: slowly(), onEvent: onEvent);
  await tester.pumpWidget(ScApp(model: m));
  await m.refresh();
  await tester.pumpAndSettle();
  return m;
}

/// A second passes each time it is looked at: nobody presses twice.
DateTime Function() slowly() {
  var t = clock();
  return () => t = t.add(const Duration(seconds: 1));
}

Finder at(String id) => find.bySemanticsIdentifier(id);

Future<void> tap(WidgetTester tester, String id) async {
  await tester.tap(at(id));
  await tester.pumpAndSettle();
}

/// Every control on screen is in the state dump under the same id, says
/// whether it can be pressed, and has words; and the dump names no control
/// that a wide window does not show.
void sameControls(WidgetTester tester, ChangesModel m) {
  final dumped = {
    for (final c in m.dumpState()['controls']! as List)
      (c as Map)['id'] as String: c['enabled'] as bool,
  };
  final seen = <String, bool>{};
  void visit(SemanticsNode n) {
    final d = n.getSemanticsData();
    final press = d.hasAction(SemanticsAction.tap);
    if (press) {
      expect(d.identifier, isNotEmpty, reason: '"${d.label}" has no id');
      expect('${d.label}${d.value}', isNotEmpty, reason: d.identifier);
    }
    if (d.identifier.isNotEmpty) {
      seen[d.identifier] = press || (seen[d.identifier] ?? false);
    }
    n.visitChildren((c) {
      visit(c);
      return true;
    });
  }

  for (final v in tester.binding.renderViews) {
    visit(v.owner!.semanticsOwner!.rootSemanticsNode!);
  }
  const facts = {'branch', 'folder', 'error', 'notice', 'merge', 'take-asks'};
  expect(seen.keys.toSet().difference(facts), dumped.keys.toSet());
  for (final MapEntry(key: id, value: enabled) in dumped.entries) {
    if (id == 'diff' || id == 'message' || id == 'filter') continue;
    expect(seen[id], enabled, reason: '$id can be pressed');
  }
}

/// Why two tests cannot run here. Null, and not false, where they can: false
/// would run them also where their whole group is skipped.
final _vault = Platform.environment['SC_VAULT_DIR'] == null
    ? null
    : 'SC_VAULT_DIR is set, and they need a computer without a vault';

void main() {
  testWidgets('a changed file opens to its lines', (tester) async {
    final handle = tester.ensureSemantics();
    final m = await open(tester, work());
    sameControls(tester, m);
    await tap(tester, 'change:src/a.rs');
    sameControls(tester, m);
    expect(m.dumpState()['open'], {
      'path': 'src/a.rs',
      'commit': null,
      'loading': false,
      'added': 1,
      'removed': 1,
      'without': null,
      'read': ['sc', 'diff', '--path=src/a.rs'],
    });
    // Heard as well as seen, with what happened to each line.
    for (final said in ['removed, line 4: old', 'added, line 4: new']) {
      expect(find.bySemanticsLabel(said), findsOneWidget);
    }
    // The dump never carries what files hold; `open.read` prints it.
    final dump = jsonEncode(m.dumpState());
    expect(dump, isNot(contains('let x')));

    await tap(tester, 'change:art.png');
    sameControls(tester, m);
    expect(find.textContaining('This is not text'), findsOneWidget);
    await tap(tester, 'back');
    expect(m.dumpState()['open'], isNull);
    expect(find.text('2 changed files'), findsOneWidget);
    sameControls(tester, m);
    handle.dispose();
  });

  testWidgets('a commit opens to why, and to its files', (tester) async {
    final handle = tester.ensureSemantics();
    final m = await open(tester, work());
    await tap(tester, 'commit:${'b' * 12}');
    sameControls(tester, m);
    expect(find.text('Why it was done.'), findsOneWidget);
    await tap(tester, 'file:src/a.rs');
    sameControls(tester, m);
    expect((m.dumpState()['open']! as Map)['commit'], id2);
    expect(find.text('+1 −1'), findsOneWidget);
    await tap(tester, 'back');
    expect(find.text('Why it was done.'), findsOneWidget);
    await tap(tester, 'back');
    expect(m.isOpen, isFalse);
    handle.dispose();
  });

  testWidgets('only the file asked for last is shown', (tester) async {
    final m = await open(tester, work());
    m.select('src/a.rs');
    m.select('art.png');
    await tester.pumpAndSettle();
    expect(m.without, 'binary');
    expect(m.lines, isEmpty);
  });

  testWidgets('changes are committed with a message', (tester) async {
    final handle = tester.ensureSemantics();
    final source = work();
    final m = await open(tester, source);
    expect(m.canCommit, isFalse, reason: 'it needs a message');
    await tester.enterText(at('message'), 'Third');
    await tester.pumpAndSettle();
    sameControls(tester, m);
    // Enter is a new line; Ctrl+Enter commits.
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();
    expect(source.did, ['commit Third']);
    expect(m.message, isEmpty);
    expect(m.dumpState()['notice'], 'Committed 2 files.');
    sameControls(tester, m);
    await tap(tester, 'dismiss');
    expect(m.notice, isNull);
    handle.dispose();
  });

  testWidgets('a refused commit keeps the message and says why', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final source = _NoVault(work());
    final m = await open(tester, source);
    m.typeMessage('Third');
    await tester.pumpAndSettle();
    await tap(tester, 'commit');
    expect(m.message, 'Third');
    expect(m.error, contains('need the vault'));
    sameControls(tester, m);
    // The way on that the words name is a button.
    await tap(tester, 'commit-public');
    expect(source.did, ['commit --skip-private Third']);
    expect(m.error, isNull);
    expect(m.notice, 'Committed 1 file, without 1 private file.');
    handle.dispose();
  });

  testWidgets('the last commit is undone, and its words are kept', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final source = work();
    final m = await open(tester, source);
    expect(find.text('Undo last commit'), findsOneWidget);
    await tap(tester, 'undo');
    expect(source.did, ['undo']);
    expect(m.message, startsWith('Second'));
    expect(m.undoes, 'undo');
    expect(find.text('Redo'), findsOneWidget);
    sameControls(tester, m);
    await tap(tester, 'undo');
    expect(source.did, ['undo', 'undo']);
    expect(m.message, isEmpty);
    handle.dispose();
  });

  test('a filter goes with the last change', () async {
    final source = work();
    final m = ChangesModel(source);
    await m.refresh();
    m.setFilter('art');
    source.statusValue = Status(
      branch: 'main',
      head: id2,
      merging: null,
      changes: const [],
    );
    await m.refresh();
    expect(m.filter, isEmpty);
  });

  test('undo is offered only for what it should touch', () async {
    Future<String?> offered(List<Move> moves, {String? merging}) async {
      final m = ChangesModel(work(merging: merging)..moves = moves);
      await m.refresh();
      return m.undoes;
    }

    final done = Move(branch: 'main', action: 'commit', now: id2);
    expect(await offered([done]), 'commit');
    expect(await offered([]), isNull);
    // Undoing the start of a branch would leave it with no history.
    expect(
      await offered([Move(branch: 'main', action: 'branch', now: id2)]),
      isNull,
    );
    expect(
      await offered([Move(branch: 'main', action: 'pull', now: id2)]),
      isNull,
    );
    // Another branch's move, or one from before another program's.
    expect(
      await offered([Move(branch: 'x', action: 'commit', now: id2)]),
      isNull,
    );
    expect(
      await offered([Move(branch: 'main', action: 'commit', now: id1)]),
      isNull,
    );
    expect(await offered([done], merging: 'topic'), isNull);
    // Undone, brought back, undone…; and when what came before is not told.
    final undo = Move(branch: 'main', action: 'undo', now: id2);
    expect(await offered([done, undo]), 'undo');
    expect(await offered([done, undo, undo]), 'commit');
    expect(await offered([done, undo, undo, undo]), 'undo');
    expect(await offered([undo, undo]), isNull);
  });

  testWidgets('a clash shows both sides and is settled', (tester) async {
    final handle = tester.ensureSemantics();
    final source = work(merging: 'topic', unsettled: const [clash]);
    final m = await open(tester, source);
    expect(find.textContaining('1 file needs a decision'), findsOneWidget);
    m.typeMessage('done');
    expect(m.canCommit, isFalse, reason: 'something is not settled');
    m.typeMessage('');
    await tester.pumpAndSettle();
    await tap(tester, 'change:src/a.rs');
    sameControls(tester, m);
    for (final words in ['ours here', 'theirs here', 'kim: jump lower']) {
      expect(find.textContaining(words), findsOneWidget);
    }
    await tap(tester, 'take-theirs');
    expect(source.did, ['resolve src/a.rs theirs']);
    expect(find.textContaining('Every conflict is settled'), findsOneWidget);
    // Ready to finish, with words that say what it was.
    expect(m.message, 'Merge topic into main');
    sameControls(tester, m);
    await tap(tester, 'commit');
    expect(source.did.last, 'commit Merge topic into main');
    expect(m.notice, 'Merged topic into main.');
    expect(m.status!.merging, isNull);
    handle.dispose();
  });

  testWidgets('leaving a merge asks first', (tester) async {
    final handle = tester.ensureSemantics();
    final source = work(merging: 'topic', unsettled: const [clash]);
    final m = await open(tester, source);
    await tap(tester, 'abort-merge');
    expect(source.did, isEmpty);
    sameControls(tester, m);
    await tap(tester, 'keep-merging');
    await tap(tester, 'abort-merge');
    expect(source.did, isEmpty);
    await tap(tester, 'abort-merge-yes');
    expect(source.did, ['abort']);
    expect(m.notice, startsWith('Left the merge with topic.'));
    sameControls(tester, m);
    handle.dispose();
  });

  testWidgets('a file that is not text cannot have both sides', (tester) async {
    const art = Conflict(
      path: 'art.png',
      kind: 'binary',
      regions: [],
      oursBy: [],
      theirsBy: [],
    );
    await open(tester, work(merging: 'topic', unsettled: const [art]));
    await tap(tester, 'change:art.png');
    expect(at('take-ours'), findsOneWidget);
    expect(at('take-both'), findsNothing);
  });

  testWidgets('a long list is filtered by name, kind and who sees it', (
    tester,
  ) async {
    final handle = tester.ensureSemantics();
    final source = work()
      ..statusValue = Status(
        branch: 'main',
        head: id2,
        merging: null,
        changes: [
          for (var i = 0; i < 12; i++)
            Change(
              path: 'src/f$i.rs',
              change: i == 3 ? 'added' : 'modified',
              visibility: i == 4 ? 'private' : 'public',
            ),
        ],
      );
    final m = await open(tester, source);
    sameControls(tester, m);
    Future<List<String>> only(String text) async {
      await tester.enterText(at('filter'), text);
      await tester.pumpAndSettle();
      sameControls(tester, m);
      return [for (final c in m.listed) c.path];
    }

    expect(await only('F1'), ['src/f1.rs', 'src/f10.rs', 'src/f11.rs']);
    expect(find.text('3 of 12'), findsOneWidget);
    expect(await only('private'), ['src/f4.rs']);
    expect(await only('added'), ['src/f3.rs']);
    expect(await only('nope'), isEmpty);
    expect(find.text('No change matches the filter.'), findsOneWidget);
    expect(await only(''), hasLength(12));
    handle.dispose();
  });

  testWidgets('older history is one press away', (tester) async {
    final source = work()
      ..commits = [
        for (var i = 0; i < 60; i++)
          Commit(
            id: '$i'.padLeft(64, '0'),
            message: 'c$i',
            by: 'sam',
            time: 1797985543 - i,
          ),
      ];
    final m = await open(tester, source);
    expect(m.commits, hasLength(20));
    expect(m.dumpState()['older_commits'], isTrue);
    await tester.scrollUntilVisible(
      at('older'),
      200,
      scrollable: find
          .descendant(
            of: find.byType(ListView).first,
            matching: find.byType(Scrollable),
          )
          .first,
    );
    await tap(tester, 'older');
    expect(m.commits, hasLength(60));
    expect(m.dumpState()['older_commits'], isFalse);
  });

  testWidgets('in a narrow window what is open covers the lists', (
    tester,
  ) async {
    final m = await open(tester, work(), size: narrow);
    await tap(tester, 'change:src/a.rs');
    expect(at('change:src/a.rs'), findsNothing);
    expect(find.text('+1 −1'), findsOneWidget);
    // The keyboard is on the way back, and goes back to the row.
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(m.isOpen, isFalse);
    expect(at('change:src/a.rs'), findsOneWidget);
  });

  testWidgets('the whole job by keyboard', (tester) async {
    final source = work();
    final m = await open(tester, source);
    Future<void> press(LogicalKeyboardKey k) async {
      await tester.sendKeyEvent(k);
      await tester.pumpAndSettle();
    }

    await press(LogicalKeyboardKey.tab); // Refresh
    await press(LogicalKeyboardKey.tab); // the message
    tester.testTextInput.enterText('Third');
    await tester.pumpAndSettle();
    await press(LogicalKeyboardKey.tab); // Commit all
    await press(LogicalKeyboardKey.tab); // the first change
    await press(LogicalKeyboardKey.enter);
    expect(m.selected, 'src/a.rs');
    // Down goes to the next file; the keyboard stayed in the list.
    await press(LogicalKeyboardKey.arrowDown);
    await press(LogicalKeyboardKey.enter);
    expect(m.selected, 'art.png');
    await press(LogicalKeyboardKey.escape);
    expect(m.isOpen, isFalse);
    final before = source.calls;
    await press(LogicalKeyboardKey.f5);
    expect(source.calls, before + 1);
  });

  testWidgets('a press on the edge of a text box is for it', (tester) async {
    await open(tester, work());
    final box = tester.getRect(at('message'));
    FocusNode? had;
    for (final p in [
      box.center,
      box.topLeft + const Offset(3, 3),
      box.bottomRight - const Offset(3, 3),
    ]) {
      await tester.tapAt(p, kind: PointerDeviceKind.mouse);
      await tester.pumpAndSettle();
      final has = FocusManager.instance.primaryFocus;
      expect(
        has?.context?.findAncestorWidgetOfExactType<EditableText>(),
        isNotNull,
      );
      had ??= has;
      expect(has, had);
    }
  }, variant: TargetPlatformVariant.desktop());

  testWidgets('coming back to the window reads again, without a word', (
    tester,
  ) async {
    final events = <String>[];
    final source = work();
    final m = await open(tester, source, onEvent: events.add);
    events.clear();
    source.statusValue = Status(
      branch: 'main',
      head: id2,
      merging: null,
      changes: const [],
    );
    final read = m.refreshQuietly();
    await tester.pump();
    expect(find.text('Loading…'), findsNothing);
    await read;
    await tester.pumpAndSettle();
    expect(find.textContaining('No changes.'), findsOneWidget);
    expect(events.where((e) => e.contains('"action"')), isEmpty);
  });

  // The edges of a row of text, a file, a clash: nothing may be cut or run
  // over, whatever the window and the size of the text.
  for (final size in const [
    Size(320, 480),
    Size(420, 760),
    Size(900, 420),
    Size(1204, 760),
    Size(1900, 1100),
  ]) {
    testWidgets('nothing runs over at ${size.width}x${size.height}', (
      tester,
    ) async {
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      const long = 'src/a_really_long_name/that_goes/on_and_on/and_on/a.rs';
      for (final scale in [1.0, 1.5]) {
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        final source = work(
          merging: 'a-branch-with-quite-a-long-name',
          unsettled: [
            for (final p in [long, 'src/a.rs'])
              Conflict(
                path: p,
                kind: 'text',
                regions: [
                  for (var i = 0; i < 5; i++)
                    Region(ours: 'x' * 300, theirs: 'y\n' * 40),
                ],
                oursBy: ['sam: ${'why ' * 60}'],
                theirsBy: const [],
              ),
          ],
        );
        source.patches = {...source.patches, long: const Patch(text: patchA)};
        source.statusValue = Status(
          branch: 'main',
          head: id2,
          merging: 'a-branch-with-quite-a-long-name',
          root: '/games/one-with-a-long-name-too',
          changes: [
            ...source.statusValue.changes,
            const Change(
              path: long,
              change: 'reclassified',
              visibility: 'never',
            ),
          ],
        );
        final m = await open(tester, source, size: size);
        m.select(long);
        await tester.pumpAndSettle();
        m.select(null);
        await m.showCommit(id2);
        await tester.pumpAndSettle();
        m.back();
        m.abortMerge();
        await tester.pumpAndSettle();
        await tester.pumpWidget(const SizedBox());
      }
    });
  }

  test('text and edges are easy enough to see, light and dark', () {
    double light(Color c) {
      double f(double v) => v <= 0.04045
          ? v / 12.92
          : math.pow((v + 0.055) / 1.055, 2.4).toDouble();
      return 0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b);
    }

    double ratio(Color a, Color b) {
      final x = light(a), y = light(b);
      return (math.max(x, y) + 0.05) / (math.min(x, y) + 0.05);
    }

    for (final t in [Tokens.light, Tokens.dark]) {
      Color over(Color c, double a, Color on) =>
          Color.alphaBlend(c.withValues(alpha: a), on);
      final grounds = {
        'panel': t.panel,
        'ground': t.ground,
        'chosen row': over(t.focus, 0.12, t.panel),
        'came': over(t.good, 0.10, t.panel),
        'went': over(t.error, 0.10, t.panel),
      };
      for (final MapEntry(key: where, value: on) in grounds.entries) {
        for (final (what, c) in [
          ('ink', t.ink),
          ('muted', t.muted),
          ('public', t.classColor('public')),
          ('private', t.classColor('private')),
          ('good', t.good),
          ('review', t.review),
          ('error', t.error),
        ]) {
          expect(
            ratio(c, on),
            greaterThanOrEqualTo(4.5),
            reason: '$what on $where, ${t.isDark ? 'dark' : 'light'}',
          );
        }
      }
      for (final c in [t.good, t.error]) {
        final row = over(c, 0.10, t.panel);
        expect(ratio(t.ink, over(c, 0.25, row)), greaterThanOrEqualTo(4.5));
      }
      expect(ratio(t.edge, t.panel), greaterThanOrEqualTo(3));
      expect(ratio(t.focus, t.panel), greaterThanOrEqualTo(3));
    }
  });

  test('where the tests run by themselves, those with a real sc do too', () {
    // Skipped there, nobody would see that they are.
    if (Platform.environment['CI'] == null) return;
    final sc = Platform.environment['SC_BIN'] ?? '';
    expect(File(sc).existsSync(), isTrue, reason: 'SC_BIN names no sc: "$sc"');
  });

  // The same jobs with a real `sc`, when SC_BIN points at one.
  group('with a real sc', () {
    final sc = Platform.environment['SC_BIN'] ?? '';
    late Directory dir;

    String run(List<String> a, {bool fails = false}) {
      final r = Process.runSync(
        sc,
        a,
        workingDirectory: dir.path,
        environment: {'SC_PERSON': 'tester'},
      );
      expect(r.exitCode == 0, !fails, reason: '$a: ${r.stderr}');
      return r.stdout as String;
    }

    void put(String path, String text) => File('${dir.path}/$path')
      ..createSync(recursive: true)
      ..writeAsStringSync(text);

    setUp(() {
      dir = Directory.systemTemp.createTempSync('sc-app-');
      run(['init']);
      put('.sc-visibility', 'public **\nprivate plans/**\n');
      put('src/a.txt', 'one\ntwo\nthree\n');
      run(['commit', '-m', 'first']);
    });
    tearDown(() => dir.deleteSync(recursive: true));

    Future<ChangesModel> model([String inside = '']) async {
      final m = ChangesModel(
        CliScSource(sc: sc, repo: '${dir.path}$inside'),
        clock: slowly(),
      );
      await m.refresh();
      expect(m.error, isNull);
      return m;
    }

    Future<void> read(ChangesModel m, void Function() ask) async {
      ask();
      for (var i = 0; i < 500 && m.lines == null; i++) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    }

    test('read, commit, look back, undo and redo', () async {
      put('src/a.txt', 'one\n2\nthree\n');
      put('src/-dash and space.txt', 'new\n');
      // Started in a folder inside the repository: paths still fit.
      final m = await model('/src');
      expect(m.status!.changes.map((c) => c.path), [
        'src/-dash and space.txt',
        'src/a.txt',
      ]);
      await read(m, () => m.select('src/a.txt'));
      expect(m.lines!.map((l) => '${l.mark}${l.text}'), [
        ' one',
        '-two',
        '+2',
        ' three',
      ]);
      await read(m, () => m.select('src/-dash and space.txt'));
      expect(m.lines!.single.text, 'new');

      m.typeMessage('--second\n\nwith a body');
      await m.commit();
      expect((m.error, m.message), (null, ''));
      expect(m.commits.first.message, '--second\n\nwith a body');
      await m.showCommit(m.commits.first.id);
      expect(m.detail!.changes, hasLength(2));
      await read(m, () => m.showFile('src/a.txt'));
      expect((m.added, m.removed), (1, 1));

      expect(m.undoWords, 'Undo last commit');
      await m.undo();
      expect(m.commits.single.message, 'first');
      expect(m.status!.changes, hasLength(2));
      expect(m.undoWords, 'Redo');
      expect(m.message, startsWith('--second'));
      await m.undo();
      expect(m.commits, hasLength(2));
      expect(m.status!.changes, isEmpty);
      expect((m.error, m.message), (null, ''));
      expect(m.notice, 'Brought back what was undone.');
      // And from here on again: it is the commit that can be undone now.
      for (var i = 0; i < 2; i++) {
        expect(m.undoWords, 'Undo last commit');
        await m.undo();
        expect((m.commits.length, m.undoWords), (1, 'Redo'));
        expect(m.notice, startsWith('The last commit is undone.'));
        await m.undo();
        expect(m.commits, hasLength(2));
      }
    });

    test('a private file without the vault', () async {
      put('src/a.txt', 'changed\n');
      put('plans/next.md', 'a plan\n');
      final m = await model();
      m.typeMessage('second');
      await m.commit();
      expect(m.canSkipPrivate, isTrue, reason: m.error);
      await m.commit(skipPrivate: true);
      expect(m.error, isNull);
      expect(m.status!.changes.single.path, 'plans/next.md');

      // Offered only while there is a private file to leave out.
      m.typeMessage('third');
      await m.commit();
      expect(m.canSkipPrivate, isTrue);
      File('${dir.path}/plans/next.md').deleteSync();
      put('src/a.txt', 'changed again\n');
      await m.refreshQuietly();
      expect(m.canSkipPrivate, isFalse);
    }, skip: _vault);

    test('a merge that clashes, settled and left', () async {
      run(['switch', '-c', 'topic']);
      put('src/a.txt', 'one\nTOPIC\nthree\n');
      run(['commit', '-m', 'topic side']);
      run(['switch', 'main']);
      put('src/a.txt', 'one\nMAIN\nthree\n');
      run(['commit', '-m', 'main side']);
      run(['merge', 'topic'], fails: true);

      var m = await model();
      expect(m.status!.merging, 'topic');
      expect(m.conflicts.single.regions.single.theirs, 'TOPIC\n');
      expect(m.conflicts.single.theirsBy, ['tester: topic side']);
      m.abortMerge();
      await m.abortMergeYes();
      expect((m.error, m.status!.merging), (null, null));

      run(['merge', 'topic'], fails: true);
      m = await model();
      await read(m, () => m.select('src/a.txt'));
      await m.resolve('both');
      expect(m.error, isNull);
      expect(m.conflicts, isEmpty);
      expect(m.message, 'Merge topic into main');
      await m.commit();
      expect(m.error, isNull);
      expect(
        File('${dir.path}/src/a.txt').readAsStringSync(),
        'one\nMAIN\nTOPIC\nthree\n',
      );
      expect(m.undoWords, 'Undo last merge');
    });

    test('leaving a merge says what stays', () async {
      run(['switch', '-c', 'topic']);
      put('src/a.txt', 'TOPIC\n');
      put('src/new.txt', 'theirs\n');
      run(['commit', '-m', 'topic side']);
      run(['switch', 'main']);
      put('src/a.txt', 'MAIN\n');
      run(['commit', '-m', 'main side']);
      run(['merge', 'topic'], fails: true);
      put('src/new.txt', 'and mine\n');
      final m = await model();
      m.abortMerge();
      await m.abortMergeYes();
      // Edited, and in no commit.
      expect(m.changes.single.path, 'src/new.txt');
      expect(m.notice, contains('still here, under Changes'));
    });

    /// `main` and `topic` both changed a file, and `topic` is half merged.
    void clashing([String path = 'src/a.txt']) {
      run(['switch', '-c', 'topic']);
      put(path, 'one\nTOPIC\nthree\n');
      run(['commit', '-m', 'topic side']);
      run(['switch', 'main']);
      put(path, 'one\nMAIN\nthree\n');
      run(['commit', '-m', 'main side']);
      run(['merge', 'topic'], fails: true);
    }

    String text() => File('${dir.path}/src/a.txt').readAsStringSync();

    test('a merge settled by hand is committed as it is', () async {
      clashing();
      put('src/a.txt', 'one\nBOTH, BY HAND\nthree\n');
      final m = await model();
      expect((m.conflicts.length, m.waiting), (1, 0));
      expect(m.message, 'Merge topic into main');
      // A side chosen now would throw that away, so it asks.
      await read(m, () => m.select('src/a.txt'));
      await m.resolve('ours');
      expect(m.confirmingTake, 'ours');
      expect(text(), contains('BY HAND'));
      m.takeNo();
      await m.commit();
      expect((m.error, m.notice), (null, 'Merged topic into main.'));
      expect(text(), 'one\nBOTH, BY HAND\nthree\n');
    });

    test('an edit that the screen has not seen yet is not replaced', () async {
      clashing();
      final m = await model();
      await read(m, () => m.select('src/a.txt'));
      put('src/a.txt', 'one\nBY HAND, JUST NOW\nthree\n');
      await m.resolve('ours');
      expect(m.error, contains('was edited since you last looked'));
      expect(text(), contains('JUST NOW'));
      await m.resolve('ours');
      await m.takeYes();
      expect((m.error, m.waiting), (null, 0));
      expect(text(), 'one\nMAIN\nthree\n');
    });

    test('an edit after the question is asked about again', () async {
      clashing();
      put('src/a.txt', 'by hand\n');
      final m = await model();
      await read(m, () => m.select('src/a.txt'));
      await m.resolve('ours');
      put('src/a.txt', 'by hand\nand an hour more\n');
      // The window is looked at again: the question is still the old one.
      await m.refreshQuietly();
      await m.takeYes();
      expect(m.error, contains('was edited since you last looked'));
      expect(text(), contains('hour more'));
      expect(m.confirmingTake, isNull);
      await m.resolve('ours');
      await m.takeYes();
      expect((m.error, text()), (null, 'one\nMAIN\nthree\n'));
    });

    test('nothing is done to another merge than the one shown', () async {
      run(['switch', '-c', 'other']);
      put('src/a.txt', 'one\nOTHER\nthree\n');
      run(['commit', '-m', 'other side']);
      run(['switch', 'main']);
      clashing();
      Future<ChangesModel> behind(void Function(ChangesModel m) ask) async {
        run(['merge', '--abort']);
        run(['merge', 'topic'], fails: true);
        final m = await model();
        await read(m, () => m.select('src/a.txt'));
        ask(m);
        run(['merge', '--abort']);
        run(['merge', 'other'], fails: true);
        return m;
      }

      final m = await behind((m) => m.abortMerge());
      put('src/a.txt', 'settled by hand\n');
      await m.abortMergeYes();
      expect(m.error, contains('another merge'));
      expect((text(), m.status!.merging), ('settled by hand\n', 'other'));

      final n = await behind((_) {});
      final was = text();
      await n.resolve('theirs');
      expect(n.error, contains('another merge'));
      expect((text(), n.waiting), (was, 1));
    });

    test('nor to the same branch with other work on it', () async {
      clashing();
      final m = await model();
      await read(m, () => m.select('src/a.txt'));
      run(['merge', '--abort']);
      run(['switch', 'topic']);
      put('src/a.txt', 'one\nOTHER\nthree\n');
      run(['commit', '-m', 'other']);
      run(['switch', 'main']);
      run(['merge', 'topic'], fails: true);
      final was = text();
      await m.resolve('theirs');
      expect(m.error, contains('another merge'));
      expect(text(), was);
      await m.resolve('theirs');
      expect((m.error, text()), (null, 'one\nOTHER\nthree\n'));
    });

    test('a file written twice has another stamp', () async {
      final source = CliScSource(sc: sc, repo: '${dir.path}/src');
      await source.status();
      final was = await source.stamp('src/a.txt');
      expect(await source.stamp('src/a.txt'), was);
      put('src/a.txt', 'longer than before, and later\n');
      expect(await source.stamp('src/a.txt'), isNot(was));
      expect(await source.stamp('src/none'), isNot(was));
    });

    test('a clash in the rules themselves says what to do', () async {
      run(['switch', '-c', 'topic']);
      put('.sc-visibility', 'public **\nprivate plans/**\nprivate a/**\n');
      run(['commit', '-m', 'topic side']);
      run(['switch', 'main']);
      put('.sc-visibility', 'public **\nprivate plans/**\nprivate b/**\n');
      run(['commit', '-m', 'main side']);
      run(['merge', 'topic'], fails: true);
      final m = ChangesModel(CliScSource(sc: sc, repo: dir.path));
      await m.refresh();
      expect(m.error, contains('sc resolve --take ours .sc-visibility'));
      expect(m.error, contains('sc merge --abort'));
      // No marks, and still no rules: then `sc` says what is wrong.
      final marked = File('${dir.path}/.sc-visibility').readAsStringSync();
      put('.sc-visibility', 'open **\n');
      await m.refresh();
      expect(m.error, contains('unknown class'));
      put('.sc-visibility', marked);
      // And that is so.
      run(['resolve', '--take', 'ours', '.sc-visibility']);
      expect(run(['status']), contains('merging'));
      await m.refresh();
      expect((m.error, m.status!.merging), (null, 'topic'));

      // Rules that are wrong for another reason are said by `sc`.
      put('.sc-visibility', 'open **\n');
      await m.refresh();
      expect(m.error, contains('unknown class'));
    });

    test('what a person has to agree to names the command', () async {
      put('.sc-visibility', 'public **\nprivate plans/**\nprivate art/**\n');
      run(['commit', '-m', 'close art']);
      final m = await model();
      await m.undo();
      expect(m.error, contains('in a terminal: sc undo --allow-exposure'));
      put('.sc-visibility', 'public **\nprivate plans/**\n');
      put('art/a.txt', 'a\n');
      await m.refresh();
      m.typeMessage('open it');
      await m.commit();
      expect(
        m.error,
        contains('in a terminal: sc commit -m "…" --allow-exposure'),
      );
      expect((m.commits.length, m.message), (2, 'open it'));
    });

    test('agreeing without the private files names that too', () async {
      put('.sc-visibility', 'public **\nprivate plans/**\nprivate art/**\n');
      run(['commit', '-m', 'close art']);
      put('.sc-visibility', 'public **\nprivate plans/**\n');
      put('art/a.txt', 'a\n');
      final m = await model();
      m.typeMessage('open it');
      await m.commit(skipPrivate: true);
      expect(m.error, contains('--allow-exposure --skip-private'));
    });

    test('a name that looks like an option is settled too', () async {
      clashing('--take');
      final m = await model();
      await read(m, () => m.select('--take'));
      await m.resolve('theirs');
      expect(m.error, isNull);
      expect(m.waiting, 0);
    });

    test('a file both sides moved can be settled here', () async {
      const held = 'long enough to be known again after a move';
      void move(String to) {
        File('${dir.path}/src/m.txt').deleteSync();
        put(to, held);
        run(['commit', '-m', to]);
      }

      put('src/m.txt', held);
      run(['commit', '-m', 'm']);
      run(['switch', '-c', 'topic']);
      move('src/theirs.txt');
      run(['switch', 'main']);
      move('src/ours.txt');
      run(['merge', 'topic'], fails: true);
      final m = await model();
      expect(m.changes.first.path, 'src/m.txt');
      expect(m.waiting, 1);
      await read(m, () => m.select('src/m.txt'));
      expect(m.lines, isEmpty);
      expect(m.error, isNull);
      expect(m.takes(m.shownConflict!), [('ours', 'Keep both copies')]);
      await m.resolve('ours');
      expect(m.notice, 'Kept both copies of src/m.txt.');
      await m.commit();
      expect((m.error, m.status!.merging), (null, null));
    });

    test('a file that came up since the last look is not committed', () async {
      put('src/a.txt', 'changed\n');
      final m = await model();
      m.typeMessage('second');
      put('src/new.txt', 'nobody saw this\n');
      await m.commit();
      expect(m.error, contains('last looked: src/new.txt.'));
      expect((m.commits.length, m.message), (1, 'second'));
      // Now it is listed.
      expect(m.changes.map((c) => c.path), contains('src/new.txt'));
      await m.commit();
      expect((m.error, m.notice), (null, 'Committed 2 files.'));
    });

    test('what became of a listed file since is not committed', () async {
      put('src/b.txt', 'b\n');
      run(['commit', '-m', 'b']);
      put('src/a.txt', 'changed\n');
      put('src/b.txt', 'changed\n');
      final m = await model();
      m.typeMessage('second');
      // Listed as changed, and deleted since.
      File('${dir.path}/src/b.txt').deleteSync();
      await m.commit();
      expect(m.error, contains('last looked: src/b.txt.'));
      // Its lines are open, and they are others now.
      await read(m, () => m.select('src/a.txt'));
      put('src/a.txt', 'changed again\n');
      await m.commit();
      expect(m.error, contains('last looked: src/a.txt.'));
      expect(m.commits, hasLength(2));
      expect(m.lines!.last.text, 'changed again');
      await m.commit();
      expect((m.error, m.commits.length), (null, 3));

      // The same names, but anyone could read one of them now.
      put('plans/x.md', 'x\n');
      await m.refresh();
      m.typeMessage('third');
      put('.sc-visibility', 'public **\n');
      await m.commit();
      expect(m.error, contains('plans/x.md'));
      expect(m.commits, hasLength(3));
    });

    test('nor a merge or a branch that is new', () async {
      put('src/a.txt', 'changed\n');
      final m = await model();
      m.typeMessage('second');
      run(['switch', '-c', 'fresh']);
      await m.commit();
      expect(m.error, contains('branch was changed'));
      expect((m.status!.branch, m.commits.length), ('fresh', 1));
    });

    test('who deleted a file is said, and so is deleting it', () async {
      run(['switch', '-c', 'topic']);
      File('${dir.path}/src/a.txt').deleteSync();
      run(['commit', '-m', 'topic deletes']);
      run(['switch', 'main']);
      put('src/a.txt', 'main keeps\n');
      run(['commit', '-m', 'main keeps']);
      run(['merge', 'topic'], fails: true);
      final m = await model();
      await read(m, () => m.select('src/a.txt'));
      final c = m.shownConflict!;
      expect(m.takes(c), [
        ('ours', 'Keep main'),
        ('theirs', 'Delete it, as topic did'),
      ]);
      // It is as it was here, so it is no change, and it did not move.
      expect(m.shownChange!.change, 'unchanged');
      await m.resolve('theirs');
      expect(m.notice, 'Deleted src/a.txt, as topic did.');
      expect(File('${dir.path}/src/a.txt').existsSync(), isFalse);
    });

    test('private files with nothing new do not stop a public one', () async {
      final safe = Directory.systemTemp.createTempSync('sc-app-vault-');
      addTearDown(() => safe.deleteSync(recursive: true));
      final vault = {
        'SC_PERSON': 'tester',
        'SC_VAULT_DIR': '${safe.path}/v',
        'SC_VAULT_KEY_FILE': '${safe.path}/k',
      };
      put('plans/next.md', 'a plan\n');
      for (final a in [
        ['key', 'new', '${safe.path}/k'],
        ['vault', 'init', '--recovery-out', '${safe.path}/r'],
        ['commit', '-m', 'plan'],
      ]) {
        final r = Process.runSync(
          sc,
          a,
          workingDirectory: dir.path,
          environment: vault,
        );
        expect(r.exitCode, 0, reason: '$a ${r.stderr}');
      }
      put('src/a.txt', 'changed\n');
      final m = await model();
      m.typeMessage('second');
      await m.commit();
      expect(m.canSkipPrivate, isTrue, reason: m.error);
      await m.commit(skipPrivate: true);
      expect((m.error, m.notice), (null, 'Committed 1 file.'));
    }, skip: _vault);

    test('undo waits for a merge that is new', () async {
      run(['switch', '-c', 'topic']);
      put('src/a.txt', 'TOPIC\n');
      run(['commit', '-m', 'topic side']);
      run(['switch', 'main']);
      put('src/a.txt', 'MAIN\n');
      run(['commit', '-m', 'main side']);
      final m = await model();
      expect(m.undoWords, 'Undo last commit');
      run(['merge', 'topic'], fails: true);
      await m.undo();
      expect(m.error, contains('changed since you last looked'));
      expect(m.status!.merging, 'topic');
    });

    test('undo leaves alone what it did not offer', () async {
      put('src/a.txt', 'changed\n');
      run(['commit', '-m', 'second']);
      final m = await model();
      run(['undo']);
      await m.undo();
      expect(m.error, contains('nothing was undone'));
      expect((m.commits.length, m.undoWords), (1, 'Redo'));
      // Another branch was made since: a redo would empty it.
      run(['switch', '-c', 'fresh']);
      await m.undo();
      expect(m.error, contains('nothing was undone'));
      expect((m.status!.branch, m.commits.length), ('fresh', 1));
    });

    test('a public file that may name a server is pointed out', () async {
      put('src/a.txt', 'connect to 8.8.4.17 first\n');
      final m = await model();
      m.typeMessage('second');
      await m.commit();
      expect((m.error, m.look), (null, true));
      expect(m.notice, contains('look at src/a.txt'));
    });

    test('a message too long for the system says so', () async {
      put('src/a.txt', 'changed\n');
      final m = await model();
      m.typeMessage('x' * 300000);
      await m.commit();
      expect(m.error, 'That is too long to pass to sc. Make it shorter.');
      expect(m.message, hasLength(300000));
    });
  }, skip: Platform.environment['SC_BIN'] == null ? 'set SC_BIN' : false);
}

/// Refuses a commit with private files, as `sc` does without the vault.
class _NoVault extends FakeScSource {
  _NoVault(FakeScSource from)
    : super(
        statusValue: from.statusValue,
        commits: from.commits,
        moves: from.moves,
      );
  @override
  Future<Committed> commit(String message, {bool skipPrivate = false}) {
    if (skipPrivate) return super.commit(message, skipPrivate: true);
    throw const ScError(
      'commit',
      2,
      'sc: 1 private file(s) need the vault: set SC_VAULT_DIR, or pass '
          '--skip-private to leave them out of this commit',
    );
  }
}
