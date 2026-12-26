// Agent-driven tests: find controls by semantics id, act, check the state
// dump and the event log. No pixels.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:ui' show Tristate;

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart' show Screen;
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/parts.dart';
import 'package:sc_app/sc_source.dart';
import 'package:sc_app/theme.dart';

import 'helpers.dart' show slowly;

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

/// The largest difference in one channel, 0 to 1.
double colorGap(Color a, Color b) =>
    [(a.r - b.r).abs(), (a.g - b.g).abs(), (a.b - b.b).abs()].reduce(math.max);

/// Wide enough for the lists and what is open side by side.
void wideWindow(WidgetTester tester) {
  tester.view.physicalSize = const Size(1204, 700);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.reset);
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
      'state', // its lines are read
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
    wideWindow(tester);
    final m = ChangesModel(fake(), clock: fixedClock);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    m.select('a.txt');
    await tester.pumpAndSettle();
    FontWeight? weight(String path) => tester
        .widget<Text>(
          find.descendant(
            of: find.bySemanticsIdentifier('change:$path'),
            matching: find.text(path),
          ),
        )
        .style
        ?.fontWeight;
    expect(weight('a.txt'), FontWeight.w700);
    expect(weight('notes/plan.md'), isNull);
  });

  /// [n] changed files, `f0` up.
  FakeScSource many(int n) => FakeScSource(
    statusValue: Status(
      branch: 'main',
      head: null,
      merging: null,
      changes: [
        for (var i = 0; i < n; i++)
          Change(path: 'f$i', change: 'added', visibility: 'public'),
      ],
    ),
    commits: fake().commits,
  );

  Future<ChangesModel> show(WidgetTester tester, int n, Size size) async {
    addTearDown(tester.view.reset);
    tester.view.devicePixelRatio = 1;
    tester.view.physicalSize = size;
    final m = ChangesModel(many(n), clock: fixedClock);
    await tester.pumpWidget(ScApp(key: UniqueKey(), model: m));
    await m.refresh();
    await tester.pumpAndSettle();
    return m;
  }

  Future<void> press(WidgetTester tester, LogicalKeyboardKey key) async {
    await tester.sendKeyEvent(key);
    await tester.pumpAndSettle();
  }

  // Edges blend a little with what is beside them.
  Matcher isColor(Color c) =>
      within(distance: 0.04, from: c, distanceFunction: colorGap);

  // The boxes for text scroll too, so not simply the first one.
  final changesScroll = find.descendant(
    of: find.byType(CustomScrollView).first,
    matching: find.byType(Scrollable),
  );
  ScrollPosition changesList(WidgetTester tester) =>
      tester.state<ScrollableState>(changesScroll).position;

  /// In a narrow window what is open covers the lists.
  Future<void> uncover(WidgetTester tester, Size size) async {
    if (size.width >= 900) return;
    await tester.tap(find.bySemanticsIdentifier('back'));
    await tester.pumpAndSettle();
  }

  // 1204 puts the panels' edges on whole pixels.
  for (final size in const [Size(1204, 700), Size(604, 700)]) {
    final layout = size.width < 900 ? 'stacked' : 'side by side';

    testWidgets('a long list builds only the rows near the screen, $layout', (
      tester,
    ) async {
      final handle = tester.ensureSemantics();
      final m = await show(tester, 5000, size);
      expect(find.text('added').evaluate().length, inInclusiveRange(6, 60));
      expect((m.dumpState()['changes']! as List).length, 5000);
      // The keyboard walks past the last row on screen.
      // Refresh, the message and the filter come first.
      for (var i = 0; i < 44; i++) {
        await press(tester, LogicalKeyboardKey.tab);
      }
      await press(tester, LogicalKeyboardKey.enter);
      expect(m.selected, 'f40');
      await uncover(tester, size);

      // An agent scrolls to a row, as the README says, and taps it by id.
      final row = find.bySemanticsIdentifier('change:f300');
      await tester.scrollUntilVisible(
        row,
        400,
        scrollable: changesScroll,
        maxScrolls: 10000,
      );
      await tester.tap(row);
      await tester.pumpAndSettle();
      expect(m.selected, 'f300');
      await uncover(tester, size);

      final list = changesList(tester);
      list.jumpTo(list.maxScrollExtent);
      await tester.pumpAndSettle();
      await tester.tap(find.bySemanticsIdentifier('change:f4999'));
      await tester.pumpAndSettle();
      expect(m.selected, 'f4999');
      await uncover(tester, size);
      expect(find.text('added').evaluate().length, lessThan(60));
      expect(find.text('first'), findsOneWidget); // History
      handle.dispose();
    });

    testWidgets('the keyboard only reaches what is on screen, $layout', (
      tester,
    ) async {
      for (final n in [0, 3]) {
        final m = await show(tester, n, size);
        String? at() {
          String? id;
          void visit(SemanticsNode node) {
            final d = node.getSemanticsData();
            if (d.flagsCollection.isFocused == Tristate.isTrue) {
              id = d.identifier;
            }
            node.visitChildren((c) {
              visit(c);
              return true;
            });
          }

          visit(
            tester
                .binding
                .renderViews
                .first
                .owner!
                .semanticsOwner!
                .rootSemanticsNode!,
          );
          return id;
        }

        final handle = tester.ensureSemantics();
        await tester.pump();
        final seen = <String?>[];
        final want = [
          'refresh',
          if (n > 0) 'message', // nothing to say about no changes
          for (var i = 0; i < n; i++) 'change:f$i',
          'commit:8def2f8eb675',
        ];
        // One more goes round to the first: nothing hidden sits between.
        for (var i = 0; i < want.length + 1; i++) {
          await press(tester, LogicalKeyboardKey.tab);
          seen.add(at());
        }
        expect(seen, [...want, 'refresh']);
        handle.dispose();
        m.dispose();
        await tester.pumpWidget(const SizedBox());
      }
    });

    testWidgets('a focused row keeps focus when it scrolls away, $layout', (
      tester,
    ) async {
      final m = await show(tester, 5000, size);
      for (var i = 0; i < 9; i++) {
        await press(tester, LogicalKeyboardKey.tab);
      }
      final list = changesList(tester);
      list.jumpTo(list.maxScrollExtent);
      await tester.pumpAndSettle();
      await press(tester, LogicalKeyboardKey.enter);
      expect(m.selected, 'f5');

      if (size.width < 900) {
        // What opened took the keyboard, so the far row is let go; going
        // back finds the list where it was, and nothing to trip over.
        final at = list.pixels;
        await uncover(tester, size);
        expect(changesList(tester).pixels, at);
        expect(m.selected, isNull);
        return;
      }

      // Kept only while it has the focus.
      final f5 = find.bySemanticsIdentifier('change:f5', skipOffstage: false);
      expect(f5, findsOneWidget);
      FocusManager.instance.primaryFocus!.unfocus();
      await tester.pumpAndSettle();
      expect(f5, findsNothing);
    });

    testWidgets('a panel is a box with round corners and one line, $layout', (
      tester,
    ) async {
      Future<Color Function(double, double)> pixels() async {
        final layer = tester.binding.renderViews.first.debugLayer!;
        final data = (await tester.runAsync(() async {
          final image = await (layer as OffsetLayer).toImage(
            Offset.zero & size,
          );
          final bytes = await image.toByteData();
          image.dispose();
          return bytes!;
        }))!;
        return (double x, double y) {
          final i = (y.toInt() * size.width.toInt() + x.toInt()) * 4;
          return Color.fromARGB(
            data.getUint8(i + 3),
            data.getUint8(i),
            data.getUint8(i + 1),
            data.getUint8(i + 2),
          );
        };
      }

      addTearDown(tester.platformDispatcher.clearPlatformBrightnessTestValue);
      await show(tester, 5000, size);
      final list = changesList(tester);
      final box = tester.getRect(find.byType(Box).first);
      for (final t in [Tokens.light, Tokens.dark]) {
        // Changing the colours in place repaints the box.
        tester.platformDispatcher.platformBrightnessTestValue = t.isDark
            ? Brightness.dark
            : Brightness.light;
        // Wherever its list is scrolled to, the box stays whole.
        for (final to in [0.0, 100000.0, list.maxScrollExtent]) {
          list.jumpTo(to);
          await tester.pumpAndSettle();
          final at = await pixels();
          Color edge(double dx, double dy) => at(box.left + dx, box.top + dy);
          final w = box.width - 1, h = box.height - 1;
          for (final (dx, dy) in [(0.0, 0.0), (w, 0.0), (0.0, h), (w, h)]) {
            expect(edge(dx, dy), isColor(t.ground), reason: 'corner $dx,$dy');
          }
          for (final (dx, dy) in [(w / 2, 0.0), (w / 2, h), (0.0, h / 2)]) {
            expect(edge(dx, dy), isColor(t.line), reason: 'line $dx,$dy');
          }
          expect(edge(w, h / 2), isColor(t.line), reason: 'right line');
          expect(edge(w / 2, 4), isColor(t.panel), reason: 'inside');
          // Its rows are painted over it. The test font draws solid blocks.
          final word = tester.getRect(find.text('added').at(2)).center;
          expect(at(word.dx, word.dy), isColor(t.muted), reason: 'a row');
        }
      }

      // A short list has a box that ends with it, and History comes next.
      await show(tester, 2, size);
      final short = tester.getRect(find.byType(Box).first);
      final last = tester.getRect(find.bySemanticsIdentifier('change:f1'));
      expect(short.bottom - last.bottom, inInclusiveRange(4, 12));
      expect(
        tester.getRect(find.byType(Box).at(1)).top - short.bottom,
        inInclusiveRange(12, 16),
      );
    });

    testWidgets('titles are headings and no row is cut, $layout', (
      tester,
    ) async {
      final handle = tester.ensureSemantics();
      addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
      for (final scale in [1.0, 2.0]) {
        tester.platformDispatcher.textScaleFactorTestValue = scale;
        // The test font is wide: at 604 and double size the top bar is full.
        await show(tester, 2, Size(math.max(size.width, 880), 700));
        for (final title in ['Changes', 'History']) {
          expect(
            tester.getSemantics(find.text(title)),
            isSemantics(label: title, isHeader: true),
          );
        }
        // The longest word `sc` uses for a change is not cut, nor in a row
        // too low for it. Twice as large, this font, with letters as wide as
        // they are high, leaves room for a shorter one only.
        final said = scale == 1 ? 'reclassified' : 'modified';
        await tester.pumpWidget(const SizedBox());
        final long = ChangesModel(
          FakeScSource(
            statusValue: Status(
              branch: 'main',
              head: null,
              merging: null,
              changes: [Change(path: 'f', change: said, visibility: 'public')],
            ),
          ),
          clock: fixedClock,
        );
        await tester.pumpWidget(ScApp(key: UniqueKey(), model: long));
        await long.refresh();
        await tester.pumpAndSettle();
        final row = tester.getSize(find.bySemanticsIdentifier('change:f'));
        final drawn = tester.renderObject<RenderParagraph>(find.text(said));
        final word = TextPainter(
          text: drawn.text,
          textDirection: TextDirection.ltr,
          textScaler: TextScaler.linear(scale),
        )..layout();
        expect(drawn.size.width, greaterThanOrEqualTo(word.width));
        expect(row.height, greaterThanOrEqualTo(word.height + 14));
        word.dispose();
      }
      handle.dispose();
    });
  }

  test('a folder that is not there is not blamed on sc', () async {
    final m = ChangesModel(
      CliScSource(sc: Platform.resolvedExecutable, repo: '/no/such/folder'),
    );
    await m.refresh();
    expect(m.error, 'There is no folder /no/such/folder.');
  });

  group('sc that cannot be read becomes words, not a crash', () {
    test('no such program', () async {
      expect(
        await errorFrom('/no/such/sc'),
        allOf(startsWith('Could not run /no'), contains('Put it beside')),
      );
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
      expect((d.sc, d.repo), ('sc', null));
      expect((d.agent, d.dumpState), (false, false));
      final o = parse(['--agent', '--repo', 'r', '--dump-state', '--sc', 's']);
      expect((o.sc, o.repo, o.agent, o.dumpState), ('s', 'r', true, true));
      expect(parse([], env: {'SC_BIN': 'e'}).sc, 'e');
      expect(parse(['--sc', 's'], env: {'SC_BIN': 'e'}).sc, 's');
    });
    test('ways count from where the app was started, wherever it is then', () {
      final here = Directory.current.path, temp = Directory.systemTemp.path;
      Options o(List<String> a) => parse(a).fromHere();
      expect(o(['--sc', './sc']).sc, startsWith(here));
      expect(o(['--sc', r'bin\sc.exe']).sc, startsWith(here));
      expect(o(['--repo', 'r']).repo, allOf(startsWith(here), endsWith('r')));
      expect(o(['--repo', temp, '--sc', '$temp/sc']).repo, temp);
      expect(o(['--sc', '$temp/sc']).sc, '$temp/sc');
      final d = o(['--agent', '--screen', 'agents']);
      expect((d.sc, d.repo, d.agent), ('sc', null, true));
      expect((d.dumpState, d.screen), (false, Screen.agents));
      expect(o(['--dump-state']).dumpState, isTrue);
    });
    test('the app leaves the folder it was started in, and knows the way', () {
      final before = Directory.current;
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      final own = Directory('${dir.path}/own')..createSync();
      final from = Directory('${dir.path}/from')..createSync();
      addTearDown(() {
        Directory.current = before;
        dir.deleteSync(recursive: true);
      });
      Directory.current = from;
      final o = setOut(['--repo', 'r', '--sc', './sc'], const {}, own);
      String real(String path) => Directory(path).resolveSymbolicLinksSync();
      expect(real(Directory.current.path), real(own.path));
      // Windows deletes no folder that a program is in.
      from.deleteSync();
      for (final way in [o.repo!, o.sc!]) {
        expect(way, matches(RegExp(r'[/\\]from[/\\]')));
      }
    });
    test('a missing value or an unknown option is refused', () {
      expect(() => parse(['--repo']), refused);
      expect(() => parse(['--repo', '--agent']), refused);
      expect(() => parse(['--agnet']), refused);
    });
    test('Windows never falls back to its own sc', () {
      expect(parse([], windows: true).sc, isNull);
      expect(parse([], env: {'SC_BIN': ''}, windows: true).sc, isNull);
      expect(parse([], env: {'SC_BIN': 'e'}, windows: true).sc, 'e');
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
  });

  test('the program reads from the sc it was given, or from none', () {
    Options o({required bool windows, List<String> args = const []}) =>
        Options.parse(args, const {}, windows: windows);
    expect(sourceFor(o(windows: true).sc, 'r'), isA<NoScSource>());
    final given = sourceFor(o(windows: true, args: ['--sc', 'x']).sc, 'r');
    expect(given, isNot(isA<NoScSource>()));
    expect((given.sc, given.repo), ('x', 'r'));
    expect(sourceFor(o(windows: false).sc, 'r').sc, 'sc');
  });

  testWidgets('without an sc to run, the screen says what to do', (t) async {
    final m = ChangesModel(sourceFor(null, '.'), clock: fixedClock);
    await t.pumpWidget(ScApp(model: m));
    await m.refresh();
    await t.pumpAndSettle();
    expect(find.textContaining('Put it beside this program'), findsOne);
    expect(find.textContaining('Nothing could be read here'), findsOne);
    expect(find.textContaining('Press Refresh to read'), findsNothing);
    expect(m.dumpState()['error'], contains('Put it beside'));
  });

  testWidgets('the top bar fits a small screen: the name goes', (t) async {
    addTearDown(t.view.reset);
    t.view.devicePixelRatio = 1;
    final m = ChangesModel(fake(), clock: fixedClock);
    await t.pumpWidget(ScApp(model: m));
    await m.refresh();
    for (final (width, name) in [(320.0, findsNothing), (720.0, findsOne)]) {
      t.view.physicalSize = Size(width, 700);
      await t.pumpAndSettle();
      expect(t.takeException(), isNull);
      expect(find.text('SourceControl'), name);
      expect(find.bySemanticsIdentifier('refresh'), findsOne);
      expect(find.bySemanticsIdentifier('branch'), findsOne);
    }
  });

  testWidgets('a long badge is cut, a short one is not', (t) async {
    Future<Size> size(String text) async {
      await t.pumpWidget(
        Directionality(
          textDirection: TextDirection.ltr,
          child: Row(children: [Badge(text, const Color(0xFF000000))]),
        ),
      );
      expect(t.takeException(), isNull);
      return t.getSize(find.byType(Badge));
    }

    final short = await size('public');
    final long = await size('public ' * 40);
    expect(short.width, lessThan(200));
    expect(long, Size(200, short.height));
    expect(t.widget<Text>(find.byType(Text)).overflow, TextOverflow.ellipsis);
  });

  test('an agent hears when the first frame is there', () {
    final lines = <String>[];
    ChangesModel(fake(), clock: fixedClock, onEvent: lines.add).shown();
    expect(lines.single, contains('"event":"shown"'));
  });

  test('an agent hears when the app itself fails, and so does stderr', () {
    final lines = <String>[], before = FlutterError.onError;
    addTearDown(() => FlutterError.onError = before);
    var also = 0;
    FlutterError.onError = (_) => also++;
    listenForBreaks(
      ChangesModel(fake(), clock: fixedClock, onEvent: lines.add),
    );
    FlutterError.reportError(FlutterErrorDetails(exception: StateError('x')));
    expect(lines.single, contains('"event":"broken"'));
    expect(lines.single, contains('Bad state: x'));
    expect(also, 1);
  });

  testWidgets('an agent reads loading, selection and visibility by id', (
    tester,
  ) async {
    wideWindow(tester);
    final handle = tester.ensureSemantics();
    final source = SlowScSource();
    final m = ChangesModel(source, clock: slowly());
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
}
