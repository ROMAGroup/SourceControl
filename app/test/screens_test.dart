// Going between screens, and branches: by semantics id, checked in the state dump and in what `sc` was
// asked.
import 'dart:async';
import 'dart:collection';
import 'dart:io';
import 'dart:ui' show Tristate;

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_model.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/branches_model.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/parts.dart';
import 'package:sc_app/sc_source.dart';
import 'package:sc_app/theme.dart';

import 'helpers.dart';

const theirs = 'agent/robot-1222-aaaaaa';

void main() {
  Future<AppModel> open(
    WidgetTester tester, {
    Screen screen = Screen.changes,
    FakeScSource? repo,
    Size size = const Size(1204, 760),
    double text = 1,
  }) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    tester.platformDispatcher.textScaleFactorTestValue = text;
    addTearDown(tester.view.reset);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    final m = appOf(repo ?? repoOf(), screen: screen);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    return m;
  }

  Future<void> tap(WidgetTester tester, String id) async {
    await tester.tap(at(id));
    await tester.pumpAndSettle();
  }

  /// What is on screen is in the dump, whatever is open.
  void same(WidgetTester tester, AppModel m) {
    final ids = onScreen(tester);
    expect(dumped(m), containsAll(ids.tappable));
    expect(
      ids.all.difference({'folder', 'branch', 'error', 'notice', 'merge'}),
      dumped(m).difference({'merge'}),
    );
  }

  testWidgets('every screen says which repository and branch it is about', (
    tester,
  ) async {
    for (final s in Screen.values) {
      final m = await open(tester, screen: s);
      expect(find.text('one'), findsOneWidget, reason: s.name);
      expect(tester.getSemantics(at('folder')).label, 'Repository /games/one');
      expect(tester.getSemantics(at('branch')).label, 'Branch main');
      expect(m.dumpState()['folder'], '/games/one');
      expect(m.dumpState()['branch'], 'main');
    }
  });

  testWidgets('the keyboard stays on a tab, and Ctrl and a number go too', (
    tester,
  ) async {
    final m = await open(tester);
    // Refresh stands first when the tabs have a row of their own.
    for (final _ in ['refresh', ...Screen.values.take(3)]) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    }
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(m.screen, Screen.branches);
    // Still on Branches: one back is Changes.
    await tester.sendKeyDownEvent(LogicalKeyboardKey.shift);
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.shift);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(m.screen, Screen.changes);

    const digits = [
      LogicalKeyboardKey.digit1,
      LogicalKeyboardKey.digit2,
      LogicalKeyboardKey.digit3,
      LogicalKeyboardKey.digit4,
      LogicalKeyboardKey.digit5,
      LogicalKeyboardKey.digit6,
      LogicalKeyboardKey.digit7,
      LogicalKeyboardKey.digit8,
    ];
    for (final (i, s) in Screen.values.indexed) {
      await tester.sendKeyDownEvent(LogicalKeyboardKey.control);
      await tester.sendKeyEvent(digits[i]);
      await tester.sendKeyUpEvent(LogicalKeyboardKey.control);
      await tester.pumpAndSettle();
      expect(m.screen, s);
    }
  });

  testWidgets('a branch shows what it brings, and is merged', (tester) async {
    final repo = repoOf();
    final m = await open(tester, screen: Screen.branches, repo: repo);
    expect(find.text('you are here'), findsOneWidget);
    expect(find.text('can merge'), findsOneWidget);
    expect(find.text('clashes'), findsOneWidget);
    await tap(tester, 'on:$theirs');
    same(tester, m);
    expect(find.text('Merges into main without a clash.'), findsOneWidget);
    await tap(tester, 'file:src/menu.rs');
    same(tester, m);
    expect(find.textContaining('freeze', findRichText: true), findsOneWidget);
    final work = m.dumpState()['work']! as Map<String, Object?>;
    expect((work['open']! as Map)['added'], 1);
    expect(m.dumpState().toString(), isNot(contains('freeze')));
    await tap(tester, 'back');
    await tap(tester, 'merge');
    expect(repo.did, ['merge $theirs']);
    expect(m.branches.notice, startsWith('Merged $theirs into main.'));
    expect(m.screen, Screen.branches);
    same(tester, m);
    await tap(tester, 'back');
    expect(find.text('merged'), findsOneWidget);
  });

  testWidgets('a merge that clashes goes on where it is settled', (
    tester,
  ) async {
    final repo = repoOf();
    final m = await open(tester, screen: Screen.branches, repo: repo);
    await tap(tester, 'on:jump');
    expect(find.textContaining('Clashes with main in 1 file.'), findsOneWidget);
    repo.unsettled = const [
      Conflict(
        path: 'src/jump.rs',
        kind: 'text',
        regions: [Region(ours: 'a\n', theirs: 'b\n')],
        oursBy: [],
        theirsBy: [],
      ),
    ];
    await tap(tester, 'merge');
    expect(m.screen, Screen.changes);
    expect(find.textContaining('1 file needs a decision'), findsOneWidget);
  });

  testWidgets('a refused merge says why and leaves everything open', (
    tester,
  ) async {
    final repo = _Refuses();
    final m = await open(tester, screen: Screen.branches, repo: repo);
    await tap(tester, 'on:$theirs');
    await tap(tester, 'merge');
    expect(m.error, 'sc: main is protected');
    expect(m.branches.notice, isNull);
    expect(m.branches.selected, theirs);
    expect(at('merge'), findsOneWidget);
  });

  testWidgets('going to another branch, and to a new one', (tester) async {
    final repo = repoOf();
    final m = await open(tester, screen: Screen.branches, repo: repo);
    await tap(tester, 'on:jump');
    await tap(tester, 'switch');
    expect(repo.did, ['switch jump']);
    expect(m.dumpState()['branch'], 'jump', reason: 'the rail follows');
    expect(m.branches.isOpen, isFalse);

    await tap(tester, 'create-branch');
    expect(repo.did, hasLength(1), reason: 'it has no name yet');
    await tester.enterText(find.byType(EditableText), ' dash ');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(repo.did.last, 'switch --create dash');
    expect(m.branches.name, '');
    expect(m.dumpState()['branch'], 'dash');
  });

  testWidgets('a double click on a branch only opens it', (tester) async {
    tester.view.physicalSize = const Size(420, 700);
    tester.view.devicePixelRatio = 1;
    tester.platformDispatcher.textScaleFactorTestValue = 2;
    addTearDown(tester.view.reset);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    final repo = repoOf();
    var now = fixedClock();
    final m = AppModel(
      modelsOf(repo, clock: () => now),
      screen: Screen.branches,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    final row = tester.getRect(at('on:$theirs'));
    await m.branches.select(theirs);
    await tester.pumpAndSettle();
    final both = row.intersect(tester.getRect(at('merge')));
    expect(both.width > 0 && both.height > 0, isTrue);
    m.branches.back();
    await tester.pumpAndSettle();
    now = now.add(const Duration(seconds: 1));
    await tester.tapAt(both.center);
    await tester.pumpAndSettle();
    await tester.tapAt(both.center);
    await tester.pumpAndSettle();
    expect(m.branches.selected, theirs);
    expect(repo.did, isEmpty);
    // Nor does it go there, wherever that button is.
    await m.branches.go();
    expect(repo.did, isEmpty);
  });

  testWidgets('in a wide window a double click on a row leaves it open', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1280, 800);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    var now = fixedClock();
    final seen = <String>[];
    Future<void> check(
      Screen screen,
      FakeScSource repo,
      String row,
      String? Function(AppModel m) open,
    ) async {
      final m = AppModel(
        modelsOf(
          repo,
          clock: () => now,
          onEvent: seen.add,
          agents: FakeAgentsSource(
            runsValue: [
              AgentRun.fromJson(const {
                'id': 'r1',
                'harness': 'claude',
                'task': 'a task',
                'outcome': 'done',
                'branch': 'agent/r1',
                'base': 'aaaa',
                'private': false,
                'started': 1766383200,
              }),
            ],
          ),
        ),
        screen: screen,
      );
      await tester.pumpWidget(ScApp.all(key: UniqueKey(), app: m));
      await m.refresh();
      await tester.pumpAndSettle();
      final where = tester.getRect(at(row)).center;
      Future<void> press(int after) async {
        now = now.add(Duration(milliseconds: after));
        await tester.tapAt(where);
        await tester.pumpAndSettle();
      }

      await press(5000);
      expect(open(m), isNotNull, reason: row);
      seen.clear();
      await press(200);
      expect(open(m), isNotNull, reason: '$row, twice');
      expect(seen.single, allOf(contains('ignored'), contains(row)));
      // A press of its own closes it, and twice there leaves it closed.
      await press(1000);
      expect(open(m), isNull, reason: '$row, later');
      await press(200);
      expect(open(m), isNull, reason: '$row, closed twice');
    }

    await check(
      Screen.branches,
      repoOf(),
      'on:$theirs',
      (m) => m.branches.selected,
    );
    await check(
      Screen.agents,
      repoOf(),
      AgentsModel.runId('r1'),
      (m) => m.agents.selected,
    );
    final first = Commit(
      id: 'c' * 64,
      message: 'First',
      by: 'sam',
      time: 1766383200,
    );
    final work = FakeScSource(
      statusValue: const Status(
        branch: 'main',
        head: 'aaaa',
        merging: null,
        root: '/games/one',
        changes: [
          Change(path: 'a.txt', change: 'modified', visibility: 'public'),
        ],
      ),
      commits: [first],
      details: {first.id: CommitDetail(commit: first, changes: const [])},
    );
    await check(
      Screen.changes,
      work,
      'change:a.txt',
      (m) => m.changes.selected,
    );
    await check(
      Screen.changes,
      work,
      ChangesModel.commitId(first.id),
      (m) => m.changes.openCommit,
    );
  });

  test('a branch that needs the vault says so, and is not merged', () async {
    final repo = repoOf()
      ..others = const [
        Forecast(branch: 'topic', tip: 'bbbb', outcome: 'needs-vault'),
      ];
    final m = appOf(repo, screen: Screen.branches);
    await m.refresh();
    await m.branches.select('topic');
    expect(m.branches.canMerge, isFalse);
    for (final way in [
      'sc private setup',
      'SC_VAULT_DIR',
      'sc private share',
    ]) {
      expect(m.branches.mergeWords, contains(way));
    }
    expect(
      m.branches.controls().map((c) => c.label),
      contains('topic, needs the vault'),
    );
    await m.branches.merge();
    expect(repo.did, isEmpty);
  });

  test('two names that differ in case are to be told apart first', () async {
    final repo = repoOf()
      ..others = const [
        Forecast(
          branch: 'topic',
          tip: 'bbbb',
          outcome: 'same-name',
          conflicts: ['New.txt', 'new.txt'],
        ),
      ];
    final m = appOf(repo, screen: Screen.branches);
    await m.refresh();
    await m.branches.select('topic');
    expect(m.branches.canMerge, isFalse);
    expect(m.branches.mergeWords, contains('New.txt and new.txt'));
    expect(m.branches.mergeWords, contains('Rename one of them'));
    expect(
      m.branches.controls().map((c) => c.label),
      contains('topic, needs a new name'),
    );
    await m.branches.merge();
    expect(repo.did, isEmpty);
  });

  for (final (outcome, badgeWords) in [
    ('needs-vault', 'needs the vault'),
    ('same-name', 'needs a new name'),
  ]) {
    testWidgets('$outcome is in the colour of what needs a look', (
      tester,
    ) async {
      tester.view.physicalSize = const Size(1204, 760);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.reset);
      final repo = repoOf()
        ..others = [
          Forecast(
            branch: 'topic',
            tip: 'bbbb',
            outcome: outcome,
            conflicts: const ['A', 'a'],
          ),
        ];
      final m = appOf(repo, screen: Screen.branches);
      await tester.pumpWidget(ScApp.all(app: m));
      await m.refresh();
      await m.branches.select('topic');
      await tester.pumpAndSettle();
      final badge = find.widgetWithText(Badge, badgeWords);
      expect(tester.widget<Badge>(badge).color, Tokens.light.review);
      final words = tester.widget<Text>(find.text(m.branches.mergeWords));
      expect(words.style!.color, Tokens.light.review);
    });
  }

  test('an error about a file goes with the file', () async {
    final repo = repoOf()..patches = _Broken();
    final m = appOf(repo, screen: Screen.branches);
    await m.refresh();
    await m.branches.select(theirs);
    await m.branches.showFile('src/menu.rs');
    expect(m.error, 'gone');
    m.branches.back();
    expect((m.branches.openFile, m.error), (null, null));
    await m.branches.showFile('src/menu.rs');
    expect(m.error, 'gone');
    await m.branches.select('jump');
    expect((m.branches.openFile, m.error), (null, null));
  });

  testWidgets('a double click on Merge only merges', (tester) async {
    tester.view.physicalSize = const Size(1204, 760);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final repo = repoOf();
    repo.others = [
      repo.others.first,
      const Forecast(
        branch: 'dash',
        tip: 'dddd',
        by: 'kim',
        base: 'aaaa',
        outcome: 'would-merge',
      ),
    ];
    var now = fixedClock();
    void later(int ms) => now = now.add(Duration(milliseconds: ms));
    final m = AppModel(
      modelsOf(repo, clock: () => now),
      screen: Screen.branches,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    // The second one, so that the notice of the first is there already.
    for (final id in ['on:$theirs', 'merge', 'on:dash']) {
      later(5000);
      await tap(tester, id);
    }
    later(5000);
    final p = tester.getCenter(at('merge'));
    await tester.tapAt(p);
    await tester.pumpAndSettle();
    later(300);
    await tester.tapAt(p);
    await tester.pumpAndSettle();
    expect(repo.did, ['merge $theirs', 'merge dash']);
    // Nor when that button is somewhere else.
    await m.branches.go();
    expect(repo.did, ['merge $theirs', 'merge dash']);
    later(1000);
    await m.branches.go();
    expect(repo.did.last, 'switch dash');
  });

  testWidgets('a double click on a Merge that is refused goes nowhere', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(1000, 700);
    tester.view.devicePixelRatio = 1;
    tester.platformDispatcher.textScaleFactorTestValue = 2;
    addTearDown(tester.view.reset);
    addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
    final repo = _Refuses();
    var now = fixedClock();
    final m = AppModel(
      modelsOf(repo, clock: () => now),
      screen: Screen.branches,
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.branches.select(theirs);
    await tester.pumpAndSettle();
    now = now.add(const Duration(seconds: 5));
    final p = tester.getCenter(at('merge'));
    await tester.tapAt(p);
    await tester.pumpAndSettle();
    expect(m.error, 'sc: main is protected');
    now = now.add(const Duration(milliseconds: 300));
    await tester.tapAt(p);
    await tester.pumpAndSettle();
    expect(repo.did, isEmpty);
  });

  test('an error goes with a file the branch has no more', () async {
    final repo = repoOf()..patches = _Broken();
    final m = appOf(repo, screen: Screen.branches);
    await m.refresh();
    await m.branches.select(theirs);
    await m.branches.showFile('src/menu.rs');
    expect(m.error, 'gone');
    repo.brings[theirs] = const [];
    await m.branches.refreshQuietly();
    expect((m.branches.openFile, m.error), (null, null));
  });

  testWidgets('Merge does not come where Switch was', (tester) async {
    final repo = repoOf();
    final m = appOf(repo, screen: Screen.branches);
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.branches.select(theirs);
    await tester.pumpAndSettle();
    final there = tester.getRect(at('switch'));
    m.branches.files = null;
    m.branches.typeName('x');
    await tester.pumpAndSettle();
    expect(at('merge'), findsNothing);
    expect(tester.getRect(at('switch')), there);
  });

  test('Back and a new branch are two presses', () async {
    final repo = repoOf();
    var now = fixedClock();
    final m = BranchesModel(repo, clock: () => now)..typeName('idea');
    await m.refresh();
    await m.select(theirs);
    now = now.add(const Duration(seconds: 1));
    m.back();
    await m.create();
    expect(repo.did, isEmpty);
    now = now.add(const Duration(seconds: 1));
    await m.create();
    expect(repo.did, isNotEmpty);
  });

  group('what changed since it was shown', () {
    late FakeScSource repo;
    late AppModel m;
    Future<void> ready(String branch) async {
      repo = repoOf();
      m = appOf(repo, screen: Screen.branches);
      await m.refresh();
      await m.branches.select(branch);
    }

    Status on(String branch, {String? merging}) => Status(
      branch: branch,
      head: 'aaaa',
      merging: merging,
      root: '/games/one',
      changes: const [],
    );

    test(
      'another branch here: nothing is merged into it, or made there',
      () async {
        await ready(theirs);
        repo.statusValue = on('jump');
        await m.branches.merge();
        expect(repo.did, isEmpty);
        expect(m.error, contains('You are now on jump, no longer on main'));
        await pumpEventQueue();
        expect(m.dumpState()['branch'], 'jump', reason: 'the rail too');
        repo.statusValue = on('main');
        m.branches.typeName('dash');
        await m.branches.create();
        expect(repo.did, isEmpty);
        expect(m.error, contains('nothing was made'));
        expect(m.branches.name, 'dash');
      },
    );

    test('new commits on it, or another outcome: not merged unseen', () async {
      for (final (tip, outcome) in [
        ('dddd', 'would-merge'),
        ('bbbb', 'would-conflict'),
      ]) {
        await ready(theirs);
        repo.others = [
          Forecast(branch: theirs, tip: tip, base: 'aaaa', outcome: outcome),
        ];
        await m.branches.merge();
        expect(repo.did, isEmpty);
        expect(m.error, contains('was changed since you last looked'));
        // It is read again by now.
        await m.branches.merge();
        expect(repo.did, ['merge $theirs']);
      }
    });

    test('nor is it when this branch has new commits', () async {
      await ready(theirs);
      final s = repo.statusValue;
      repo.statusValue = Status(
        branch: s.branch,
        head: 'eeee',
        merging: null,
        root: s.root,
        changes: s.changes,
      );
      await m.branches.merge();
      expect(repo.did, isEmpty);
      expect(m.error, contains('or main was changed since you last looked'));
      await m.branches.merge();
      expect(repo.did, ['merge $theirs']);
    });

    test(
      'files that cannot be read: it says why, and merges nothing',
      () async {
        repo = _NoFiles();
        m = appOf(repo, screen: Screen.branches);
        await m.refresh();
        final reading = m.branches.select(theirs);
        expect(m.branches.canMerge, isFalse, reason: 'nothing is shown yet');
        await reading;
        expect(m.branches.mergeWords, 'a file is damaged');
        await m.branches.merge();
        expect(repo.did, isEmpty);
      },
    );

    test('a second press after another branch was found here', () async {
      repo = repoOf();
      var now = fixedClock();
      m = AppModel(modelsOf(repo, clock: () => now), screen: Screen.branches);
      await m.refresh();
      await m.branches.select(theirs);
      now = now.add(const Duration(seconds: 1));
      repo.statusValue = on('dash');
      await m.branches.merge();
      expect(m.error, contains('no longer on main'));
      await m.branches.merge();
      expect(repo.did, isEmpty);
    });

    test('a commit made while it is read is shown, or not merged', () async {
      repo = _CommitBetween();
      m = appOf(repo, screen: Screen.branches);
      await m.refresh();
      await m.branches.select(theirs);
      final seen = {for (final c in m.branches.files!) c.path};
      expect(seen, isNot(contains('secret.txt')));
      final work = m.dumpState()['work']! as Map;
      expect(work['from'], isNotNull);
      await m.branches.merge();
      expect(repo.did, isEmpty);
      expect(m.branches.files!.map((c) => c.path), contains('secret.txt'));
      // An open file is that commit's too.
      await m.branches.showFile('secret.txt');
      final open = (m.dumpState()['work']! as Map)['open'] as Map;
      expect((open['read'] as List).last, 'dddd');
    });

    test('what is done here is on the other screen, slow or not', () async {
      for (final (act, did, branch, merging) in [
        ((BranchesModel b) => b.go(), 'switch jump', 'jump', null),
        ((BranchesModel b) => b.merge(), 'merge jump', 'main', 'jump'),
        (
          (BranchesModel b) => (b..typeName('dash')).create(),
          'switch --create dash',
          'dash',
          null,
        ),
      ]) {
        final slow = _SlowLog();
        repo = slow;
        m = appOf(repo, screen: Screen.branches);
        await m.refresh();
        await m.branches.select('jump');
        slow.gate = Completer();
        final reading = m.refresh();
        await pumpEventQueue();
        expect(m.changes.loading, isTrue);
        await act(m.branches);
        expect(repo.did, [did]);
        slow.gate!.complete();
        await reading;
        await pumpEventQueue();
        final now = m.changes.status!;
        expect((now.branch, now.merging), (branch, merging), reason: did);
        expect(m.dumpState()['branch'], branch);
      }
    });

    test('after a merge its commits are in the history', () async {
      await ready(theirs);
      final before = repo.logs;
      await m.branches.merge();
      await pumpEventQueue();
      expect(repo.logs, greaterThan(before));
      expect(m.screen, Screen.branches);

      // Also when an older read of it was still going on.
      final slow = _SlowLog();
      m = appOf(slow, screen: Screen.branches);
      await m.refresh();
      await m.branches.select(theirs);
      slow.gate = Completer();
      final reading = m.refresh();
      await pumpEventQueue();
      final old = slow.logs;
      await m.branches.merge();
      expect(slow.did, ['merge $theirs']);
      slow.gate!.complete();
      await reading;
      await pumpEventQueue();
      expect(slow.logs, old + 2, reason: 'the old one, and one after it');
    });

    test('an open file is of the commit that is shown', () async {
      final slow = _SlowLog();
      m = appOf(slow, screen: Screen.branches);
      await m.refresh();
      await m.branches.select(theirs);
      slow.others = const [
        Forecast(
          branch: theirs,
          tip: 'dddd',
          base: 'aaaa',
          outcome: 'would-merge',
        ),
      ];
      await m.branches.showFile('src/menu.rs');
      expect(slow.patchesOf, ['bbbb']);
    });

    test('why it cannot be merged is said', () async {
      m = appOf(_NoForecast(), screen: Screen.branches);
      await m.refresh();
      await m.branches.select(theirs);
      expect(m.branches.mergeWords, 'its commit is damaged');
    });

    test('a second press right after that does not merge either', () async {
      repo = repoOf();
      var now = fixedClock();
      m = AppModel(modelsOf(repo, clock: () => now), screen: Screen.branches);
      await m.refresh();
      await m.branches.select(theirs);
      now = now.add(const Duration(seconds: 1));
      repo.others = const [
        Forecast(
          branch: theirs,
          tip: 'dddd',
          base: 'aaaa',
          outcome: 'would-merge',
        ),
      ];
      await m.branches.merge();
      expect(m.error, contains('nothing was merged'));
      await m.branches.merge();
      expect(repo.did, isEmpty);
    });

    for (final refuse in [false, true]) {
      for (final first in ['merge', 'switch', 'create-branch']) {
        test('nothing follows $first at once, refused: $refuse', () async {
          final slow = _Long(refuse);
          m = AppModel(
            modelsOf(slow, clock: () => slow.now),
            screen: Screen.branches,
          );
          await m.refresh();
          await m.branches.select(theirs);
          m.branches.typeName('idea');
          final press = {
            'merge': m.branches.merge,
            'switch': m.branches.go,
            'create-branch': m.branches.create,
          };
          slow.later(1000);
          await press[first]!();
          expect(slow.asked, 1);
          slow.later(300);
          m.branches.typeName('idea');
          for (final p in press.values) {
            await p();
          }
          expect(slow.asked, 1);
        });
      }
    }

    test('the open file is read again', () async {
      await ready(theirs);
      await m.branches.showFile('src/menu.rs');
      expect(m.branches.lines!.last.text, 'freeze');
      repo.patches = {
        '$theirs src/menu.rs': const Patch(
          text: '--- a/m\n+++ b/m\n@@ -0,0 +1 @@\n+thaw\n',
        ),
      };
      await m.refreshQuietly();
      expect(m.branches.lines!.last.text, 'thaw');
      expect(m.branches.openFile, 'src/menu.rs');
      // Once it cannot be read, and then it can.
      final all = repo.patches;
      repo.patches = _Broken();
      await m.refreshQuietly();
      expect(m.error, 'gone');
      repo.patches = all;
      await m.refreshQuietly();
      expect(m.error, isNull);
      repo.brings[theirs] = const [];
      await m.refreshQuietly();
      expect(m.branches.openFile, isNull);
    });

    test('where it started moved: what it brings is asked for again', () async {
      await ready('jump');
      final asked = <String>[];
      repo = _Asked(asked);
      m = appOf(repo, screen: Screen.branches);
      await m.refresh();
      await m.branches.select('jump');
      repo.others = const [
        Forecast(
          branch: 'jump',
          tip: 'cccc',
          base: 'eeee',
          outcome: 'would-merge',
        ),
      ];
      await m.refresh();
      expect(asked, ['aaaa cccc', 'eeee cccc']);
      expect((m.dumpState()['work']! as Map)['from'], 'eeee');
    });

    test('an answer about the branch before is thrown away', () async {
      final slow = _SlowBetween();
      m = appOf(slow, screen: Screen.branches);
      await m.refresh();
      final first = m.branches.select('jump');
      final second = m.branches.select(theirs);
      await second;
      slow.go.complete();
      await first;
      expect(m.branches.files!.map((c) => c.path), contains('src/menu.rs'));
      expect(m.branches.forecast!.branch, theirs);
    });

    // Run with a real clock: a wait that spins would hold it for good.
    test('looking at the branches while a merge is left', () async {
      final slow = _SlowAbort();
      m = appOf(slow);
      await m.refresh();
      m.changes.abortMerge();
      final leaving = m.changes.abortMergeYes();
      await pumpEventQueue();
      expect(slow.did, ['abort'], reason: 'it is left, and not over yet');
      Timer(const Duration(milliseconds: 20), slow.go.complete);
      await m.show(Screen.branches);
      await leaving;
      await pumpEventQueue();
      expect(slow.did, ['abort']);
      expect((m.changes.status!.merging, m.changes.held), (null, false));
    });

    test('nothing is done while a read that was asked for runs', () async {
      final slow = _SlowLog();
      m = appOf(slow, screen: Screen.branches);
      await m.refresh();
      await m.branches.select('jump');
      m.branches.typeName('dash');
      slow.overlap = Completer();
      final reading = m.refresh();
      await pumpEventQueue();
      expect(m.branches.held, isTrue);
      await m.branches.go();
      await m.branches.create();
      await m.branches.merge();
      expect(slow.did, isEmpty);
      slow.overlap!.complete();
      await reading;
    });

    test('while something is done, nothing else is', () async {
      await ready(theirs);
      final busy = m.branches.merge();
      await m.branches.merge();
      await m.branches.go();
      m.branches.typeName('x');
      await m.branches.create();
      await busy;
      expect(repo.did, ['merge $theirs']);
    });

    test(
      'during a merge there is no leaving it, and the way on is named',
      () async {
        await ready(theirs);
        repo.statusValue = on('main', merging: 'jump');
        await m.refreshQuietly();
        m.branches.typeName('dash');
        expect(m.branches.mergeWords, startsWith('First finish merging jump'));
        await m.branches.go();
        await m.branches.create();
        await m.branches.merge();
        expect(repo.did, isEmpty);
        final can = {
          for (final c in m.branches.controls())
            if (c.enabled) c.id,
        };
        expect(can.intersection({'switch', 'create-branch', 'merge'}), isEmpty);
      },
    );
  });

  for (final size in const [
    Size(320, 480),
    Size(500, 300),
    Size(899, 700),
    Size(1000, 420),
    // The narrowest with the tabs in the first row.
    Size(1760, 900),
    Size(1920, 1080),
  ]) {
    for (final text in [1.0, 2.0]) {
      testWidgets('nothing runs over at $size, text x$text', (tester) async {
        final long = 'a/very/long/path/' * 12;
        final repo = repoOf();
        repo.others = [
          ...repo.others,
          for (var i = 0; i < 40; i++)
            Forecast(
              branch: '$long$i',
              tip: '$i',
              by: long,
              base: 'aaaa',
              outcome: 'would-merge',
            ),
        ];
        repo.brings['jump'] = [
          Change(path: long, change: 'reclassified', visibility: 'private'),
        ];
        final m = await open(tester, size: size, text: text, repo: repo);
        for (final s in Screen.values) {
          await m.show(s);
          await tester.pumpAndSettle();
        }
        await m.show(Screen.branches);
        await m.branches.select('jump');
        await tester.pumpAndSettle();
        await m.branches.showFile(long);
        await tester.pumpAndSettle();
        expect(tester.takeException(), isNull);
      });
    }
  }

  testWidgets('hundreds of branches build only the rows near the screen', (
    tester,
  ) async {
    final repo = repoOf()
      ..others = [
        for (var i = 0; i < 500; i++)
          Forecast(branch: 'b$i', tip: '$i', by: 'sam', outcome: 'would-merge'),
      ];
    final m = await open(tester, screen: Screen.branches, repo: repo);
    final rows = onScreen(tester).tappable.where((i) => i.startsWith('on:'));
    expect(rows.length, lessThan(60));
    expect(m.dumpState()['branches'], hasLength(500));
  });

  testWidgets('a screen reader hears each tab once, and which is showing', (
    tester,
  ) async {
    await open(tester, screen: Screen.branches);
    final d = tester.getSemantics(at('screen:branches')).getSemanticsData();
    expect(d.label, 'Branches');
    expect(d.flagsCollection.isSelected, Tristate.isTrue);
  });

  final real = Platform.environment['SC_BIN'];
  group(
    'against the real sc',
    skip: real == null ? 'set SC_BIN to run against a real sc' : false,
    () {
      late Directory dir;
      late CliScSource sc;
      void write(String text) =>
          File('${dir.path}/a.txt').writeAsStringSync(text);

      setUp(() async {
        dir = Directory.systemTemp.createTempSync('sc-app-');
        addTearDown(() => dir.deleteSync(recursive: true));
        sc = CliScSource(sc: real!, repo: dir.path);
        await sc.init();
        File('${dir.path}/.sc-visibility').writeAsStringSync('public **\n');
        write('a\nb\nc\n');
        await sc.commit('first');
        await sc.switchTo('side', create: true);
        write('a\nSIDE\nc\n');
        await sc.commit('side');
        await sc.switchTo('main');
        File('${dir.path}/b.txt').writeAsStringSync('main went on\n');
        await sc.commit('main');
      });

      test('a branch is looked at and merged', () async {
        final m = BranchesModel(sc, clock: slowly());
        await m.refresh();
        expect(m.current, 'main');
        expect(m.others.single.outcome, 'would-merge');
        await m.select('side');
        expect(m.cannot, isNull);
        // Only what the branch did, not what main did since.
        expect(m.files!.map((c) => c.path), ['a.txt']);
        await m.showFile('a.txt');
        expect(m.lines, isNotEmpty);
        await m.merge();
        expect(m.error, isNull);
        expect(m.others.single.outcome, 'up-to-date');
        expect(File('${dir.path}/a.txt').readAsStringSync(), contains('SIDE'));
      });

      test('commits that came since are not merged unseen', () async {
        await sc.switchTo('side');
        write('a\nSIDE\nc\n');
        await sc.switchTo('main');
        // On the other branch, then on this one.
        for (final on in ['side', 'main']) {
          final m = BranchesModel(sc, clock: slowly());
          await m.refresh();
          await m.select('side');
          expect(m.forecast!.outcome, 'would-merge');
          await sc.switchTo(on);
          File('${dir.path}/$on.txt').writeAsStringSync('new\n');
          await sc.commit('$on again');
          await sc.switchTo('main');
          await m.merge();
          expect(m.error, contains('changed since you last looked'));
          expect(m.others.single.outcome, 'would-merge');
          await m.merge();
          if (on == 'side') {
            expect(m.error, isNull);
            expect(m.others.single.outcome, 'up-to-date');
            await sc.undo();
          }
        }
      });

      test('the command to agree with is one that works', () async {
        // Each side alone is fine; together they open what main keeps closed.
        const five = [
          'private a/**',
          'private b/**',
          'private c/**',
          'private d/**',
          'private e/**',
        ];
        void rules(List<String> all) =>
            File('${dir.path}/.sc-visibility')
                .writeAsStringSync('public **\n${all.join('\n')}\n');
        Future<void> say(List<String> args) async {
          final r = await Process.run(real!, args, workingDirectory: dir.path);
          expect(r.exitCode, 0, reason: '$args ${r.stderr}');
        }

        rules(five);
        await sc.commit('rules');
        await say(['branch', 'opens']);
        await sc.switchTo('opens');
        rules([...five, 'public art/**']);
        await say(['commit', '-m', 'opens', '--allow-exposure']);
        await sc.switchTo('main');
        rules(['private art/**', ...five]);
        await sc.commit('closes');
        final m = BranchesModel(sc, clock: slowly());
        await m.refresh();
        await m.select('opens');
        await m.merge();
        final said = m.error!.split('in a terminal: ');
        expect(said, hasLength(2), reason: m.error);
        final words = said.last.replaceAll('"…"', 'yes').split(' ');
        expect(words.first, 'sc');
        await say(words.skip(1).toList());
        await m.refresh();
        expect((m.error, m.merging), (null, null));
        expect(
          m.others.firstWhere((f) => f.branch == 'opens').outcome,
          'up-to-date',
        );
      });

      test('a merge that clashes stops and waits', () async {
        write('a\nMAIN\nc\n');
        await sc.commit('clash');
        final m = BranchesModel(sc, clock: slowly());
        bool? settled;
        m.onMerged = ({required clean}) => settled = clean;
        await m.refresh();
        await m.select('side');
        expect(m.cannot, isNull);
        expect(m.forecast!.conflicts, hasLength(1));
        await m.merge();
        expect((m.error, settled), (null, false));
        expect((await sc.status()).merging, 'side');
        expect(await sc.conflicts(), hasLength(1));
      });

      test('a name sc does not take is said, not run', () async {
        final m = BranchesModel(sc, clock: slowly())..typeName('--help');
        await m.refresh();
        await m.create();
        expect(m.error, isNotNull);
        expect(m.name, '--help', reason: 'to be mended');
        expect((await sc.branches()).tips.keys, ['main', 'side']);
      });
    },
  );
}

/// What it does takes three seconds, and may be refused.
class _Long extends FakeScSource {
  _Long(this.refuse) : super(statusValue: repoOf().statusValue) {
    others = repoOf().others;
    brings.addAll(repoOf().brings);
  }

  final bool refuse;
  DateTime now = fixedClock();
  int asked = 0;

  void later(int ms) => now = now.add(Duration(milliseconds: ms));

  void _did() {
    asked++;
    later(3000);
    if (refuse) throw const ScError('it', 1, 'sc: no');
  }

  @override
  Future<bool> merge(String branch) async {
    _did();
    return super.merge(branch);
  }

  @override
  Future<void> switchTo(String branch, {bool create = false}) async {
    _did();
    await super.switchTo(branch, create: create);
  }
}

/// A repository whose rules refuse every merge.
class _Refuses extends FakeScSource {
  _Refuses() : super(statusValue: repoOf().statusValue) {
    others = repoOf().others;
    brings.addAll(repoOf().brings);
  }
  @override
  Future<bool> merge(String branch) async =>
      throw const ScError('merge', 1, 'sc: main is protected');
}

class _Broken extends MapBase<String, Patch> {
  @override
  Patch? operator [](Object? key) => throw const ScError('diff', 1, 'gone');
  @override
  void operator []=(String key, Patch value) {}
  @override
  void clear() {}
  @override
  Iterable<String> get keys => const [];
  @override
  Patch? remove(Object? key) => null;
}

class _Asked extends FakeScSource {
  _Asked(this.asked)
    : super(statusValue: repoOf().statusValue, others: repoOf().others);
  final List<String> asked;
  @override
  Future<List<Change>> between(String from, String to) {
    asked.add('$from $to');
    return super.between(from, to);
  }
}

class _NoFiles extends FakeScSource {
  _NoFiles()
    : super(statusValue: repoOf().statusValue, others: repoOf().others);
  @override
  Future<List<Change>> between(String from, String to) async =>
      throw const ScError('diff', 2, 'a file is damaged');
}

class _NoForecast extends FakeScSource {
  _NoForecast()
    : super(statusValue: repoOf().statusValue, others: repoOf().others);
  @override
  Future<Forecast> forecast(String branch) async =>
      throw const ScError('overlap', 2, 'its commit is damaged');
}

/// Someone commits to a branch right after its files were asked for.
class _CommitBetween extends FakeScSource {
  _CommitBetween()
    : super(statusValue: repoOf().statusValue, others: repoOf().others) {
    brings.addAll(repoOf().brings);
  }
  static const _theirs = 'agent/robot-1222-aaaaaa';
  bool _done = false;
  @override
  Future<List<Change>> between(String from, String to) async {
    final was = await super.between(from, to);
    if (!_done) {
      _done = true;
      others = [
        const Forecast(
          branch: _theirs,
          tip: 'dddd',
          base: '8def2f8eb675247ac1c640ef',
          outcome: 'would-merge',
        ),
      ];
      brings[_theirs] = [
        ...was,
        const Change(path: 'secret.txt', change: 'added', visibility: 'public'),
      ];
    }
    return was;
  }
}

/// A merge that takes its time to be left.
class _SlowAbort extends FakeScSource {
  _SlowAbort()
    : super(
        statusValue: const Status(
          branch: 'main',
          head: 'aaaa',
          merging: 'jump',
          changes: [],
        ),
        others: repoOf().others,
      );
  final go = Completer<void>();
  @override
  Future<void> abortMerge() async {
    await super.abortMerge();
    await go.future;
  }
}

/// History that takes its time, once there is a gate.
class _SlowLog extends FakeScSource {
  _SlowLog()
    : super(statusValue: repoOf().statusValue, others: repoOf().others) {
    brings.addAll(repoOf().brings);
  }
  Completer<void>? gate;

  /// The branches take theirs, once there is this one.
  Completer<void>? overlap;
  @override
  Future<List<Forecast>> forecasts() async {
    await overlap?.future;
    return super.forecasts();
  }

  /// The commits that a file's lines were asked of.
  final patchesOf = <String>[];
  @override
  Future<Patch> patchBetween(String from, String to, String path) {
    patchesOf.add(to);
    return super.patchBetween(from, to, path);
  }

  @override
  Future<List<Commit>> log({int limit = 20}) async {
    await gate?.future;
    return super.log(limit: limit);
  }
}

class _SlowBetween extends FakeScSource {
  _SlowBetween()
    : super(statusValue: repoOf().statusValue, others: repoOf().others) {
    brings.addAll(repoOf().brings);
  }
  final go = Completer<void>();
  @override
  Future<List<Change>> between(String from, String to) async {
    if (to == 'cccc') await go.future;
    return super.between(from, to);
  }
}
