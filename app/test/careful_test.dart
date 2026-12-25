// What must not be lost, or happen by surprise: presses that come twice,
// answers that come late, and words that are still being typed.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/sc_source.dart';

import 'work_test.dart'
    show at, clash, id1, id2, open, sameControls, slowly, tap, work;

/// A source that answers when the test says so.
class _Slow extends FakeScSource {
  _Slow(FakeScSource from)
    : super(
        statusValue: from.statusValue,
        commits: from.commits,
        patches: from.patches,
        details: from.details,
        unsettled: from.unsettled,
        moves: from.moves,
      );

  /// Set: every status waits for it.
  Completer<void>? gate;

  /// An undo is refused, and what is read after it waits for [journalGate].
  bool refuses = false;

  /// What is read after an undo waits for [gate].
  bool slowAfterUndo = false;

  @override
  Future<String> undo() async {
    if (refuses) {
      journalGate = Completer();
      throw const ScError('undo', 2, 'main is protected');
    }
    final was = await super.undo();
    if (slowAfterUndo) gate = Completer();
    return was;
  }

  /// Set: every look at the moves waits for it.
  Completer<void>? journalGate;

  @override
  Future<List<Move>> journal() async {
    await journalGate?.future;
    return super.journal();
  }

  /// How often it was asked for.
  int asks = 0;

  /// Set: every file's lines wait here to be told.
  List<Completer<Patch>>? asked;
  final shows = <String, Completer<CommitDetail>>{};

  @override
  Future<Status> status() async {
    asks++;
    await gate?.future;
    return super.status();
  }

  @override
  Future<Patch> patch(String path) {
    if (asked == null) return super.patch(path);
    asked!.add(Completer());
    return asked!.last.future;
  }

  @override
  Future<CommitDetail> show(String id) => shows[id]?.future ?? super.show(id);
}

Future<void> settle() => Future<void>.delayed(const Duration(milliseconds: 5));

Conflict edited({bool marks = false, String kind = 'text'}) => Conflict(
  path: 'src/a.rs',
  kind: kind,
  regions: kind == 'text' ? clash.regions : const [],
  oursBy: clash.oursBy,
  theirsBy: clash.theirsBy,
  hint: 'they moved it here',
  marks: marks,
  edited: true,
);

void main() {
  testWidgets('a second click or a held key does not leave the merge', (
    tester,
  ) async {
    for (final size in const [
      Size(1204, 760),
      Size(700, 760),
      Size(420, 760),
    ]) {
      final source = work(merging: 'topic', unsettled: const [clash]);
      final m = await open(tester, source, size: size);
      final where = tester.getRect(at('abort-merge'));
      for (final spot in [
        where.center,
        where.centerLeft + const Offset(2, 0),
        where.centerRight - const Offset(2, 0),
      ]) {
        await tester.tapAt(spot);
        await tester.pump(const Duration(milliseconds: 100));
        expect(m.confirmingAbort, isTrue);
        await tester.tapAt(spot);
        await tester.pumpAndSettle();
        expect(source.did, isEmpty, reason: '$size $spot');
        m.keepMerging();
        await tester.pumpAndSettle();
      }
      await tester.pumpWidget(const SizedBox());
    }

    final source = work(merging: 'topic', unsettled: const [clash]);
    final m = await open(tester, source);
    while (!m.confirmingAbort) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      final on = primaryFocus!.context!;
      if (on
                  .findAncestorWidgetOfExactType<Semantics>()
                  ?.properties
                  .identifier !=
              'abort-merge' &&
          !tester
              .getRect(at('abort-merge'))
              .contains(tester.getCenter(find.byWidget(on.widget)))) {
        continue;
      }
      await tester.sendKeyDownEvent(LogicalKeyboardKey.enter);
      await tester.pump();
    }
    for (var i = 0; i < 9; i++) {
      await tester.sendKeyRepeatEvent(LogicalKeyboardKey.enter);
      await tester.pump();
    }
    await tester.sendKeyUpEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(source.did, isEmpty);
  });

  testWidgets('a double click on a file only opens it', (tester) async {
    tester.view.physicalSize = const Size(420, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final files = [for (var i = 0; i < 12; i++) 'src/$i.rs'];
    final source =
        work(
            merging: 'topic',
            unsettled: [
              for (final path in files)
                Conflict(
                  path: path,
                  kind: 'text',
                  regions: clash.regions,
                  oursBy: const [],
                  theirsBy: const [],
                ),
            ],
          )
          ..statusValue = Status(
            branch: 'main',
            head: id2,
            merging: 'topic',
            changes: [
              for (final path in files)
                Change(path: path, change: 'modified', visibility: 'public'),
            ],
          );
    var now = DateTime.utc(2026);
    final m = ChangesModel(source, clock: () => now);
    await tester.pumpWidget(ScApp(model: m));
    await m.refresh();
    await tester.pumpAndSettle();
    final rows = {
      for (final path in files)
        if (at('change:$path').evaluate().isNotEmpty)
          path: tester.getRect(at('change:$path')),
    };
    m.select(files.first);
    await tester.pumpAndSettle();
    final take = tester.getRect(at('take-ours'));
    m.back();
    await tester.pumpAndSettle();
    // The row that lies where the button comes.
    final row = rows.entries.firstWhere((r) => r.value.contains(take.center));
    now = now.add(const Duration(seconds: 1));
    await tester.tapAt(take.center);
    await tester.pumpAndSettle();
    expect(m.selected, row.key);
    await tester.tapAt(take.center);
    await tester.pumpAndSettle();
    expect(source.did, isEmpty);
  });

  test('what is opened is not pressed at once', () async {
    var at = DateTime.utc(2026, 12, 23);
    final source = work(merging: 'topic', unsettled: const [clash]);
    final m = ChangesModel(source, clock: () => at);
    await m.refresh();
    m.select('src/a.rs');
    await settle();
    await m.resolve('ours');
    expect(source.did, isEmpty);
    at = at.add(const Duration(seconds: 1));
    await m.resolve('ours');
    expect(source.did, ['resolve src/a.rs ours']);
  });

  test('what is pressed twice is done once', () async {
    var at = DateTime.utc(2026, 12, 23);
    final source = work();
    final m = ChangesModel(source, clock: () => at);
    await m.refresh();
    // Undo became Redo under the pointer.
    await m.undo();
    await m.undo();
    expect(source.did, ['undo']);
    at = at.add(const Duration(seconds: 1));
    await m.undo();
    expect(source.did, ['undo', 'undo']);

    // The first press is refused, and shows what is new. The second did not
    // see that.
    m.typeMessage('done');
    final s = source.statusValue;
    source.statusValue = Status(
      branch: s.branch,
      head: s.head,
      merging: null,
      changes: [
        ...s.changes,
        const Change(path: 'new', change: 'added', visibility: 'public'),
      ],
    );
    at = at.add(const Duration(seconds: 1));
    await m.commit();
    await m.commit();
    expect(m.error, contains('last looked: new.'));
    expect(source.did, ['undo', 'undo']);
    at = at.add(const Duration(seconds: 1));
    await m.commit();
    expect(source.did.last, 'commit done');
  });

  testWidgets('Ctrl+Enter that is held asks once', (tester) async {
    final source = work();
    final m = await open(tester, source);
    await tester.tap(at('message'));
    await tester.enterText(find.byType(EditableText).first, 'done');
    // Something new, so the first press only shows it.
    final s = source.statusValue;
    source.statusValue = Status(
      branch: s.branch,
      head: s.head,
      merging: null,
      changes: [
        ...s.changes,
        const Change(path: 'new', change: 'added', visibility: 'public'),
      ],
    );
    await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
    await tester.sendKeyDownEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(m.error, contains('last looked: new.'));
    for (var i = 0; i < 3; i++) {
      await tester.sendKeyRepeatEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
    }
    await tester.sendKeyUpEvent(LogicalKeyboardKey.enter);
    expect(source.did, isEmpty);
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
    await tester.pumpAndSettle();
    expect(source.did, ['commit done']);
  });

  testWidgets('the harmless answer has the keyboard', (tester) async {
    final handle = tester.ensureSemantics();
    final source = work(merging: 'topic', unsettled: [edited()]);
    await open(tester, source);
    await tap(tester, 'change:src/a.rs');
    await tap(tester, 'take-theirs');
    expect(
      tester.getSemantics(at('take-asks')),
      isSemantics(isLiveRegion: true),
    );
    await tester.sendKeyEvent(LogicalKeyboardKey.enter);
    await tester.pumpAndSettle();
    expect(source.did, isEmpty);
    expect(at('take-no'), findsNothing);
    handle.dispose();
  });

  testWidgets('leaving is asked again in the next merge', (tester) async {
    final source = work(merging: 'topic', unsettled: const [clash]);
    final m = await open(tester, source);
    await tap(tester, 'abort-merge');
    await tap(tester, 'abort-merge-yes');
    source.statusValue = work(merging: 'topic').statusValue;
    await m.refresh();
    await tester.pumpAndSettle();
    expect(m.confirmingAbort, isFalse);
    expect(at('abort-merge'), findsOneWidget);
  });

  testWidgets('a file settled by hand waits for nothing', (tester) async {
    final handle = tester.ensureSemantics();
    final source = work(merging: 'topic', unsettled: [edited()]);
    final m = await open(tester, source);
    expect(find.textContaining('Every conflict is settled'), findsOneWidget);
    expect(m.canCommit, isTrue);
    await tap(tester, 'change:src/a.rs');
    expect(find.textContaining('Settled in the file itself'), findsOneWidget);
    sameControls(tester, m);

    await tap(tester, 'take-theirs');
    sameControls(tester, m);
    expect(source.did, isEmpty);
    await tap(tester, 'take-no');
    expect(source.did, isEmpty);
    await tap(tester, 'take-theirs');
    // Another file, and back: the question is gone.
    await tap(tester, 'change:art.png');
    await tap(tester, 'change:src/a.rs');
    expect(m.confirmingTake, isNull);
    await tap(tester, 'take-theirs');
    await tap(tester, 'take-yes');
    expect(source.did, ['resolve src/a.rs theirs']);
    handle.dispose();
  });

  test('nothing is taken before what it replaces is on screen', () async {
    final source = _Slow(work(merging: 'topic', unsettled: [edited()]))
      ..asked = [];
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.select('src/a.rs');
    await m.resolve('ours');
    expect(m.confirmingTake, isNull);
    bool can() => m.controls().firstWhere((c) => c.id == 'take-ours').enabled;
    expect(can(), isFalse);
    source.asked!.single.complete(const Patch());
    await settle();
    expect(can(), isTrue);
    await m.resolve('ours');
    expect(m.confirmingTake, 'ours');
  });

  testWidgets('edited but with marks still waits', (tester) async {
    final m = await open(
      tester,
      work(merging: 'topic', unsettled: [edited(marks: true)]),
    );
    m.typeMessage('done');
    expect((m.waiting, m.canCommit), (1, false));
    await tap(tester, 'change:src/a.rs');
    expect(find.textContaining('marks around both'), findsOneWidget);
  });

  testWidgets('each kind of conflict says what it is', (tester) async {
    const kinds = {
      'delete-vs-change': 'One side deleted this file',
      'both-moved': 'Both sides moved this file',
      'binary': 'it is not text',
    };
    for (final MapEntry(key: kind, value: words) in kinds.entries) {
      final c = Conflict(
        path: 'src/a.rs',
        kind: kind,
        regions: const [],
        oursBy: const [],
        theirsBy: const [],
        hint: 'they moved it here',
      );
      await open(tester, work(merging: 'topic', unsettled: [c]));
      await tap(tester, 'change:src/a.rs');
      expect(find.textContaining(words), findsOneWidget);
      expect(
        find.text('they moved it here'),
        kind == 'binary' ? findsNothing : findsOneWidget,
      );
      expect(at('take-both'), findsNothing);
      await tester.pumpWidget(const SizedBox());
    }
  });

  test('nothing is done twice, or while something else is', () async {
    final source = _Slow(work(merging: 'topic', unsettled: const [clash]));
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m
      ..typeMessage('done')
      ..select('src/a.rs')
      ..abortMerge();
    source.gate = Completer();
    final reading = m.refresh();
    await m.resolve('ours');
    await m.abortMergeYes();
    await m.undo();
    await m.commit();
    await m.showOlder();
    expect(source.did, isEmpty);
    source.gate!.complete();
    await reading;

    final quiet = _Slow(work());
    final n = ChangesModel(quiet);
    await n.refresh();
    n.typeMessage('done');
    quiet.gate = Completer();
    final first = n.commit(), second = n.commit(), third = n.undo();
    // Typed while it runs: that is for the next one.
    n.typeMessage('the next one');
    quiet.gate!.complete();
    await Future.wait([first, second, third]);
    expect(quiet.did, ['commit done']);
    expect(n.message, 'the next one');
  });

  test('undo leaves typed words alone', () async {
    final source = work();
    final m = ChangesModel(source);
    await m.refresh();
    m.typeMessage('mine');
    await m.undo();
    expect(source.did, ['undo']);
    expect(m.message, 'mine');
  });

  test('an answer to an older question is thrown away', () async {
    final source = _Slow(work())..asked = [];
    final m = ChangesModel(source);
    await m.refresh();
    m.select('src/a.rs');
    final again = m.refresh();
    await settle();
    const l = '@@ -1,1 +1,1 @@\n+';
    source.asked![1].complete(const Patch(text: '${l}new\n'));
    await again;
    source.asked![0].complete(const Patch(text: '${l}old\n'));
    await settle();
    expect(m.lines!.single.text, 'new');

    source.shows[id1] = Completer();
    final slow = m.showCommit(id1);
    await m.showCommit(id2);
    source.shows[id1]!.complete(
      CommitDetail(commit: source.commits.last, changes: const []),
    );
    await slow;
    expect((m.openCommit, m.detail!.commit.id), (id2, id2));

    source.shows[id1] = Completer();
    final bad = m.showCommit(id1);
    await m.showCommit(id2);
    source.shows[id1]!.completeError(const ScError('show', 2, 'damaged'));
    await bad;
    expect((m.openCommit, m.error), (id2, null));
  });

  test('why something was refused stays until the next thing', () async {
    final source = _Slow(work());
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    // A commit that cannot be opened, while the window is read again.
    source.gate = Completer();
    final reading = m.refreshQuietly();
    await m.showCommit(id1);
    expect(m.error, contains('no commit'));
    source.gate!.complete();
    await reading;
    expect(m.error, contains('no commit'));
    await m.showCommit(id2);
    expect(m.error, isNull);

    source.error = const ScError('undo', 2, 'main is protected');
    await m.undo();
    source.error = null;
    // Coming back to the window, and looking at a file.
    await m.refreshQuietly();
    m.select('src/a.rs');
    await settle();
    expect(m.error, 'main is protected');
    await m.refresh();
    expect(m.error, isNull);

    // A read that failed is over when one works.
    source.error = const ScError('status', 2, 'locked');
    await m.refreshQuietly();
    expect(m.error, 'locked');
    source.error = null;
    await m.refreshQuietly();
    expect(m.error, isNull);
  });

  test('undo and commit leave alone what came since', () async {
    // Another commit, by someone else.
    FakeScSource moved(FakeScSource s) {
      final id3 = 'c' * 64, was = s.statusValue;
      return s
        ..statusValue = Status(
          branch: was.branch,
          head: id3,
          merging: null,
          changes: was.changes,
        )
        ..moves = [
          ...s.moves,
          Move(branch: 'main', action: 'commit', now: id3),
        ];
    }

    final source = work();
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.typeMessage('second');
    moved(source);
    await m.undo();
    expect(source.did, isEmpty);
    expect(m.error, contains('nothing was undone'));

    final other = work();
    final n = ChangesModel(other, clock: slowly());
    await n.refresh();
    n.typeMessage('second');
    moved(other);
    await n.commit();
    expect(other.did, isEmpty);
    expect(n.message, 'second');
    expect(n.error, contains('nothing was'));

    // A merge that was begun meanwhile.
    final third = work();
    final o = ChangesModel(third, clock: slowly());
    await o.refresh();
    o.typeMessage('second');
    third.statusValue = work(merging: 'topic').statusValue;
    await o.commit();
    expect(third.did, isEmpty);
    expect(o.error, contains('nothing was committed'));
  });

  test('a refusal is not pressed away', () async {
    var at = DateTime.utc(2026, 12, 23);
    final source = work();
    final m = ChangesModel(source, clock: () => at);
    await m.refresh();
    m.typeMessage('second');
    source.statusValue = Status(
      branch: 'main',
      head: 'c' * 64,
      merging: null,
      changes: source.statusValue.changes,
    );
    await m.commit();
    await m.commit();
    expect(source.did, isEmpty);
    at = at.add(const Duration(seconds: 1));
    await m.commit();
    expect(source.did, ['commit second']);
  });

  test('lines first read after the press are not committed', () async {
    final source = _Slow(work())..patches = {...work().patches};
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.select('src/a.rs');
    await settle();
    m.typeMessage('second');
    source.patches['src/a.rs'] = const Patch(
      text: '@@ -3,1 +3,2 @@\n let x = 1;\n+a secret\n',
    );
    // The press that brings the window back.
    final reading = m.refreshQuietly();
    final done = m.commit();
    await Future.wait([reading, done]);
    expect(source.did, isEmpty);
    expect(m.error, contains('last looked: src/a.rs.'));
  });

  test('another merge is one with anything else about it', () async {
    const was = ('main', 'b', 'topic', 't1');
    for (final now in const [
      ('other', 'b', 'topic', 't1'),
      ('main', 'c', 'topic', 't1'),
      ('main', 'b', 'jump', 't1'),
      ('main', 'b', 'topic', 't2'),
      was,
    ]) {
      Status of((String, String, String, String) s) => Status(
        branch: s.$1,
        head: s.$2,
        merging: s.$3,
        mergingCommit: s.$4,
        changes: work().statusValue.changes,
      );
      final source = work(merging: 'topic', unsettled: const [clash])
        ..statusValue = of(was);
      Future<ChangesModel> ready() async {
        source.statusValue = of(was);
        final m = ChangesModel(source, clock: slowly());
        await m.refresh();
        m.select('src/a.rs');
        await settle();
        return m;
      }

      final same = now == was;
      final a = await ready();
      source.statusValue = of(now);
      await a.resolve('ours');
      expect(source.did, same ? ['resolve src/a.rs ours'] : isEmpty);
      source.did.clear();
      final b = await ready();
      b.abortMerge();
      source.statusValue = of(now);
      await b.abortMergeYes();
      expect(source.did, same ? ['abort'] : isEmpty, reason: '$now');
      source.did.clear();
      if (same) continue;
      expect(b.error, contains('another merge'));
      source.unsettled = const [];
      final c = await ready();
      c.typeMessage('done');
      source
        ..statusValue = of(now)
        ..unsettled = const [];
      await c.commit();
      expect(source.did, isEmpty, reason: '$now');
      source.unsettled = const [clash];
    }
  });

  test('a file without lines that was written since is asked about', () async {
    final source = work(
      merging: 'topic',
      unsettled: [edited(kind: 'binary')],
    )..patches = {'src/a.rs': const Patch(without: 'binary')};
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.select('src/a.rs');
    await settle();
    source.stamps['src/a.rs'] = 'first';
    await m.resolve('theirs');
    source.stamps['src/a.rs'] = 'second';
    await m.takeYes();
    expect(source.did, isEmpty);
    expect(m.error, contains('was edited since'));
    await m.resolve('theirs');
    await m.takeYes();
    expect(source.did, ['resolve src/a.rs theirs']);
  });

  test('a yes while something else is being done does nothing', () async {
    final source = _Slow(work(merging: 'topic', unsettled: [edited()]));
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.select('src/a.rs');
    await settle();
    await m.resolve('theirs');
    expect(m.confirmingTake, 'theirs');
    final hold = source.gate = Completer();
    final reading = m.refresh();
    expect(m.held, isTrue);
    await m.takeYes();
    expect(m.error, isNull);
    hold.complete();
    await reading;
    await settle();
    expect(source.did, isEmpty);
    await m.takeYes();
    expect(source.did, ['resolve src/a.rs theirs']);
  });

  test('older commits are asked for once at a time', () async {
    final source = _Slow(work())
      ..commits = [
        for (var i = 0; i < 500; i++)
          Commit(id: '$i', message: '$i', by: 'sam', time: 0),
      ];
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.typeMessage('second');
    source.gate = Completer();
    final all = [m.showOlder(), m.showOlder(), m.commit()];
    expect(m.controls().firstWhere((c) => c.id == 'older').enabled, isFalse);
    source.gate!.complete();
    await Future.wait(all);
    expect(m.commits, hasLength(120));
    expect(source.did, ['commit second']);
    expect((m.loading, m.held, m.canShowOlder), (false, false, true));
  });

  test('a refusal about another merge is not pressed away', () async {
    for (final leave in [true, false]) {
      var at = DateTime.utc(2026, 12, 23);
      Status of(String commit) => Status(
        branch: 'main',
        head: id2,
        merging: 'topic',
        mergingCommit: commit,
        changes: work().statusValue.changes,
      );
      final source = work(merging: 'topic', unsettled: const [clash])
        ..statusValue = of('t1');
      final m = ChangesModel(source, clock: () => at);
      await m.refresh();
      m.select('src/a.rs');
      await settle();
      if (leave) m.abortMerge();
      at = at.add(const Duration(seconds: 1));
      Future<void> press() => leave ? m.abortMergeYes() : m.resolve('ours');
      source.statusValue = of('t2');
      await press();
      expect(m.error, contains('another merge'));
      at = at.add(const Duration(milliseconds: 200));
      await press();
      expect(source.did, isEmpty);
      // Leaving is asked about anew.
      at = at.add(const Duration(seconds: 1));
      await press();
      expect(source.did, leave ? isEmpty : ['resolve src/a.rs ours']);
    }
  });

  test('a yes about one merge is not taken for another', () async {
    Status of(String branch, String commit) => Status(
      branch: 'main',
      head: id2,
      merging: branch,
      mergingCommit: commit,
      changes: work().statusValue.changes,
    );
    final source = work(merging: 'topic', unsettled: [edited()])
      ..statusValue = of('topic', 't1');
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.select('src/a.rs');
    await settle();
    await m.resolve('theirs');
    expect(m.confirmingTake, 'theirs');
    source
      ..statusValue = of('other', 't2')
      ..unsettled = const [clash];
    await m.refreshQuietly();
    expect(m.confirmingTake, isNull);
    await m.takeYes();
    expect(source.did, isEmpty);
  });

  test('nor for the same work merged into something else', () async {
    Status of(String branch, String head) => Status(
      branch: branch,
      head: head,
      merging: 'topic',
      mergingCommit: 't1',
      changes: work().statusValue.changes,
    );
    for (final next in [of('dev', id2), of('main', id1)]) {
      final source = work(merging: 'topic', unsettled: [edited()])
        ..statusValue = of('main', id2);
      final m = ChangesModel(source, clock: slowly());
      await m.refresh();
      m.select('src/a.rs');
      await settle();
      await m.resolve('theirs');
      m.abortMerge();
      // The same merge, read again: the questions stand.
      await m.refreshQuietly();
      expect((m.confirmingTake, m.confirmingAbort), ('theirs', true));
      source
        ..statusValue = next
        ..unsettled = const [clash];
      await m.refreshQuietly();
      expect((m.confirmingTake, m.confirmingAbort), (null, false));
      await m.takeYes();
      await m.abortMergeYes();
      expect(source.did, isEmpty);
    }
  });

  test('leaving is not pressed through when this branch moved', () async {
    var at = DateTime.utc(2026, 12, 23);
    Status of(String head) => Status(
      branch: 'main',
      head: head,
      merging: 'topic',
      mergingCommit: 't1',
      changes: work().statusValue.changes,
    );
    final source = work(merging: 'topic')..statusValue = of(id2);
    final m = ChangesModel(source, clock: () => at);
    await m.refresh();
    m.abortMerge();
    source.statusValue = of(id1);
    await m.abortMergeYes();
    expect(m.error, contains('another merge'));
    at = at.add(const Duration(milliseconds: 200));
    await m.abortMergeYes();
    expect(source.did, isEmpty);
  });

  test('undo is not pressed on a commit that just came', () async {
    var at = DateTime.utc(2026, 12, 23);
    final source = work();
    final m = ChangesModel(source, clock: () => at);
    await m.refresh();
    final id3 = 'c' * 64;
    source
      ..statusValue = Status(
        branch: 'main',
        head: id3,
        merging: null,
        changes: source.statusValue.changes,
      )
      ..moves = [
        ...source.moves,
        Move(branch: 'main', action: 'commit', now: id3),
      ];
    at = at.add(const Duration(seconds: 5));
    await m.refreshQuietly();
    at = at.add(const Duration(milliseconds: 50));
    await m.undo();
    expect(source.did, isEmpty);
    at = at.add(const Duration(seconds: 1));
    await m.undo();
    expect(source.did, ['undo']);
  });

  test('Refresh is one more read, and not during something else', () async {
    final source = _Slow(work())..journalGate = Completer();
    source.journalGate!.complete();
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    source.journalGate = Completer();
    source.logs = 0;
    final all = [m.refreshQuietly()];
    await settle();
    all.addAll([m.refresh(), m.refresh()]);
    source.journalGate!.complete();
    await Future.wait(all);
    expect(source.logs, 2);

    // The read after something that was refused: that stays to be read.
    source.refuses = true;
    final undoing = m.undo();
    await settle();
    expect((m.quiet, m.held), (true, true));
    final asked = m.refresh();
    source.journalGate!.complete();
    await Future.wait([undoing, asked]);
    expect(m.error, 'main is protected');
  });

  testWidgets('no is not taken after yes was', (tester) async {
    for (final (ask, yes, no) in [
      ('take-theirs', 'take-yes', 'take-no'),
      ('abort-merge', 'abort-merge-yes', 'keep-merging'),
    ]) {
      final source = _Slow(work(merging: 'topic', unsettled: [edited()]));
      final m = await open(tester, source);
      await tap(tester, 'change:src/a.rs');
      await tap(tester, ask);
      source.gate = Completer();
      final reading = m.refreshQuietly();
      await tester.pump();
      await tester.tap(at(yes));
      await tester.pump();
      final off = {
        for (final c in m.controls())
          if (!c.enabled) c.id,
      };
      expect(off, containsAll([yes, no]));
      sameControls(tester, m);
      // The question stays, so nobody thinks that it was a no.
      await tester.tap(at(no), warnIfMissed: false);
      m
        ..takeNo()
        ..keepMerging();
      await tester.pump();
      expect(at(no), findsOneWidget);
      source.gate!.complete();
      await reading;
      await tester.pumpAndSettle();
      expect(source.did, hasLength(1));
      await tester.pumpWidget(const SizedBox());
    }
  });

  test('Undo that becomes Redo is not pressed at once', () async {
    var at = DateTime.utc(2026, 12, 23);
    final source = _Slow(work());
    final m = ChangesModel(source, clock: () => at);
    await m.refresh();
    // A read after it that takes long.
    source.slowAfterUndo = true;
    final undoing = m.undo();
    await pumpEventQueue();
    at = at.add(const Duration(seconds: 2));
    source.gate!.complete();
    await undoing;
    expect(m.undoWords, 'Redo');
    at = at.add(const Duration(milliseconds: 50));
    await m.undo();
    expect(source.did, ['undo']);

    // Undone by someone else.
    final other = work();
    final n = ChangesModel(other, clock: () => at);
    await n.refresh();
    await other.undo();
    await n.refreshQuietly();
    expect(n.undoWords, 'Redo');
    at = at.add(const Duration(milliseconds: 50));
    await n.undo();
    expect(other.did, ['undo']);
  });

  testWidgets('a key that is held is one press', (tester) async {
    final source = work();
    await open(tester, source);
    final undo = tester.getRect(at('undo'));
    for (var i = 0; i < 40 && !undo.contains(primaryFocus!.rect.center); i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      await tester.pump();
    }
    expect(undo.contains(primaryFocus!.rect.center), isTrue);
    for (final key in [LogicalKeyboardKey.enter, LogicalKeyboardKey.space]) {
      source.did.clear();
      await tester.sendKeyDownEvent(key);
      await tester.pumpAndSettle();
      // The clock of `open` moves a second at every look.
      for (var i = 0; i < 5; i++) {
        await tester.sendKeyRepeatEvent(key);
        await tester.pumpAndSettle();
      }
      await tester.sendKeyUpEvent(key);
      expect(source.did, ['undo']);
    }
  });

  test('an edit between the lines and the question is noticed', () async {
    final source = work(merging: 'topic', unsettled: [edited()]);
    source.patches = {...source.patches};
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    m.select('src/a.rs');
    await settle();
    source.patches['src/a.rs'] = const Patch(
      text: '@@ -3,1 +3,2 @@\n let x = 1;\n+two hours\n',
    );
    source.stamps['src/a.rs'] = 'later';
    await m.resolve('theirs');
    await m.takeYes();
    expect(source.did, isEmpty);
    expect(m.error, contains('was edited since'));
  });

  test('what is asked for during a quiet read comes after it', () async {
    final source = _Slow(work())
      ..commits = [
        for (var i = 0; i < 500; i++)
          Commit(id: '$i', message: '$i', by: 'sam', time: 0),
      ]
      ..journalGate = Completer();
    final m = ChangesModel(source, clock: slowly());
    source.journalGate!.complete();
    await m.refresh();
    source.journalGate = Completer();
    // It has asked for the history already.
    final reading = m.refreshQuietly();
    await settle();
    final older = m.showOlder();
    source.journalGate!.complete();
    await Future.wait([reading, older]);
    expect(m.commits, hasLength(120));

    source.error = const ScError('undo', 2, 'main is protected');
    await m.undo();
    source.error = null;
    source.journalGate = Completer();
    final again = m.refreshQuietly();
    await settle();
    final asked = m.refresh();
    source.journalGate!.complete();
    await Future.wait([again, asked]);
    expect(m.error, isNull, reason: 'Refresh was pressed');
  });

  test('redo leaves typed words alone', () async {
    final source = work();
    final m = ChangesModel(source, clock: slowly());
    await m.refresh();
    await m.undo();
    m.typeMessage('mine');
    await m.undo();
    expect(source.did, ['undo', 'undo']);
    expect(m.message, 'mine');
  });

  test('what could not be opened is over once it is closed', () async {
    for (final close in <void Function(ChangesModel m, FakeScSource s)>[
      (m, _) => m.back(),
      // Or it is no change any more, when the window is looked at again.
      (m, s) {
        s.statusValue = Status(
          branch: 'main',
          head: id2,
          merging: null,
          changes: const [],
        );
        m.refreshQuietly();
      },
    ]) {
      final source = _Slow(work())..asked = [];
      final m = ChangesModel(source);
      await m.refresh();
      m.select('src/a.rs');
      await settle();
      source.asked!.single.completeError(const ScError('diff', 2, 'damaged'));
      await settle();
      expect(m.error, 'damaged');
      close(m, source);
      await settle();
      expect((m.selected, m.error), (null, null));
    }

    // From a file of a commit, one step back.
    final source = work();
    final m = ChangesModel(source);
    await m.refresh();
    await m.showCommit(id2);
    source.error = const ScError('show', 2, 'damaged');
    m.showFile('src/a.rs');
    await settle();
    expect(m.error, 'damaged');
    m.back();
    expect((m.openCommit, m.error), (id2, null));
  });

  testWidgets('a press while the window is read again is not lost', (
    tester,
  ) async {
    final source = _Slow(work());
    final m = await open(tester, source);
    m.typeMessage('second');
    await tester.pump();
    source
      ..gate = Completer()
      ..asks = 0;
    final reading = m.refreshQuietly();
    await tester.pump();
    sameControls(tester, m);
    // Twice: once is what counts.
    await tester.tap(at('commit'));
    await tester.pump();
    await tester.tap(at('commit'));
    await tester.pump();
    expect(source.did, isEmpty);
    expect(m.held, isTrue);
    // It waits for that read, instead of running beside it.
    expect(source.asks, 1);
    source.gate!.complete();
    await reading;
    await tester.pumpAndSettle();
    expect(source.did, ['commit second']);
    expect(m.error, isNull);
    expect((m.held, m.loading), (false, false));

    // What that read brings was not seen when it was pressed.
    source.statusValue = work().statusValue;
    await m.refresh();
    m.typeMessage('third');
    source.gate = Completer();
    final again = m.refreshQuietly();
    final done = m.commit();
    source.statusValue = Status(
      branch: 'main',
      head: id2,
      merging: null,
      changes: [
        ...source.statusValue.changes,
        const Change(path: 'new', change: 'added', visibility: 'public'),
      ],
    );
    source.gate!.complete();
    await Future.wait([again, done]);
    expect(source.did, ['commit second']);
    expect(m.error, contains('last looked: new.'));
    await tester.pumpAndSettle();
  });

  test('the offered words name the branch that is merged into', () async {
    Status of(String branch) => Status(
      branch: branch,
      head: id2,
      merging: 'topic',
      mergingCommit: 't1',
      changes: work().statusValue.changes,
    );
    final source = work(merging: 'topic')..statusValue = of('main');
    final m = ChangesModel(source);
    await m.refresh();
    expect(m.message, 'Merge topic into main');
    source.statusValue = of('dev');
    await m.refreshQuietly();
    expect(m.message, 'Merge topic into dev');
  });

  test('the offered words go when the merge ends elsewhere', () async {
    final source = work(merging: 'topic');
    final m = ChangesModel(source);
    await m.refresh();
    expect(m.message, 'Merge topic into main');
    source.statusValue = work().statusValue;
    await m.refresh();
    expect(m.message, isEmpty);

    source.statusValue = work(merging: 'topic').statusValue;
    await m.refresh();
    m.typeMessage('my own words');
    source.statusValue = work().statusValue;
    await m.refresh();
    expect(m.message, 'my own words');
  });

  testWidgets('public and private are not mixed up', (tester) async {
    final source = work()
      ..statusValue = Status(
        branch: 'main',
        head: id2,
        merging: null,
        changes: [
          for (final p in ['a', 'b'])
            Change(path: p, change: 'added', visibility: 'public'),
          const Change(path: 'c', change: 'added', visibility: 'private'),
        ],
      );
    await open(tester, source);
    expect(
      find.text(
        '2 public (anyone can read it once pushed) · '
        '1 private (stored encrypted)',
      ),
      findsOneWidget,
    );
  });

  testWidgets('hidden characters are named in what others wrote', (
    tester,
  ) async {
    const bad = 'x\u202Ey', named = 'x<U+202E>y';
    final source = work(
      merging: bad,
      unsettled: const [
        Conflict(
          path: 'src/a.rs',
          kind: 'text',
          regions: [Region(ours: '$bad ours\n', theirs: '$bad theirs\n')],
          oursBy: ['$bad: why'],
          theirsBy: [],
        ),
      ],
    )..commits = [Commit(id: id2, message: '$bad said', by: bad, time: 0)];
    await open(tester, source);
    await tap(tester, 'change:src/a.rs');
    for (final words in [
      'Merging $named into',
      'Take $named',
      '$named ours',
      '$named theirs',
      '$named: why',
      '$named said',
    ]) {
      expect(find.textContaining(words), findsWidgets, reason: words);
    }
    expect(find.textContaining(bad), findsNothing);
  });

  testWidgets('a file that cannot be read says so', (tester) async {
    final source = _Slow(work())..asked = [];
    final m = await open(tester, source);
    await tester.tap(at('change:src/a.rs'));
    await tester.pump();
    source.asked!.last.completeError(const ScError('diff', 2, 'damaged'));
    await tester.pumpAndSettle();
    expect((m.error, m.without), ('damaged', 'unreadable'));
    expect(at('error'), findsOneWidget);
    // Read again, and it is there.
    source.asked = null;
    await m.refreshQuietly();
    expect((m.error, m.without), (null, null));
  });
}
