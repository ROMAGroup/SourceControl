// What is typed and not saved: kept when the app dies, asked about when it is
// closed, and said when another repository is opened.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:ui' show AppExitResponse;

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/folders_model.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/sc_source.dart';
import 'package:sc_app/unsaved.dart';

import 'helpers.dart';

/// Keeps in memory what would be on disk, as text: nothing of it is shared
/// with the app that wrote it.
class _Kept implements Keeper {
  final Map<String, Draft> last = {};
  final claimed = <String>{};
  bool works = true;

  /// Repositories of which it can keep nothing.
  final full = <String>{};
  int times = 0;

  /// What a write waits for, and whether it did.
  Completer<bool>? held;

  /// How long writing takes, really.
  Duration takes = Duration.zero;

  static Draft _copy(Draft d) => (
    message: d.message,
    task: d.task,
    docs: {
      for (final x in d.docs.values)
        x.path: Doc.back(x.path, x.hash, x.text, windows: x.windows),
    },
    current: d.current,
  );

  @override
  Future<Draft?> claim(String folder) async {
    final left = claimed.add(folder) ? last[folder] : null;
    if (ended.remove(folder) case final d?) {
      meanwhile?.call();
      final had = last[folder];
      last[folder] = _copy(had == null ? d : both(had, d));
      return _copy(d);
    }
    return left == null ? null : _copy(left);
  }

  /// What a window left that ended while this one is there.
  final Map<String, Draft> ended = {};
  void Function()? meanwhile;

  @override
  Future<bool> keep(String folder, Draft draft) async {
    if (!claimed.contains(folder)) throw StateError('not claimed: $folder');
    times++;
    sleep(takes);
    if (!works || full.contains(folder)) return false;
    draft.isEmpty ? last.remove(folder) : last[folder] = _copy(draft);
    return await held?.future ?? true;
  }

  final stopped = <String, String>{};
  @override
  Future<String> stops(String folder) async => stopped[folder] ?? '';
  @override
  Future<void> keepStops(String folder, String stops) async =>
      stopped[folder] = stops;

  /// Of windows that are gone.
  List<Left> others = [];
  bool forgets = true;

  @override
  Future<List<Left>> left() async => [
    ...others,
    for (final e in last.entries)
      if (!claimed.contains(e.key))
        (
          id: 'x-${e.key}',
          folder: e.key,
          files: [...e.value.docs.keys],
          message: e.value.message.isNotEmpty,
          tasks: e.value.tasks.length,
          seen: mark,
        ),
  ];

  @override
  Future<List<Part>?> read(Left what) async => reads
      ? switch (last[what.folder]) {
          final d? => partsOf(d),
          null => [(name: 'What is left of it', text: 'scraps')],
        }
      : null;
  bool reads = true;
  String mark = '';

  @override
  Future<bool> forget(Left what) async {
    if (!forgets) return false;
    others.remove(what);
    last.remove(what.folder);
    return true;
  }

  Map<String, String> texts(String folder) => {
    for (final d in last[folder]?.docs.values ?? const <Doc>[]) d.path: d.text,
  };
}

/// Two repositories beside each other.
class _Disk implements Disk {
  @override
  String get home => '/';
  @override
  Future<bool?> exists(String path) async => true;
  @override
  Future<bool?> isRepo(String path) async =>
      path == '/games/one' || path == '/games/two';
  @override
  Future<String> real(String path) async => path;
  @override
  String? above(String path) => switch (path) {
    '/' => null,
    '/games' => '/',
    _ => '/games',
  };
  @override
  Future<List<Folder>> inside(String at) async => const [];
}

void main() {
  late _Kept kept;
  late Map<String, FakeCodeSource> files;
  DateTime Function()? clock;
  setUp(() {
    clock = null;
    kept = _Kept();
    files = {
      for (final f in ['/games/one', '/games/two'])
        f: FakeCodeSource(files: {'a.txt': 'one\n', 'b.txt': 'two\n'}),
    };
  });

  AppModel make({void Function(String)? onEvent, bool keeps = true}) {
    kept.claimed.clear();
    Models at(String folder) => modelsOf(
      FakeScSource(
        statusValue: Status(
          branch: 'main',
          head: null,
          merging: null,
          root: folder,
          changes: const [],
        ),
      ),
      code: files[folder],
      clock: clock,
      onEvent: onEvent,
    );
    return AppModel(
      at('/games/one'),
      asked: '/games/one',
      screen: Screen.code,
      keeper: keeps ? kept : null,
      open: at,
      folders: FoldersModel(
        _Disk(),
        Recent(null),
        keeper: kept,
        clock: slowly(),
        make: (_) async {},
      ),
    );
  }

  Future<AppModel> start(
    WidgetTester tester, {
    Size size = const Size(1204, 760),
    void Function(String)? onEvent,
  }) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final m = make(onEvent: onEvent);
    await tester.pumpWidget(ScApp.all(key: UniqueKey(), app: m));
    await m.start('/games/one');
    await tester.pumpAndSettle();
    return m;
  }

  Future<void> type(
    WidgetTester tester,
    AppModel m,
    String path,
    String t,
  ) async {
    await m.code.open(path);
    m.code.type(t);
    await tester.pump(const Duration(milliseconds: 1100));
  }

  group('kept', () {
    testWidgets('a second after it was typed, and back when it starts again', (
      tester,
    ) async {
      final m = await start(tester);
      expect(kept.times, 0);
      await type(tester, m, 'a.txt', 'half');
      expect(kept.texts('/games/one'), {'a.txt': 'half'});
      m.changes.typeMessage('a thought');
      m.agents.setTask('mend it');
      m.code.type('half a line');
      await tester.pump(const Duration(milliseconds: 1100));

      // The app died: nothing of it is left but that.
      final again = await start(tester);
      final d = again.code.doc!;
      expect(
        (d.path, d.text, d.dirty, d.moved),
        ('a.txt', 'half a line', true, false),
      );
      expect(again.changes.message, 'a thought');
      expect(again.agents.task, 'mend it');
      expect(again.code.notice, contains('a file not saved'));
      expect(files['/games/one']!.asked, isEmpty);
      await again.code.save();
      expect(files['/games/one']!.texts['a.txt'], 'half a line');
      again.changes.typeMessage('');
      again.agents.setTask('');
      await tester.pump(const Duration(milliseconds: 1100));
      expect(kept.last, isEmpty);
    });

    testWidgets('while typing goes on, and not again when nothing is new', (
      tester,
    ) async {
      final m = await start(tester);
      await m.code.open('a.txt');
      for (var n = 0; n < 30; n++) {
        m.code.type('x' * n);
        await tester.pump(const Duration(milliseconds: 100));
      }
      expect(kept.times, inInclusiveRange(2, 4));
      await tester.pump(const Duration(seconds: 2));
      expect(kept.texts('/games/one'), {'a.txt': 'x' * 29});
      final was = kept.times;
      await m.refresh();
      m.code.setFind('b');
      await tester.pump(const Duration(seconds: 2));
      expect(kept.times, was);
    });

    testWidgets('and what happened to the file meanwhile is seen', (
      tester,
    ) async {
      final m = await start(tester);
      await type(tester, m, 'a.txt', 'mine');
      await type(tester, m, 'b.txt', 'same');
      m.code
        ..setFind('new.txt')
        ..create()
        ..type('fresh');
      m.code
        ..setFind('made.txt')
        ..create()
        ..type('made');
      await tester.pump(const Duration(milliseconds: 1100));
      files['/games/one']!.texts
        ..['a.txt'] = 'theirs'
        ..['b.txt'] = 'same'
        // Saved, and the app ended before that was noted.
        ..['made.txt'] = 'made';

      final again = await start(tester);
      final docs = again.code.docs;
      expect(
        {for (final d in docs.values) d.path: (d.dirty, d.moved)},
        {
          'a.txt': (true, true),
          'b.txt': (false, false),
          'new.txt': (true, false),
          'made.txt': (false, false),
        },
      );
      expect(docs['a.txt']!.text, 'mine');
      // Undo all goes back to what is there now.
      again.code.show('a.txt');
      await again.code.revert();
      expect(docs['a.txt']!.text, 'theirs');
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('one whose file is gone is not taken for saved', (
      tester,
    ) async {
      final m = await start(tester);
      await type(tester, m, 'a.txt', '');
      files['/games/one']!.texts.remove('a.txt');
      final again = await start(tester);
      expect(again.code.docs['a.txt']!.dirty, isTrue);
      expect(again.code.docs['a.txt']!.moved, isTrue);
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('of another repository too, which says that it waits', (
      tester,
    ) async {
      final m = await start(tester);
      await type(tester, m, 'a.txt', 'here');
      await m.goTo('/games/two');
      await tester.pumpAndSettle();
      expect(m.now.notice, contains('a.txt is not saved in one'));
      await type(tester, m, 'b.txt', 'there');
      expect(kept.texts('/games/one'), {'a.txt': 'here'});
      expect(kept.texts('/games/two'), {'b.txt': 'there'});

      final again = await start(tester);
      expect(again.code.unsaved.keys, ['a.txt']);
      await again.goTo('/games/two');
      expect(again.code.unsaved.keys, ['b.txt']);
      expect(again.code.notice, contains('What you typed is back'));
      expect(again.code.notice, contains('a.txt is not saved in one'));
      // Said once.
      await again.goTo('/games/one');
      await again.goTo('/games/two');
      expect(again.code.notice, isNot(contains('is back')));
      await tester.pump(const Duration(seconds: 2));
    });
  });

  testWidgets('the lines to stop at are kept for each repository', (
    tester,
  ) async {
    List<(String, int, String)> of(AppModel m) => [
      for (final (p, s) in m.code.debug.all) (p, s.line, s.when),
    ];
    var m = await start(tester);
    await m.code.open('a.txt');
    m.code.debug.toggle(('a.txt', 1));
    m.code.debug.when('n > 2');
    await tester.pump(const Duration(milliseconds: 1100));
    // They go along with what is typed above them.
    m.code.type('new\none\n');
    await tester.pump(const Duration(milliseconds: 1100));
    const two = ('a.txt', 2, 'n > 2');
    expect(of(m), [two]);

    // Another one has its own; the first ones are there on the way back,
    // also those that were set a moment before.
    m.code.debug.toggle(('b.txt', 1));
    await m.goTo('/games/two');
    await tester.pumpAndSettle();
    expect(of(m), isEmpty);
    await m.goTo('/games/one');
    await tester.pumpAndSettle();
    expect(of(m), [two, ('b.txt', 1, '')]);
    m.code.debug.drop('b.txt', 1);
    await m.goTo('/games/one');
    await tester.pumpAndSettle();
    expect(of(m), [two]);

    // The app is closed at once, and starts again.
    m.code.debug.toggle(('b.txt', 1));
    unawaited(m.mayClose());
    await tester.pumpAndSettle();
    m = await start(tester);
    expect(of(m), [two, ('b.txt', 1, '')]);
    expect(m.code.debug.state, isNull, reason: 'nothing starts by itself');
    // Nothing else is new now.
    await tester.pump(const Duration(milliseconds: 1100));
    for (final (p, s) in m.code.debug.all) {
      m.code.debug.drop(p, s.line);
    }
    await tester.pump(const Duration(milliseconds: 1100));
    expect(kept.stopped['/games/one'], '');
    kept.stopped['/games/one'] = '{"a.txt": [{"line": "x"}]}';
    expect(of(await start(tester)), isEmpty, reason: 'damaged');
    await tester.pump(const Duration(milliseconds: 1100));
  });

  testWidgets('kept at once when another repository is opened', (tester) async {
    final m = await start(tester);
    await m.code.open('a.txt');
    m.code.type('here');
    final before = m.agents;
    await m.goTo('/games/two');
    expect(kept.texts('/games/one'), {'a.txt': 'here'});
    // A task that could not start comes back later, and is kept as well.
    before.onLost!('build it', const ScError('agent', 1, 'no'));
    await tester.pump();
    expect(kept.last['/games/one']!.task.task, 'build it');
    expect(kept.texts('/games/one'), {'a.txt': 'here'});
    await tester.pump(const Duration(seconds: 2));
  });

  group('what waits for other repositories', () {
    Left left(String? folder, List<String> files) => (
      id: 'id-${folder ?? 'bad'}',
      folder: folder,
      files: files,
      message: false,
      tasks: 0,
      seen: '',
    );

    testWidgets('is said once, and opened or deleted', (tester) async {
      kept.others = [
        left('/games/gone', ['x', 'y', 'z', 'w', 'v']),
        left(null, []),
      ];
      await make().start('/games/two');
      kept.last['/games/two'] = (
        message: 'a thought',
        task: (task: '', waiting: const [], why: null),
        docs: const {},
        current: null,
      );
      kept.claimed.clear();
      final handle = tester.ensureSemantics();
      kept.last['/games/one'] = (
        message: '',
        task: (task: '', waiting: const [], why: null),
        docs: {'a.txt': Doc.back('a.txt', 'one\n', 'half')},
        current: null,
      );
      final m = await start(tester);
      expect(
        m.now.notice,
        allOf(
          contains('What you typed is back'),
          contains('waits for gone, one that cannot be told, two.'),
        ),
      );
      m.now.dismiss();
      await m.refresh();
      expect(m.now.notice, isNull);

      await tester.tap(at('open-folder'));
      await tester.pumpAndSettle();
      expect(find.textContaining('x, y, z and 2 more'), findsOneWidget);
      expect(find.text('Not saved: a message'), findsOneWidget);
      expect(find.textContaining('not there any more'), findsOneWidget);
      expect(at('kept:/games/gone'), findsNothing);
      final ids = onScreen(tester);
      expect(dumped(m), containsAll(ids.tappable));
      expect(ids.all.difference({'branch', 'error'}), dumped(m));

      // Deleting asks, and can be left.
      await tester.tap(at('forget:id-/games/gone'));
      await tester.pumpAndSettle();
      await tester.tap(at('forget-no'));
      await tester.pumpAndSettle();
      expect(kept.others, hasLength(2));
      await tester.tap(at('forget:id-/games/gone'));
      await tester.pumpAndSettle();
      kept.forgets = false;
      kept.others[0] = left('/games/gone', ['newer']);
      await tester.tap(at('forget-yes'));
      await tester.pumpAndSettle();
      expect(m.now.error, contains('It was not deleted'));
      expect(find.textContaining('newer'), findsOneWidget);
      kept.forgets = true;
      await tester.tap(at('forget:id-/games/gone'));
      await tester.pumpAndSettle();
      await tester.tap(at('forget-yes'));
      await tester.pumpAndSettle();
      expect(kept.others.single.folder, isNull);
      expect(find.textContaining('not there any more'), findsNothing);

      await tester.tap(at('kept:/games/two'));
      await tester.pumpAndSettle();
      expect(m.folder, '/games/two');
      expect(m.changes.message, 'a thought');
      await tester.pump(const Duration(seconds: 2));
      handle.dispose();
    });

    test('all that Delete takes is named', () {
      String said(List<String> files, bool message, int tasks) =>
          FoldersModel.waits((
            id: 'x',
            folder: '/f',
            files: files,
            message: message,
            tasks: tasks,
            seen: '',
          ));
      expect(said(['a'], false, 0), 'a');
      expect(said(['a'], true, 0), 'a and a message');
      expect(said([], false, 1), 'a task');
      expect(
        said(['a', 'b', 'c', 'd', 'e'], true, 2),
        'a, b, c, 2 more files, a message and 2 tasks',
      );
      expect(said([], false, 0), 'only spaces');
      expect(FoldersModel.waits(left(null, [])), contains('damaged'));
    });

    testWidgets('can be read and copied where its repository is gone', (
      tester,
    ) async {
      final copied = <String>[];
      tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
        SystemChannels.platform,
        (call) async {
          if (call.method == 'Clipboard.setData') {
            copied.add((call.arguments as Map)['text'] as String);
          }
          return null;
        },
      );
      addTearDown(
        () => tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
          SystemChannels.platform,
          null,
        ),
      );
      kept.last['/games/gone'] = (
        message: 'why it is so',
        task: (task: 'look at it', waiting: const ['and that'], why: null),
        docs: {
          'a.txt': Doc.back('a.txt', 'one\n', 'half\n\u202eof it'),
          'long': Doc.back('long', 'one\n', '${'x' * 19999}\u{1f600}end'),
        },
        current: null,
      );
      final handle = tester.ensureSemantics();
      final m = await start(tester, size: const Size(1204, 5200));
      await tester.tap(at('open-folder'));
      await tester.pumpAndSettle();
      expect(
        find.text('Not saved: a.txt, long, a message and 2 tasks'),
        findsOneWidget,
      );
      kept.reads = false;
      await tester.tap(at('read:x-/games/gone'));
      await tester.pumpAndSettle();
      expect(m.now.error, contains('It cannot be read'));
      expect(at('read-close'), findsNothing);
      kept.reads = true;
      await tester.tap(at('read:x-/games/gone'));
      await tester.pumpAndSettle();
      expect(m.now.error, isNull);
      for (final t in ['half', 'why it is so', 'look at it', 'and that']) {
        expect(find.text(t), findsOneWidget);
      }
      // What would turn the line around is shown, not done.
      expect(find.textContaining('\u202e'), findsNothing);
      expect(find.text('x' * 19999), findsOneWidget);
      expect(find.textContaining('Copy gives all 20004'), findsOneWidget);
      final ids = onScreen(tester);
      expect(ids.tappable, containsAll(['read-close', 'copy:0', 'copy:4']));
      expect(ids.all.difference({'branch', 'error', 'notice'}), dumped(m));
      final parts =
          (m.dumpState()['reading']! as Map)['parts']! as List<Object?>;
      expect(parts.last, {'name': 'A task', 'letters': 8});
      // None of a file's text is in the dump, though it is on the screen.
      expect(jsonEncode(m.dumpState()), isNot(contains('half')));
      expect(jsonEncode(m.dumpState()), isNot(contains('xxx')));

      await tester.tap(at('copy:0'));
      await tester.tap(at('copy:1'));
      await tester.pumpAndSettle();
      expect(copied, ['half\n\u202eof it', '${'x' * 19999}\u{1f600}end']);
      expect(m.now.notice, 'Copied: long.');
      await tester.tap(at('read-close'));
      await tester.pumpAndSettle();
      expect(at('read:x-/games/gone'), findsOneWidget);

      // It is not shown any longer than it is there, and as it was.
      await tester.tap(at('read:x-/games/gone'));
      await tester.pumpAndSettle();
      kept.mark = 'another text';
      await m.refresh();
      await tester.pumpAndSettle();
      expect(at('read-close'), findsNothing);
      await tester.tap(at('read:x-/games/gone'));
      await tester.pumpAndSettle();
      kept.last.remove('/games/gone');
      await m.refresh();
      await tester.pumpAndSettle();
      expect(at('read-close'), findsNothing);
      handle.dispose();
    });

    testWidgets('is put away with the list, and very much is not all shown', (
      tester,
    ) async {
      kept.last['/games/gone'] = (
        message: 'why',
        task: (task: '', waiting: const [], why: null),
        docs: {
          for (var i = 0; i < 5; i++)
            'f$i': Doc.back('f$i', 'x', '${'y' * 199}\n' * 90),
        },
        current: null,
      );
      final m = await start(tester);
      await m.chooseFolder();
      final f = m.folders!;
      await f.readLeft(f.kept.single.what);
      await tester.pumpAndSettle();
      expect(f.reading!.starts.join().length, 60000);
      expect(f.reading!.starts.last, '');
      await tester.drag(find.text('f0'), const Offset(0, -5e4));
      await tester.pumpAndSettle();
      expect(find.textContaining('Not shown, as there is'), findsWidgets);
      expect(at('copy:5'), findsOneWidget);
      m.keepFolder();
      await m.chooseFolder();
      await tester.pumpAndSettle();
      expect(f.reading, isNull);
      expect(at('read:x-/games/gone'), findsOneWidget);
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('fits a narrow window while it is read', (tester) async {
      kept.last['/games/gone'] = (
        message: 'why ' * 90,
        task: (task: '', waiting: const [], why: null),
        docs: {
          for (var i = 0; i < 40; i++)
            'a/long/way/to/a/file-$i': Doc.back('f$i', 'x', 'y' * 300),
        },
        current: null,
      );
      final m = await start(tester, size: const Size(330, 500));
      await m.chooseFolder();
      await m.folders!.readLeft(m.folders!.kept.single.what);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(at('read-close'), findsOneWidget);
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('nothing is said when nothing does', (tester) async {
      final m = await start(tester);
      expect(m.now.notice, isNull);
      await tester.pump(const Duration(seconds: 2));
    });
  });

  testWidgets('it is said at once that nothing is kept, and that it is again', (
    tester,
  ) async {
    final m = await start(tester);
    kept.works = false;
    await type(tester, m, 'a.txt', 'one');
    expect(m.now.notice, contains('is not kept until you save it'));
    expect(m.now.look, isTrue);
    m.code.dismiss();
    // Not said again for each letter.
    m.code.type('two');
    await tester.pump(const Duration(milliseconds: 1100));
    expect(m.now.notice, isNull);
    kept.works = true;
    m.code.type('three');
    await tester.pump(const Duration(milliseconds: 1100));
    kept.works = false;
    m.code.type('four');
    await tester.pump(const Duration(milliseconds: 1100));
    expect(m.now.notice, contains('is not kept until you save it'));
    kept.works = true;
    m.code.type('five');
    await tester.pump(const Duration(milliseconds: 1100));
    expect(m.now.notice, isNull);
    // Another word that is there stays.
    kept.works = false;
    m.code.type('six');
    await tester.pump(const Duration(milliseconds: 1100));
    m.now.notice = 'Something else';
    kept.works = true;
    m.code.type('seven');
    await tester.pump(const Duration(milliseconds: 1100));
    expect(m.now.notice, 'Something else');
  });

  testWidgets('what takes long to write is written less often', (tester) async {
    final m = await start(tester);
    kept.takes = const Duration(milliseconds: 200);
    await type(tester, m, 'a.txt', 'one');
    m.code.type('two');
    await tester.pump(const Duration(milliseconds: 1100));
    expect(kept.texts('/games/one'), {'a.txt': 'one'});
    kept.takes = Duration.zero;
    await tester.pump(const Duration(seconds: 9));
    expect(kept.texts('/games/one'), {'a.txt': 'two'});
    await type(tester, m, 'a.txt', 'three');
    expect(kept.texts('/games/one'), {'a.txt': 'three'});
  });

  testWidgets('it is not less often than every ten seconds', (tester) async {
    final m = await start(tester);
    kept.takes = const Duration(milliseconds: 1500);
    await type(tester, m, 'a.txt', 'one');
    kept.takes = Duration.zero;
    m.code.type('two');
    await tester.pump(const Duration(milliseconds: 10100));
    expect(kept.texts('/games/one'), {'a.txt': 'two'});
  });

  testWidgets('that nothing is kept is taken back on the screen that said it', (
    tester,
  ) async {
    final m = await start(tester);
    kept.works = false;
    await type(tester, m, 'a.txt', 'one');
    expect(m.code.notice, contains('not kept'));
    await m.show(Screen.changes);
    kept.works = true;
    m.changes.message = 'why';
    m.code.type('two');
    await tester.pump(const Duration(seconds: 2));
    expect(kept.texts('/games/one'), {'a.txt': 'two'});
    expect(m.code.notice, isNull);
  });

  testWidgets('what another window left meanwhile comes when it is opened', (
    tester,
  ) async {
    Draft of(String path, String text) => (
      message: '',
      task: (task: '', waiting: const [], why: null),
      docs: {path: Doc.back(path, 'one\n', text)},
      current: path,
    );
    final m = await start(tester);
    await type(tester, m, 'a.txt', 'mine');
    // Of the repository that is showing.
    kept.ended['/games/one'] = of('a.txt', 'theirs');
    await m.goTo('/games/one');
    await tester.pump(const Duration(seconds: 2));
    const all = {'a.txt': 'mine', 'a.txt.unsaved-2': 'theirs'};
    expect(m.code.unsaved.map((p, d) => MapEntry(p, d.text)), all);
    expect(kept.texts('/games/one'), all);
    expect(m.code.notice, contains('What you typed is back'));
    // Of one that was open before.
    await m.goTo('/games/two');
    kept.ended['/games/one'] = of('b.txt', 'later');
    await m.goTo('/games/one');
    await tester.pump(const Duration(seconds: 2));
    expect(m.code.unsaved.map((p, d) => MapEntry(p, d.text)), {
      ...all,
      'b.txt': 'later',
    });
    expect(kept.texts('/games/one'), {...all, 'b.txt': 'later'});
  });

  testWidgets('and is not written over when it is not opened after all', (
    tester,
  ) async {
    final m = await start(tester);
    await type(tester, m, 'a.txt', 'mine');
    kept.ended['/games/one'] = (
      message: 'theirs',
      task: (task: '', waiting: const [], why: null),
      docs: const {},
      current: null,
    );
    kept.meanwhile = () => m.folders!.wish();
    await m.goTo('/games/one');
    // And one more window.
    kept.ended['/games/one'] = (
      message: '',
      task: (task: 'build', waiting: const [], why: null),
      docs: const {},
      current: null,
    );
    await m.goTo('/games/one');
    const why = ScError('agent', 1, 'no');
    m.agents.draft = (task: 'test', waiting: const [], why: why);
    m.code.type('more');
    await tester.pump(const Duration(seconds: 2));
    expect(kept.last['/games/one']!.message, 'theirs');
    final t = kept.last['/games/one']!.task;
    expect((t.task, t.waiting.join(), t.why), ('test', 'build', why));
    expect(kept.texts('/games/one'), {'a.txt': 'more'});
  });

  testWidgets('what came for one that is not opened after all is kept', (
    tester,
  ) async {
    final m = await start(tester);
    kept.ended['/games/two'] = (
      message: 'theirs',
      task: (task: '', waiting: const [], why: null),
      docs: const {},
      current: null,
    );
    kept.meanwhile = () => m.folders!.wish();
    await m.goTo('/games/two');
    expect((m.folder, m.safe), ('/games/one', true));
    expect(await answerExit(m), AppExitResponse.exit);
    expect(kept.last['/games/two']!.message, 'theirs');
  });

  test('what two windows left is all there, and nothing twice', () {
    Draft of(String message, List<String> tasks, Map<String, String> files) => (
      message: message,
      task: (task: tasks.first, waiting: tasks.skip(1).toList(), why: null),
      docs: files.map((p, t) => MapEntry(p, Doc.back(p, 'h', t))),
      current: null,
    );
    final a = of('one\n', ['build'], {'a': 'mine'});
    final b = of('two', ['test', ''], {'a': 'theirs', 'b': 'x'});
    final all = both(a, b);
    for (final d in [all, both(all, b), both(all, a), both(both(all, b), b)]) {
      expect(d.message, 'one\n\n\ntwo');
      expect([d.task.task, ...d.task.waiting], ['build', 'test']);
      expect(d.docs.map((p, x) => MapEntry(p, x.text)), {
        'a': 'mine',
        'a.unsaved-2': 'theirs',
        'b': 'x',
      });
    }
    expect(
      both(of('prefix', [''], {}), of('fix', [''], {})).message,
      ['prefix', '', 'fix'].join('\n'),
    );
    final none = of(' ', [''], {});
    expect(both(none, b).message, 'two');
    expect(both(b, none).message, 'two');
    expect(both(none, b).task.waiting, ['test']);
  });

  testWidgets('it is kept again, whatever was written meanwhile', (
    tester,
  ) async {
    final m = await start(tester);
    await type(tester, m, 'a.txt', 'mine');
    final before = kept.last['/games/one']!;
    Draft theirs(String message) => (
      message: message,
      task: (task: '', waiting: const [], why: null),
      docs: const {},
      current: null,
    );
    kept.ended['/games/one'] = theirs('first');
    // Text from before it was known is written right after, and the
    // repository is not opened after all.
    void meanwhile() {
      m.folders!.wish();
      scheduleMicrotask(() => kept.last['/games/one'] = before);
    }

    kept.meanwhile = meanwhile;
    await m.goTo('/games/one');
    await tester.pump();
    expect(kept.last['/games/one']!.message, 'first');
    // Nor of one that was open before.
    kept.meanwhile = null;
    await m.goTo('/games/two');
    kept.ended['/games/one'] = theirs('second');
    kept.meanwhile = meanwhile;
    await m.goTo('/games/one');
    await tester.pump();
    expect(kept.last['/games/one']!.message, 'first\n\nsecond');
    await tester.pump(const Duration(seconds: 2));
  });

  test('a double click on Delete asks, and deletes nothing', () async {
    final l = (
      id: 'x',
      folder: '/games/gone',
      files: const ['a'],
      message: false,
      tasks: 0,
      seen: '',
    );
    kept.others = [l];
    final f = FoldersModel(
      _Disk(),
      Recent(null),
      keeper: kept,
      clock: () => DateTime(2026),
      make: (_) async {},
    );
    await f.refresh();
    f.askForget(l);
    await f.forget();
    expect((f.sureForget, kept.others.single), ('x', l));
    // Nor does it read what is under it then.
    await f.readLeft(l);
    expect(f.reading, isNull);
  });

  test('a double click on Read does not close it again', () async {
    var time = DateTime(2026);
    final f = FoldersModel(
      _Disk(),
      Recent(null),
      keeper: kept,
      clock: () => time,
      make: (_) async {},
    );
    kept.last['/games/gone'] = (
      message: 'why',
      task: (task: '', waiting: const [], why: null),
      docs: const {},
      current: null,
    );
    await f.refresh();
    await f.readLeft(f.kept.single.what);
    f.closeReading();
    expect(f.reading!.parts.single.text, 'why');
    time = time.add(const Duration(seconds: 1));
    f.closeReading();
    expect(f.reading, isNull);
  });

  group('closing', () {
    testWidgets('goes on when nothing is typed that is not saved', (
      tester,
    ) async {
      final m = await start(tester);
      expect(await answerExit(m), AppExitResponse.exit);
      // A message or a task is kept, and is no reason to ask.
      m.changes.typeMessage('a thought');
      expect(await answerExit(m), AppExitResponse.exit);
      expect(kept.last['/games/one']!.message, 'a thought');
    });

    for (final did in [true, false]) {
      testWidgets('waits for a text that is being written: $did', (
        tester,
      ) async {
        final m = await start(tester);
        final held = kept.held = Completer<bool>();
        m.changes.typeMessage('why');
        await tester.pump(const Duration(milliseconds: 1100));
        bool? may;
        unawaited(m.mayClose().then((x) => may = x));
        await tester.pump();
        expect((may, m.leaving), (null, false));
        kept
          ..held = null
          ..works = did;
        held.complete(did);
        await tester.pumpAndSettle();
        expect((may, m.leaving), did ? (true, false) : (null, true));
        if (!did) m.stay();
        await tester.pumpAndSettle();
      });
    }

    testWidgets('keeps what is typed while it waits for that', (tester) async {
      final m = await start(tester);
      m.changes.typeMessage('first');
      await tester.pump(const Duration(milliseconds: 1100));
      final held = kept.held = Completer<bool>();
      m.changes.typeMessage('first second');
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pump(const Duration(milliseconds: 50));
      m.changes.typeMessage('first second third');
      kept.held = null;
      held.complete(true);
      await tester.pump(const Duration(milliseconds: 1));
      expect(may, isTrue);
      expect(kept.last['/games/one']!.message, 'first second third');
    });

    testWidgets('and what is typed during the last write of all', (
      tester,
    ) async {
      final m = await start(tester);
      final held = kept.held = Completer<bool>();
      m.changes.typeMessage('first');
      await tester.pump(const Duration(milliseconds: 1100));
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      // It has nothing new to give, and only waits.
      await tester.pump(const Duration(milliseconds: 50));
      m.changes.typeMessage('first second');
      kept.held = null;
      held.complete(true);
      await tester.pump(const Duration(milliseconds: 1));
      expect(may, isTrue);
      expect(kept.last['/games/one']!.message, 'first second');
    });

    for (final later in [true, false]) {
      testWidgets('saves nothing away that another could not keep: $later', (
        tester,
      ) async {
        final m = await start(tester);
        kept.full.add('/games/one');
        await type(tester, m, 'a.txt', 'only here');
        await m.goTo('/games/two');
        await tester.pumpAndSettle();
        await type(tester, m, 'b.txt', 'two too');
        bool? may;
        unawaited(m.mayClose().then((x) => may = x));
        await tester.pumpAndSettle();
        expect(find.text('Close and lose it'), findsOneWidget);
        // The disk has room again, or not.
        if (later) kept.full.clear();
        await tester.tap(at('save-and-close'));
        await tester.pumpAndSettle();
        expect(files['/games/two']!.texts['b.txt'], 'two too');
        if (later) {
          expect(may, isTrue);
          expect(kept.texts('/games/one'), {'a.txt': 'only here'});
          return;
        }
        expect((may, m.leaving, m.safe), (null, true, false));
        expect(find.text('a.txt, in one'), findsOneWidget);
        expect(find.text('Close and lose it'), findsOneWidget);
        m.stay();
        await tester.pumpAndSettle();
        expect(may, isFalse);
      });
    }

    testWidgets('asks again when it cannot be kept any more', (tester) async {
      var time = DateTime(2026);
      clock = () => time;
      final m = await start(tester);
      await type(tester, m, 'a.txt', 'half');
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pumpAndSettle();
      expect(find.text('Close, save later'), findsOneWidget);
      // A task that could not start comes back meanwhile.
      kept.works = false;
      unawaited(m.agents.giveBack('look', const ScError('', 0, 'no')));
      await tester.tap(at('close-anyway'));
      await tester.pumpAndSettle();
      expect((may, m.leaving), (null, true));
      expect(find.text('Close and lose it'), findsOneWidget);
      // The second press of a double click was on the other words.
      await tester.tap(at('close-anyway'));
      await tester.pumpAndSettle();
      expect((may, m.leaving), (null, true));
      time = time.add(const Duration(seconds: 1));
      await tester.tap(at('close-anyway'));
      await tester.pumpAndSettle();
      expect(may, isTrue);
    });

    for (final safe in [true, false]) {
      testWidgets('does not wait for ever for a disk: kept before $safe', (
        tester,
      ) async {
        var time = DateTime(2026);
        clock = () => time;
        final m = await start(tester);
        if (safe) await type(tester, m, 'a.txt', 'half');
        final held = Completer<bool>();
        bool? may;
        if (safe) {
          unawaited(m.mayClose().then((x) => may = x));
          await tester.pumpAndSettle();
          expect(find.text('Close, save later'), findsOneWidget);
          kept.held = held;
          m.code.type('more');
          await tester.tap(at('close-anyway'));
        } else {
          kept.held = held;
          m.changes.typeMessage('why');
          unawaited(m.mayClose().then((x) => may = x));
        }
        await tester.pump(const Duration(seconds: 4));
        expect((may, m.leaving), (null, safe));
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        expect((may, m.leaving, m.safe), (null, true, false));
        expect(find.text('Close and lose it'), findsOneWidget);
        if (safe) {
          unawaited(m.leaveAnyway());
          await tester.pump();
          expect(may, isNull, reason: 'pressed for the other words');
          time = time.add(const Duration(seconds: 1));
          // At once: there is nothing to wait for.
          unawaited(m.leaveAnyway());
          await tester.pump();
          expect(may, isTrue);
          held.complete(true);
          kept.held = null;
          await tester.pumpAndSettle();
          return;
        }
        // It answers after all.
        kept.held = null;
        held.complete(true);
        await tester.pumpAndSettle();
        expect((may, m.leaving, m.safe), (null, true, true));
        expect(find.text('What you typed is kept now'), findsOneWidget);
        await tester.tap(at('close-anyway'));
        await tester.pumpAndSettle();
        expect(may, isTrue);
      });
    }

    testWidgets('a press for words that changed by themselves is none', (
      tester,
    ) async {
      var time = DateTime(2026);
      clock = () => time;
      final m = await start(tester);
      final before = m.agents;
      await m.goTo('/games/two');
      await type(tester, m, 'a.txt', 'half');
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pumpAndSettle();
      expect(m.safe, isTrue);
      time = time.add(const Duration(seconds: 1));
      kept.works = false;
      before.onLost!('and that', const ScError('agent', 1, 'no'));
      await tester.pumpAndSettle();
      expect(find.text('Close and lose it'), findsOneWidget);
      await tester.tap(at('close-anyway'));
      await tester.pumpAndSettle();
      expect((may, m.leaving), (null, true));
      m.stay();
      await tester.pumpAndSettle();
    });

    testWidgets('nor for a save that does not end', (tester) async {
      final m = await start(tester);
      await m.code.open('a.txt');
      m.code.type('half');
      final wait = files['/games/one']!.late['write'] = Completer<void>();
      unawaited(m.code.save());
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pump(const Duration(seconds: 6));
      await tester.pump();
      expect((may, m.leaving, m.safe), (null, true, true));
      await tester.tap(at('close-anyway'));
      await tester.pump();
      expect(may, isTrue);
      expect(kept.texts('/games/one'), {'a.txt': 'half'});
      wait.complete();
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('keeps what is typed where it goes back to meanwhile', (
      tester,
    ) async {
      final m = await start(tester);
      kept.full.addAll(['/games/one', '/games/two']);
      await type(tester, m, 'a.txt', 'one');
      await m.goTo('/games/two');
      await tester.pumpAndSettle();
      await type(tester, m, 'b.txt', 'old');
      await m.goTo('/games');
      await tester.pumpAndSettle();
      // One can be written now, which takes a while.
      kept.full.remove('/games/one');
      final held = kept.held = Completer<bool>();
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pump(const Duration(milliseconds: 10));
      kept.held = null;
      await m.goTo('/games/two');
      m.code.type('old and new');
      await tester.pump(const Duration(milliseconds: 1100));
      kept.full.clear();
      held.complete(true);
      await tester.pumpAndSettle();
      expect(may, isNull, reason: 'files are not saved');
      expect(kept.texts('/games/two'), {'b.txt': 'old and new'});
      m.stay();
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('waits for what came back while it waited', (tester) async {
      final m = await start(tester);
      m.agents.draft = (task: 'look', waiting: const [], why: null);
      final before = m.agents;
      await m.goTo('/games/two');
      await tester.pumpAndSettle();
      final first = kept.held = Completer<bool>();
      m.changes.typeMessage('why');
      await tester.pump(const Duration(milliseconds: 1100));
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pump(const Duration(milliseconds: 10));
      final second = kept.held = Completer<bool>();
      before.onLost!('and that', const ScError('agent', 1, 'no'));
      first.complete(true);
      await tester.pump(const Duration(milliseconds: 10));
      expect(may, isNull);
      kept.held = null;
      second.complete(true);
      await tester.pumpAndSettle();
      expect(may, isTrue);
      expect(
        kept.last['/games/one']!.tasks,
        unorderedEquals(['look', 'and that']),
      );
    });

    testWidgets('is not told that text is kept where nothing is', (
      tester,
    ) async {
      final m = make(keeps: false);
      await m.start('/games/one');
      m.changes.typeMessage('a thought');
      await m.goTo('/games/two');
      unawaited(m.mayClose());
      await tester.pump();
      expect((m.leaving, m.safe), (true, false));
      m.stay();
    });

    testWidgets('waits for that of a repository open before', (tester) async {
      final m = await start(tester);
      m.changes.typeMessage('why');
      final held = kept.held = Completer<bool>();
      await m.goTo('/games/two');
      await tester.pump();
      kept.held = null;
      bool? may;
      unawaited(m.mayClose().then((x) => may = x));
      await tester.pump(const Duration(seconds: 2));
      expect(may, isNull);
      held.complete(true);
      await tester.pumpAndSettle();
      expect(may, isTrue);
    });

    testWidgets('asks, and stays or goes as answered', (tester) async {
      final events = <String>[];
      final m = await start(tester, onEvent: events.add);
      await m.code.open('a.txt');
      m.code.type('half');
      final handle = tester.ensureSemantics();

      var answer = answerExit(m);
      await tester.pumpAndSettle();
      expect(m.leaving, isTrue);
      expect(kept.texts('/games/one'), {'a.txt': 'half'});
      expect(
        events.map(jsonDecode).map((e) => (e as Map)['event']),
        contains('asks'),
      );
      // Only the question can be used, and an agent reads the same.
      final ids = {'save-and-close', 'close-anyway', 'stay'};
      expect(onScreen(tester).tappable, ids);
      expect(onScreen(tester).all.where((i) => !ids.contains(i)), isEmpty);
      expect(dumped(m), ids);
      expect(find.text('A file is not saved'), findsOneWidget);
      // Asked to close once more: still one question.
      final twice = answerExit(m);
      await tester.tap(at('stay'));
      await tester.pumpAndSettle();
      expect(await answer, AppExitResponse.cancel);
      expect(await twice, AppExitResponse.cancel);
      expect((m.leaving, m.code.doc!.text), (false, 'half'));

      answer = answerExit(m);
      await tester.pumpAndSettle();
      await tester.sendKeyEvent(LogicalKeyboardKey.escape);
      expect(await answer, AppExitResponse.cancel);

      answer = answerExit(m);
      await tester.pumpAndSettle();
      await tester.tap(at('close-anyway'));
      expect(await answer, AppExitResponse.exit);
      expect(files['/games/one']!.asked, isEmpty);
      expect(kept.texts('/games/one'), {'a.txt': 'half'});

      answer = answerExit(m);
      await tester.pumpAndSettle();
      await tester.tap(at('save-and-close'));
      expect(await answer, AppExitResponse.exit);
      expect(files['/games/one']!.texts['a.txt'], 'half');
      expect(kept.last, isEmpty);
      handle.dispose();
    });

    testWidgets('keys and presses for what is under the question do nothing', (
      tester,
    ) async {
      final m = await start(tester);
      await m.code.open('a.txt');
      m.code.type('half');
      final changes = tester.getCenter(at('screen:changes'));
      final answer = answerExit(m);
      await tester.pumpAndSettle();
      await tester.tapAt(changes);
      for (final k in [LogicalKeyboardKey.digit2, LogicalKeyboardKey.keyS]) {
        await tester.sendKeyDownEvent(LogicalKeyboardKey.controlLeft);
        await tester.sendKeyEvent(k);
        await tester.sendKeyUpEvent(LogicalKeyboardKey.controlLeft);
      }
      await tester.pumpAndSettle();
      expect(m.screen, Screen.code);
      expect(files['/games/one']!.asked, isEmpty);
      m.stay();
      await answer;
    });

    testWidgets('does not save over what somebody else did', (tester) async {
      final m = await start(tester);
      await type(tester, m, 'a.txt', 'mine');
      files['/games/one']!.texts['a.txt'] = 'theirs';
      m.screen = Screen.changes;
      var answer = answerExit(m);
      await tester.pumpAndSettle();
      // It was not known yet; the save finds out.
      await tester.tap(at('save-and-close'));
      await tester.pumpAndSettle();
      expect(await answer, AppExitResponse.cancel);
      expect((m.screen, m.leaving), (Screen.code, false));
      expect(m.code.error, contains('changed by someone else'));
      expect(files['/games/one']!.texts['a.txt'], 'theirs');

      answer = answerExit(m);
      await tester.pumpAndSettle();
      expect(m.canSaveAll, isFalse);
      expect(find.textContaining('choose which version'), findsOneWidget);
      await m.saveAndLeave();
      expect(m.leaving, isTrue);
      unawaited(m.leaveAnyway());
      expect(await answer, AppExitResponse.exit);
      expect(kept.texts('/games/one'), {'a.txt': 'mine'});
    });

    testWidgets('names files of the repositories that were open before', (
      tester,
    ) async {
      final m = await start(tester);
      await type(tester, m, 'a.txt', 'here');
      await m.goTo('/games/two');
      final times = kept.times;
      final answer = answerExit(m);
      await tester.pumpAndSettle();
      // What is kept there is not written once more.
      expect(kept.times, lessThanOrEqualTo(times + 1));
      expect(find.text('a.txt, in one'), findsOneWidget);
      expect(m.canSaveAll, isFalse);
      expect((m.dumpState()['leaving']! as Map)['elsewhere'], {
        '/games/one': ['a.txt'],
      });
      unawaited(m.leaveAnyway());
      expect(await answer, AppExitResponse.exit);
    });

    testWidgets('says so when it cannot be kept', (tester) async {
      kept.works = false;
      final m = await start(tester);
      m.changes.typeMessage('a thought');
      final answer = answerExit(m);
      await tester.pumpAndSettle();
      expect(find.text('Something you typed is not kept'), findsOneWidget);
      expect(find.text('Close and lose it'), findsOneWidget);
      m.stay();
      expect(await answer, AppExitResponse.cancel);
      // It is tried again.
      kept.works = true;
      expect(await answerExit(m), AppExitResponse.exit);
    });

    testWidgets('waits for a save that is under way', (tester) async {
      final m = await start(tester);
      await m.code.open('a.txt');
      m.code.type('half');
      final wait = files['/games/one']!.late['write'] = Completer<void>();
      unawaited(m.code.save());
      var answered = false;
      final answer = answerExit(m).whenComplete(() => answered = true);
      await tester.pump(const Duration(seconds: 1));
      expect((answered, m.leaving), (false, false));
      wait.complete();
      expect(await answer, AppExitResponse.exit);
      expect(files['/games/one']!.texts['a.txt'], 'half');
    });

    testWidgets('stays when something was typed during its save', (
      tester,
    ) async {
      final m = await start(tester);
      await m.code.open('a.txt');
      m.code.type('half');
      final answer = answerExit(m);
      await tester.pump();
      final wait = files['/games/one']!.late['write'] = Completer<void>();
      final save = m.saveAndLeave();
      await tester.pump();
      m.code.type('whole');
      wait.complete();
      await save;
      expect(await answer, AppExitResponse.cancel);
      expect(files['/games/one']!.texts['a.txt'], 'half');
      expect(m.code.unsaved.keys, ['a.txt']);
      await tester.pump(const Duration(seconds: 2));
    });

    testWidgets('the question fits a small window', (tester) async {
      final m = await start(tester, size: const Size(330, 360));
      for (var n = 0; n < 9; n++) {
        m.code
          ..setFind('a/long/way/to/a/file/with/a/long/name-$n.txt')
          ..create()
          ..type('x');
      }
      final answer = answerExit(m);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
      expect(find.text('and 3 more'), findsOneWidget);
      m.stay();
      await answer;
      await tester.pump(const Duration(seconds: 2));
    });
  });

  group('on disk', () {
    late Directory home;
    setUp(() => home = Directory.systemTemp.createTempSync('sc-unsaved'));
    tearDown(() => home.deleteSync(recursive: true));

    /// As the keeper tells one text from another.
    String seen(File f) {
      final s = f.statSync();
      return '${s.size} ${s.modified.microsecondsSinceEpoch}';
    }

    Draft draft(
      Map<String, String> files, {
      String message = '',
      List<String> tasks = const [],
    }) => (
      message: message,
      task: (task: '', waiting: tasks, why: null),
      docs: {
        for (final MapEntry(key: p, value: t) in files.entries)
          p: Doc.back(p, 'hash of $p', t, windows: p.startsWith('w')),
      },
      current: files.keys.firstOrNull,
    );
    Map<String, String>? texts(Draft? d) =>
        d?.docs.map((p, x) => MapEntry(p, x.text));
    List<File> kept() => [
      for (final f in Directory('${home.path}/app-unsaved').listSync())
        if (f.path.endsWith('.json')) f as File,
    ];

    test('it comes back as it was', () async {
      final a = DiskKeeper.of(home.path)!;
      expect(await a.keep('/one', draft({'a': 'x'})), isFalse);
      expect(await a.claim('/one'), isNull);
      expect(await a.keep('/one', draft({'a': 'ä\n', 'w': 'x\n'})), isTrue);
      expect(await a.keep('/one', draft({'a': 'ö\n', 'w': 'x\n'})), isTrue);
      expect(await a.claim('/two'), isNull);
      // Only what an app left that is gone is given.
      expect(await a.claim('/one'), isNull);
      expect(kept(), hasLength(1));
      await a.close();

      final b = DiskKeeper.of(home.path)!;
      final back = await b.claim('/one');
      expect(texts(back), {'a': 'ö\n', 'w': 'x\n'});
      final w = back!.docs['w']!;
      expect(
        (w.hash, w.windows, w.dirty, back.current),
        ('hash of w', true, true, 'a'),
      );
      expect(await b.keep('/one', draft({}, tasks: ['later'])), isTrue);
      expect(kept(), hasLength(1));
      expect(await b.keep('/one', draft({})), isTrue);
      expect(kept(), isEmpty);
      // Windows deletes no folder with a file in it that is open.
      await b.close();
    });

    test('nobody else can read it', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'x'}));
      final mode = FileStat.statSync('${home.path}/app-unsaved').mode;
      expect(mode & 0x3f, 0);
      await a.close();
      // Nor when somebody had opened it.
      Process.runSync('chmod', ['755', '${home.path}/app-unsaved']);
      final b = DiskKeeper.of(home.path)!;
      expect(texts(await b.claim('/one')), {'a': 'x'});
      expect(FileStat.statSync('${home.path}/app-unsaved').mode & 0x3f, 0);
      await b.close();
    }, testOn: '!windows');

    test(
      'the lines to stop at are beside it, and no text that waits',
      () async {
        final a = DiskKeeper.of(home.path)!;
        final dir = Directory('${home.path}/app-unsaved');
        List<File> files() => [
          for (final f in dir.listSync())
            if (f.path.endsWith('.stops')) f as File,
        ];
        expect(await a.stops('/one'), '');
        await a.keepStops('/one', 'x');
        expect(dir.existsSync(), isFalse, reason: 'nobody closed it yet');
        await a.claim('/one');
        await a.keepStops('/one', 'x');
        await a.keepStops('/one', 'xy');
        expect((await a.stops('/one'), await a.stops('/two')), ('xy', ''));
        await a.close();
        final b = DiskKeeper.of(home.path)!;
        expect(await b.left(), isEmpty);
        expect(await b.claim('/one'), isNull);
        expect(await b.stops('/one'), 'xy');
        final f = files().single;
        final had = f.readAsStringSync();
        for (final bad in ['{', had.replaceFirst('/one', '/two')]) {
          f.writeAsStringSync(bad);
          expect(await b.stops('/one'), '');
        }
        // An app that was killed while it wrote left another.
        files().single.copySync('${files().single.path}.new');
        await b.keepStops('/one', '');
        expect(dir.listSync().where((f) => f.path.contains('.stops')), isEmpty);
        // Those of a repository that is gone go with time.
        final here = home.path;
        for (final of in ['/one', here]) {
          await b.claim(of);
          await b.keepStops(of, 'x');
        }
        await b.left();
        expect(files(), hasLength(2));
        for (final f in files()) {
          f.setLastModifiedSync(
            DateTime.now().subtract(const Duration(days: 31)),
          );
        }
        await b.left();
        expect(files(), hasLength(1));
        expect(await b.stops(here), 'x');
        // It was seen now, which the next time counts from. One that is
        // being written in another window stays.
        final half = File('${files().single.path}.new')..writeAsStringSync('{');
        files().single.setLastModifiedSync(
          DateTime.now().subtract(const Duration(days: 29)),
        );
        await b.left();
        expect(half.existsSync(), isTrue);
        final age = DateTime.now().difference(
          files().single.lastModifiedSync(),
        );
        expect(age.inHours, 0);
        await b.close();
      },
    );

    test('`sc` closes it to others before anything is in it', () async {
      final dir = Directory('${home.path}/app-unsaved');
      var asked = 0;
      final a = DiskKeeper.of(
        home.path,
        shut: () async {
          asked++;
          expect(dir.listSync(), isEmpty);
        },
      )!;
      await a.claim('/one');
      expect(asked, 1);
      expect(await a.keep('/one', draft({'a': 'x'})), isTrue);
      await a.close();
      // Where that does not work nothing is kept, and it is said. What is
      // there from before is not lost.
      final b = DiskKeeper.of(
        home.path,
        shut: () async => throw const ScError('private', 2, 'no'),
      )!;
      expect(await b.claim('/two'), isNull);
      expect(await b.keep('/two', draft({'b': 'y'})), isFalse);
      await b.keepStops('/two', 'x');
      expect(await b.stops('/two'), '');
      expect((await b.left()).single.files, ['a']);
      await b.close();
    });

    test(
      'what an older version left open is closed when it is listed',
      () async {
        final dir = Directory('${home.path}/app-unsaved');
        var asked = 0;
        Future<void> shut() async => asked++;
        final k = DiskKeeper.of(home.path, shut: shut)!;
        // Where there is nothing, nothing is made.
        expect(await k.left(), isEmpty);
        expect((asked, dir.existsSync()), (0, false));
        dir.createSync();
        await k.left();
        expect(asked, 1);
        // With a repository open that was done.
        await k.claim('/one');
        await k.left();
        expect(asked, 2);
        await k.close();
        if (Platform.isWindows) return;
        Process.runSync('chmod', ['755', dir.path]);
        await DiskKeeper.of(home.path)!.left();
        expect(dir.statSync().mode & 0x3f, 0);
      },
    );

    test(
      'on Windows a file in it that is open keeps it in its place',
      () async {
        // On other systems the app looks before it writes (below).
        final dir = Directory('${home.path}/app-unsaved');
        final a = DiskKeeper.of(home.path, shut: () async {})!;
        await a.claim('/one');
        void swap() => dir.renameSync('${home.path}/away');
        expect(swap, throwsA(isA<FileSystemException>()));
        expect(await a.keep('/one', draft({'a': 'x'})), isTrue);
        expect(swap, throwsA(isA<FileSystemException>()));
        expect(kept(), hasLength(1));
        await a.close();
        // It was the open file.
        swap();
      },
      testOn: 'windows',
    );

    test('`sc` itself closes it, for one person', () async {
      final sc = CliScSource(
        sc: Platform.environment['SC_BIN']!,
        repo: home.path,
        environment: {'SC_HOME': home.path},
      );
      final win = Platform.isWindows;
      final dir = Directory('${home.path}/app-unsaved')..createSync();
      final old = File('${dir.path}/old')..writeAsStringSync('');
      void open(String path, String to) {
        final r = win
            ? Process.runSync('icacls', [path, '/grant', '*S-1-1-0:$to'])
            : Process.runSync('chmod', ['755', path]);
        expect(r.exitCode, 0, reason: '${r.stdout}${r.stderr}');
      }

      open(dir.path, '(OI)(CI)F');
      open(old.path, 'F');
      final a = DiskKeeper.of(
        home.path,
        shut: () => sc.say(['private', 'close-unsaved']),
      )!;
      await a.claim('/one');
      expect(await a.keep('/one', draft({'a': 'x'})), isTrue);
      if (win) {
        for (final f in [dir, ...dir.listSync()]) {
          final r = Process.runSync('icacls', [f.path]);
          // One person, and no group of them.
          expect(RegExp(r':\(').allMatches(r.stdout as String), hasLength(1));
        }
      } else {
        expect(dir.statSync().mode & 0x3f, 0);
      }
      await a.close();
      final b = DiskKeeper.of(home.path)!;
      expect(texts(await b.claim('/one')), {'a': 'x'});
      await b.close();
    }, skip: Platform.environment['SC_BIN'] == null ? 'needs SC_BIN' : null);

    test('what is damaged is put aside, not written over', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'x'}));
      await a.close();
      kept().single.writeAsStringSync('{"folder":');
      final b = DiskKeeper.of(home.path)!;
      expect(await b.claim('/one'), isNull);
      expect(await b.keep('/one', draft({'b': 'y'})), isTrue);
      final all = Directory('${home.path}/app-unsaved').listSync();
      expect([
        for (final f in all.whereType<File>())
          if (!f.path.endsWith('.lock')) f.readAsStringSync(),
      ], contains('{"folder":'));
      await b.close();

      // Nor what is of another folder.
      final f = kept().single;
      f.writeAsStringSync(f.readAsStringSync().replaceFirst('/one', '/two'));
      final c = DiskKeeper.of(home.path)!;
      expect(await c.claim('/one'), isNull);
      await c.close();
    });

    test('where it cannot be written, that is said', () async {
      File('${home.path}/app-unsaved').writeAsStringSync('');
      final a = DiskKeeper.of(home.path)!;
      expect(await a.claim('/one'), isNull);
      expect(await a.keep('/one', draft({'a': 'x'})), isFalse);
      expect(await a.keep('/one', draft({})), isTrue);

      final b = DiskKeeper.of('${home.path}/sc')!;
      await b.claim('/one');
      // As on a full disk: the new file cannot be made.
      final lock = Directory('${home.path}/sc/app-unsaved')
          .listSync()
          .firstWhere((f) => f.path.endsWith('.lock'))
          .path;
      Directory(lock.replaceFirst(RegExp(r'lock$'), 'json.new')).createSync();
      expect(await b.keep('/one', draft({'a': 'x'})), isFalse);
      await b.close();
    });

    test('what waits for others is listed and deleted', () async {
      final a = DiskKeeper.of(home.path)!;
      for (final f in ['/one', '/two', '/three']) {
        await a.claim(f);
        await a.keep(f, draft({'in $f': 'x'}));
      }
      await a.close();
      final dir = Directory('${home.path}/app-unsaved');
      final broken = kept().firstWhere(
        (f) => f.readAsStringSync().contains('/three'),
      )..writeAsStringSync('{');
      File('${broken.path}.1798231111111').writeAsStringSync('{"old');
      File('${broken.path}.new').writeAsStringSync('half');
      // A program that makes backups can leave the folder out.
      expect(
        File('${dir.path}/CACHEDIR.TAG').readAsStringSync(),
        startsWith('Signature: 8a477f597d28d172789f06886806bc55\n'),
      );

      final b = DiskKeeper.of(home.path)!;
      await b.claim('/one');
      Future<List<String>> all() async =>
          [for (final l in await b.left()) '${l.folder} ${l.files}']..sort();
      expect(await all(), ['/two [in /two]', 'null []', 'null []']);
      expect(File('${broken.path}.new').existsSync(), isFalse);
      // Its own is not among them, and not to be deleted by it.
      final own = kept().firstWhere(
        (f) => f.readAsStringSync().contains('/one'),
      );
      final mine = (
        id: own.uri.pathSegments.last,
        folder: '/one',
        files: const <String>[],
        message: false,
        tasks: 0,
        seen: seen(own),
      );
      expect(await b.read(mine), isNull);
      expect(await b.forget(mine), isFalse);
      expect(own.existsSync(), isTrue);
      for (final l in await b.left()) {
        expect(await b.forget(l), isTrue);
      }
      expect(await all(), isEmpty);
      expect(kept(), hasLength(1));
      // Not even a lock beside what was put aside.
      expect(dir.listSync().where((f) => f.path.contains('.json.')), isEmpty);
      expect(await DiskKeeper.of('${home.path}/no')!.left(), isEmpty);
      await b.close();
    });

    test('it is read as it was, and as it lies there when damaged', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep(
        '/one',
        draft({'a': 'x\n'}, message: 'why', tasks: ['one', ' ']),
      );
      await a.close();
      final b = DiskKeeper.of(home.path)!;
      final l = (await b.left()).single;
      expect((l.files.single, l.message, l.tasks), ('a', true, 1));
      expect(await b.read(l), [
        (name: 'a', text: 'x\n'),
        (name: 'The message', text: 'why'),
        (name: 'A task', text: 'one'),
      ]);
      kept().single.writeAsBytesSync([...'{"text":"some'.codeUnits, 0xff]);
      expect(await b.read(l), isNull);
      final broken = (await b.left()).single;
      expect((broken.folder, broken.message, broken.tasks), (null, false, 0));
      expect((await b.read(broken))!.single.text, '{"text":"some\ufffd');
      // Reading it takes nothing away.
      expect((await b.left()).single.seen, broken.seen);
      await b.close();
    });

    test(
      'what a window left stays when it does not fit with the rest',
      () async {
        final a = DiskKeeper.of(home.path)!;
        await a.claim('/one');
        final half = 'x' * (DiskKeeper.mostText ~/ 2 + 1);
        await a.keep('/one', draft({'a': half}));
        final its = File(kept().single.path.replaceFirst('-0.json', '-1.json'))
          ..writeAsStringSync(
            jsonEncode({
              ...jsonDecode(kept().single.readAsStringSync()) as Map,
              'files': [
                {'path': 'b', 'from': 'new', 'windows': false, 'text': half},
              ],
            }),
          );
        expect((await a.claim('/one'))!.docs.keys, ['b']);
        expect(its.existsSync(), isTrue);
        await a.close();
      },
    );

    test('the app and its list of folders ask the same keeper', () {
      AppModel of(List<String> args) => appFor(
        Options.parse(args, const {}, windows: false),
        started: '/games/one',
        disk: _Disk(),
        recent: Recent(File('${home.path}/app-recent.json')),
      );
      final m = of(const []);
      expect(m.keeper, isA<DiskKeeper>());
      expect(m.folders!.keeper, same(m.keeper));
      // Windows has no `chmod`; what is asked of `sc` there is the next test.
      expect((m.keeper! as DiskKeeper).shut != null, Platform.isWindows);
      // A single read leaves no trace.
      final one = of(const ['--dump-state']);
      expect((one.keeper, one.folders), (null, null));
    });

    test('on Windows the app has `sc` close the folder', () async {
      final win = Platform.isWindows;
      final sc = File('${home.path}/${win ? 'sc.bat' : 'sc'}')
        ..writeAsStringSync(
          win
              ? '@echo %SC_AGENT% %*>>asked\r\n'
              : '#!/bin/sh\necho "\$SC_AGENT \$*" >> asked\n',
        );
      if (!win) Process.runSync('chmod', ['755', sc.path]);
      final m = appFor(
        Options.parse(['--sc', sc.path, '--agent'], const {}, windows: win),
        started: '/games/one',
        disk: _Disk(),
        recent: Recent(File('${home.path}/app-recent.json')),
        windows: true,
      );
      final k = m.keeper! as DiskKeeper;
      await k.claim('/one');
      expect(
        File('${home.path}/asked').readAsStringSync().trim(),
        // As every other `sc` of the app, it hears who that works for.
        '${Platform.environment['SC_AGENT'] ?? 'app'} private close-unsaved',
      );
      await k.close();
    });

    test('nothing is written where a link leads', () async {
      final dir = Directory('${home.path}/app-unsaved')..createSync();
      final seen = File('${home.path}/seen');
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.close();
      final lock = dir.listSync().firstWhere((f) => f.path.endsWith('.lock'));
      final next = lock.path.replaceFirst(RegExp(r'lock$'), 'json.new');
      final tag = File('${dir.path}/CACHEDIR.TAG')..deleteSync();
      for (final path in [next, tag.path]) {
        final link = Link(path)..createSync(seen.path);
        for (final shut in [null, () async {}]) {
          final b = DiskKeeper.of(home.path, shut: shut)!;
          expect(await b.claim('/one'), isNull);
          expect(await b.keep('/one', draft({'a': 'x'})), isFalse);
          expect(seen.existsSync(), isFalse);
          await b.close();
        }
        link.deleteSync();
      }
      // The folder itself is none either, before and after it was looked at.
      final c = DiskKeeper.of(home.path)!;
      await c.claim('/one');
      expect(await c.keep('/one', draft({'a': 'x'})), isTrue);
      dir.renameSync('${home.path}/away');
      final other = Directory('${home.path}/other')..createSync();
      void mode(String m) => Process.runSync('chmod', [m, other.path]);
      mode('700');
      Link(dir.path).createSync(other.path);
      expect(await c.keep('/one', draft({'a': 'y'})), isFalse);
      await c.close();
      mode('755');
      final d = DiskKeeper.of(home.path)!;
      await d.claim('/one');
      expect(await d.keep('/one', draft({'a': 'z'})), isFalse);
      expect(other.statSync().mode & 0x3f, isNot(0));
      expect(seen.existsSync(), isFalse);
      expect(other.listSync(), isEmpty);
    }, testOn: '!windows');

    test('nor into a file that somebody has open', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'x'}));
      final next = File('${kept().single.path}.new')..writeAsStringSync('');
      final open = next.openSync();
      expect(await a.keep('/one', draft({'a': 'yy'})), isTrue);
      expect(open.lengthSync(), 0);
      open.closeSync();
      expect(next.existsSync(), isFalse);
      await a.close();
      final b = DiskKeeper.of(home.path)!;
      expect(texts(await b.claim('/one')), {'a': 'yy'});
      await b.close();
    }, testOn: '!windows');

    test('text that changed since it was shown is not deleted', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'x'}));
      await a.close();
      final b = DiskKeeper.of(home.path)!;
      final shown = (await b.left()).single;
      final c = DiskKeeper.of(home.path)!;
      final d = await c.claim('/one');
      await c.keep('/one', both(d!, draft({'new': 'y'})));
      await c.close();
      expect(await b.read(shown), isNull);
      expect(await b.forget(shown), isFalse);
      final now = (await b.left()).single;
      expect(now.files, ['a', 'new']);
      // Nor where one died while it wrote.
      final next = File('${kept().single.path}.new')..writeAsStringSync('{');
      expect(await b.forget(now), isFalse);
      next.deleteSync();
      expect(await b.forget(now), isTrue);
      expect(kept(), isEmpty);
    });

    test('an app that died while it wrote', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'old'}));
      await a.close();
      final file = kept().single, next = File('${file.path}.new');
      final old = file.readAsStringSync();
      final whole = old.replaceFirst('"old"', '"newest"');
      Future<List<List<String>>> listed() async {
        final b = DiskKeeper.of(home.path)!;
        final all = [
          for (final l in await b.left()) ['${l.folder}', ...l.files],
        ];
        expect(next.existsSync(), isFalse);
        return all;
      }

      Future<Map<String, String>?> found() async {
        final b = DiskKeeper.of(home.path)!;
        final d = await b.claim('/one');
        await b.close();
        expect(next.existsSync(), isFalse);
        return texts(d);
      }

      for (final list in [true, false]) {
        Future<void> look() async {
          if (list) expect(await listed(), hasLength(1));
        }

        // Its first text, whole: there is no other.
        file.deleteSync();
        next.writeAsStringSync(whole);
        await look();
        expect(await found(), {'a': 'newest'});
        // Whole, over an older one.
        file.writeAsStringSync(old);
        next.writeAsStringSync(whole);
        await look();
        expect(await found(), {'a': 'newest'});
        // Not to its end.
        file.writeAsStringSync(old);
        next.writeAsStringSync(whole.substring(0, 20));
        await look();
        expect(await found(), {'a': 'old'});
      }
      // Not to its end, and the first: some of it can be read by a person.
      file.deleteSync();
      next.writeAsStringSync(whole.substring(0, 20));
      expect(await listed(), [
        ['null'],
      ]);
      expect(file.readAsStringSync(), whole.substring(0, 20));
      file.deleteSync();
      next.writeAsStringSync('');
      expect(await listed(), isEmpty);
      // What was saved since does not come back.
      final c = DiskKeeper.of(home.path)!;
      await c.claim('/one');
      next.writeAsStringSync(whole);
      expect(await c.keep('/one', draft({})), isTrue);
      expect(next.existsSync(), isFalse);
      await c.close();
    });

    test('what a window left that ended later comes too', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'mine'}));
      final first = kept().single.path;
      final its = File(first.replaceFirst('-0.json', '-1.json'));
      its.writeAsStringSync(
        File(first).readAsStringSync().replaceFirst('"mine"', '"theirs"'),
      );
      expect(texts(await a.claim('/one')), {'a': 'theirs'});
      expect(its.existsSync(), isFalse);
      // Also when it died while it wrote for the first time.
      final next = File('${its.path}.new')
        ..writeAsStringSync(
          File(first).readAsStringSync().replaceFirst('"theirs"', '"its last"'),
        );
      expect(texts(await a.claim('/one')), {
        'a': 'mine',
        'a.unsaved-2': 'its last',
      });
      expect(next.existsSync(), isFalse);
      expect(await a.claim('/one'), isNull);
      // Kept with the rest at once, and nothing of it is held any more.
      final root = Platform.environment['FLUTTER_ROOT']!;
      final other = await Process.start('$root/bin/cache/dart-sdk/bin/dart', [
        'test/tools/hold_lock.dart',
        first.replaceFirst('-0.json', '-1.lock'),
      ]);
      await other.stdin.close();
      expect(
        await other.stdout.transform(utf8.decoder).join(),
        contains('held'),
      );
      await a.close();
      final b = DiskKeeper.of(home.path)!;
      expect(texts(await b.claim('/one')), {
        'a': 'mine',
        'a.unsaved-2': 'theirs',
        'a.unsaved-2.unsaved-2': 'its last',
      });
      await b.close();
    });

    test('one that cannot be taken does not cost the others', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'first'}));
      await a.close();
      final dir = '${home.path}/app-unsaved';
      final first = kept().single.path;
      String at(int n, String end) => first.replaceFirst('-0.json', '-$n.$end');
      File(at(1, 'json')).writeAsStringSync('{}');
      Directory(at(1, 'lock')).createSync();
      File(at(2, 'json')).writeAsStringSync(
        File(first).readAsStringSync().replaceFirst('"first"', '"third"'),
      );
      // Nor does the mark for backups.
      File('$dir/CACHEDIR.TAG').deleteSync();
      Directory('$dir/CACHEDIR.TAG').createSync();
      final b = DiskKeeper.of(home.path)!;
      expect(await b.left(), hasLength(2));
      expect(texts(await b.claim('/one')), {
        'a': 'first',
        'a.unsaved-2': 'third',
      });
      await b.close();
    });

    test('one that is no text is listed, to be deleted', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'x'}));
      await a.close();
      kept().single.writeAsBytesSync([0xff, 0xfe, 0x00]);
      final b = DiskKeeper.of(home.path)!;
      final l = (await b.left()).single;
      expect(l.folder, isNull);
      expect(await b.forget(l), isTrue);
    });

    test('long text is listed too', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'x' * (1 << 19)}));
      await a.close();
      final l = (await DiskKeeper.of(home.path)!.left()).single;
      expect((l.folder, l.files.join()), ('/one', 'a'));
    });

    test('very long text is kept whole, up to a limit', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      final long = 'ä\n' * (1 << 18);
      expect(await a.keep('/one', draft({'a': long})), isTrue);
      final part = 'x' * (DiskKeeper.mostText ~/ 2);
      expect(
        await a.keep('/one', draft({'a': part, 'b': '${part}x'})),
        isFalse,
      );
      await a.close();
      final b = DiskKeeper.of(home.path)!;
      expect(texts(await b.claim('/one')), {'a': long});
      await b.close();
    });

    test('two windows keep their own, and what both left is found', () async {
      final a = DiskKeeper.of(home.path)!;
      await a.claim('/one');
      await a.keep('/one', draft({'a': 'first', 'b': 'same'}));
      await a.close();
      final lock = kept().single.path.replaceFirst(RegExp(r'json$'), 'lock');
      final root = Platform.environment['FLUTTER_ROOT']!;
      final other = await Process.start('$root/bin/cache/dart-sdk/bin/dart', [
        'test/tools/hold_lock.dart',
        lock,
      ]);
      expect(
        await other.stdout.transform(utf8.decoder).first,
        contains('held'),
      );
      // That window is there: its text stays with it.
      final b = DiskKeeper.of(home.path)!;
      expect(await b.claim('/one'), isNull);
      // Nor is it listed, or deleted.
      expect(await b.left(), isEmpty);
      final its = (
        id: kept().single.uri.pathSegments.last,
        folder: '/one',
        files: const <String>[],
        message: false,
        tasks: 0,
        seen: seen(kept().single),
      );
      expect(await b.read(its), isNull);
      expect(await b.forget(its), isFalse);
      await b.keep(
        '/one',
        draft(
          {'a': 'second', 'b': 'same', 'c': 'z'},
          message: 'm',
          tasks: ['later'],
        ),
      );
      expect(kept(), hasLength(2));
      await other.stdin.close();
      await other.exitCode;
      await b.close();

      // Both are gone.
      final c = DiskKeeper.of(home.path)!;
      final all = await c.claim('/one');
      expect(texts(all), {
        'a': 'first',
        'b': 'same',
        'a.unsaved-2': 'second',
        'c': 'z',
      });
      expect((all!.message, all.task.waiting.join()), ('m', 'later'));
      expect(kept(), hasLength(1));
      await c.close();
      final d = DiskKeeper.of(home.path)!;
      expect(texts(await d.claim('/one')), texts(all));
      await d.close();
    });
  });
}
