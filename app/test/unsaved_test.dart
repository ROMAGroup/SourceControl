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
  int times = 0;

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
    claimed.add(folder);
    return switch (last[folder]) {
      final d? => _copy(d),
      null => null,
    };
  }

  @override
  Future<bool> keep(String folder, Draft draft) async {
    if (!claimed.contains(folder)) throw StateError('not claimed: $folder');
    times++;
    if (!works) return false;
    draft.isEmpty ? last.remove(folder) : last[folder] = _copy(draft);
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
  setUp(() {
    kept = _Kept();
    files = {
      for (final f in ['/games/one', '/games/two'])
        f: FakeCodeSource(files: {'a.txt': 'one\n', 'b.txt': 'two\n'}),
    };
  });

  AppModel make({void Function(String)? onEvent}) {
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
      onEvent: onEvent,
    );
    return AppModel(
      at('/games/one'),
      asked: '/games/one',
      screen: Screen.code,
      keeper: kept,
      open: at,
      folders: FoldersModel(
        _Disk(),
        Recent(null),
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
      m.leaveAnyway();
      expect(await answer, AppExitResponse.exit);
      expect(kept.texts('/games/one'), {'a.txt': 'mine'});
    });

    testWidgets('names files of the repositories that were open before', (
      tester,
    ) async {
      final m = await start(tester);
      await type(tester, m, 'a.txt', 'here');
      await m.goTo('/games/two');
      final answer = answerExit(m);
      await tester.pumpAndSettle();
      expect(find.text('a.txt, in one'), findsOneWidget);
      expect(m.canSaveAll, isFalse);
      expect((m.dumpState()['leaving']! as Map)['elsewhere'], {
        '/games/one': ['a.txt'],
      });
      m.leaveAnyway();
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
          .single
          .path;
      Directory(lock.replaceFirst(RegExp(r'lock$'), 'json.new')).createSync();
      expect(await b.keep('/one', draft({'a': 'x'})), isFalse);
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
