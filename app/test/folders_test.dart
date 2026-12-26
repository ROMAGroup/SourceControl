// Choosing a repository, opening one that was open before, and starting one.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/folders_model.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/sc_source.dart';

import 'helpers.dart';

/// `/games/one` and `/games/two` are repositories; `/games/new` is not.
class _Disk implements Disk {
  final repos = {'/games/one', '/games/two'};
  static const all = [
    '/games',
    '/games/new',
    '/games/one',
    '/games/one/src',
    '/games/two',
  ];
  @override
  String get home => '/';
  @override
  Future<bool?> exists(String path) async {
    await slow['exists $path']?.future;
    final p = await real(path);
    if (path == '/gone' && silent.contains(path)) return null;
    return p == '/' || all.contains(p);
  }

  @override
  Future<bool?> isRepo(String path) async {
    await slow['isRepo $path']?.future;
    if (silent.contains(path) && !noRepo.contains(path)) return null;
    return repos.contains(path);
  }

  /// `/link` leads to `/games`.
  @override
  Future<String> real(String path) async {
    await slow['real $path']?.future;
    final p = path.replaceFirst(RegExp('^/link'), '/games');
    return p.length > 1 && p.endsWith('/') ? p.substring(0, p.length - 1) : p;
  }

  @override
  String? above(String path) => path == '/'
      ? null
      : path.lastIndexOf('/') == 0
      ? '/'
      : path.substring(0, path.lastIndexOf('/'));
  @override
  Future<List<Folder>> inside(String at) async {
    await slow[at]?.future;
    if (locked.contains(at)) throw FileSystemException('no', at);
    return [
      for (final p in all)
        if (above(p) == at) Folder(p, isRepo: repos.contains(p)),
    ];
  }

  /// Folders that answer only when they are told to, or never.
  final slow = <String, Completer<void>>{};
  final locked = <String>{};

  /// Those that do not say in time what they are, or whether they are there.
  final silent = <String>{};

  /// Of those, the ones that do say that they are no repository.
  final noRepo = <String>{};
}

FakeScSource repoAt(String folder) => FakeScSource(
  statusValue: Status(
    branch: 'main',
    head: null,
    merging: null,
    root: folder,
    changes: const [],
  ),
);

void main() {
  late _Disk disk;
  late Recent recent;
  late List<String> made;

  Future<AppModel> open(
    WidgetTester tester, {
    Size size = const Size(1204, 760),
  }) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    disk = _Disk();
    recent = Recent(null)..add('/games/two');
    made = [];
    final m = AppModel(
      modelsOf(repoAt('/games/one')),
      open: (folder) => modelsOf(repoAt(folder)),
      folders: FoldersModel(
        disk,
        recent,
        clock: slowly(),
        make: (folder) async {
          made.add(folder);
          disk.repos.add(folder);
        },
      ),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    return m;
  }

  Future<void> tap(WidgetTester tester, String id) async {
    await tester.tap(at(id));
    await tester.pumpAndSettle();
  }

  void same(WidgetTester tester, AppModel m) {
    final ids = onScreen(tester);
    expect(dumped(m), containsAll(ids.tappable));
    expect(ids.all.difference({'branch', 'error'}), dumped(m));
  }

  testWidgets('the name of the repository leads to the others', (tester) async {
    final m = await open(tester);
    same(tester, m);
    await tap(tester, 'open-folder');
    same(tester, m);
    expect(m.dumpState()['screen'], 'folders');
    expect(m.dumpState()['at'], '/games', reason: 'beside this one');
    // Newest first, and this one is among them by now.
    expect(m.dumpState()['recent'], ['/games/one', '/games/two']);
    await tap(tester, 'folder:/games/two');
    expect(m.choosing, isFalse);
    expect(m.dumpState()['folder'], '/games/two');
    expect(recent.all.first, '/games/two');
    // The new one is really what is listened to.
    m.changes.typeMessage('x');
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    await tap(tester, 'screen:branches');
    expect(m.dumpState()['screen'], 'branches');
  });

  testWidgets('Ctrl+O opens it and Escape goes back, nothing changed', (
    tester,
  ) async {
    final m = await open(tester);
    m.changes.typeMessage('half a thought');
    await tester.sendKeyDownEvent(LogicalKeyboardKey.control);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyO);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.control);
    await tester.pumpAndSettle();
    expect(m.choosing, isTrue);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(m.choosing, isFalse);
    expect(m.changes.message, 'half a thought');
  });

  testWidgets('a repository is started in a folder and opens', (tester) async {
    final m = await open(tester);
    await tap(tester, 'open-folder');
    await tap(tester, 'folder:/games/new');
    expect(find.text('No folder in here.'), findsOneWidget);
    same(tester, m);
    await tap(tester, 'make-here');
    expect(made, ['/games/new']);
    expect(m.dumpState()['folder'], '/games/new');
  });

  test('a part of a way counts from the folder that is shown', () {
    for (final (from, way, to) in [
      ('/games', 'one', '/games/one'),
      ('/', 'one', '/one'),
      ('/games', '/one', '/one'),
      ('/games', r'\one', r'/games/\one'),
    ]) {
      expect(wayFrom(from, way, windows: false), to);
    }
    for (final (from, way, to) in [
      (r'D:\games', 'one', r'D:\games\one'),
      (r'D:\', 'one', r'D:\one'),
      (r'D:\games', r'\one', r'D:\one'),
      (r'D:\games', '/one', 'D:/one'),
      ('/games', '/one', '/one'),
      (r'D:\games', r'C:\one', r'C:\one'),
      (r'D:\games', 'C:', 'C:'),
      (r'D:\games', r'\\pc\one', r'\\pc\one'),
      (r'D:\games', '//pc/one', '//pc/one'),
    ]) {
      expect(wayFrom(from, way, windows: true), to);
    }
  });

  testWidgets('a typed folder: opened, looked into, or not there', (
    tester,
  ) async {
    final m = await open(tester);
    await tap(tester, 'open-folder');
    await tester.enterText(find.byType(EditableText), '/nowhere');
    await tester.pump();
    await tap(tester, 'go');
    expect(m.error, 'There is no folder /nowhere.');
    expect(m.folders!.typed, '/nowhere', reason: 'to be mended');
    await tester.enterText(find.byType(EditableText), ' /games/new ');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect((m.folders!.at, m.error), ('/games/new', null));
    await tap(tester, 'up');
    expect(m.folders!.at, '/games');
    // Part of a way counts from the folder that is shown.
    await tester.enterText(find.byType(EditableText), 'nope');
    await tester.pump();
    await tap(tester, 'go');
    final sep = Platform.pathSeparator;
    expect(m.error, 'There is no folder /games${sep}nope.');
    await tester.enterText(find.byType(EditableText), '/games/two');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(m.dumpState()['folder'], '/games/two');
  });

  for (final size in const [Size(320, 480), Size(500, 300)]) {
    testWidgets('nothing runs over at $size', (tester) async {
      await open(tester, size: size);
      for (final x in [1.0, 2.0]) {
        tester.platformDispatcher.textScaleFactorTestValue = x;
        addTearDown(tester.platformDispatcher.clearTextScaleFactorTestValue);
        await tester.pumpAndSettle();
        await tap(tester, 'open-folder');
        expect(tester.takeException(), isNull);
        await tap(tester, 'keep-folder');
      }
    });
  }

  testWidgets('started without a repository there is no way back', (
    tester,
  ) async {
    disk = _Disk();
    final m = AppModel(
      modelsOf(repoAt('/')),
      open: (folder) => modelsOf(repoAt(folder)),
      folders: FoldersModel(disk, Recent(null), make: (_) async {}),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.chooseFolder();
    await tester.pumpAndSettle();
    same(tester, m);
    expect(at('keep-folder'), findsNothing);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(m.choosing, isTrue);
    // Nor to a screen, which would have nothing to show.
    await m.show(Screen.branches);
    expect(m.choosing, isTrue);
  });

  test('where to start when no repository was named', () async {
    final d = _Disk();
    expect(await startIn('/games/one/src', d, []), '/games/one/src');
    expect(await startIn('/games/new', d, []), isNull);
    // Gone since: the next one.
    expect(await startIn('/', d, ['/games/gone', '/games/two']), '/games/two');
  });

  FoldersModel chooser(_Disk disk, {DateTime Function()? clock}) =>
      FoldersModel(
        disk,
        Recent(null)
          ..add('/games/two')
          ..add('/games/gone'),
        make: (_) async {},
        clock: clock ?? slowly(),
      );

  test(
    'starts with the repository, the folder, or why there is none',
    () async {
      Future<AppModel> begin(String? repo) async {
        final m = AppModel(
          modelsOf(repoAt('/games/one')),
          folders: chooser(_Disk()),
          open: (folder) => modelsOf(repoAt(folder)),
        );
        await m.start(repo);
        return m;
      }

      expect((await begin('/games/one')).choosing, isFalse);
      expect((await begin('/games/one/src')).choosing, isFalse);
      expect((await begin('/link/one/src/')).choosing, isFalse);
      final fresh = await begin('/link/new/');
      expect((fresh.choosing, fresh.folders!.at), (true, '/games/new'));
      expect(fresh.error, isNull);
      final gone = await begin('/games/gone');
      expect((gone.choosing, gone.folders!.at), (true, '/'));
      expect(gone.error, 'There is no folder /games/gone.');
      // Still, when the window gets the focus.
      await gone.refreshQuietly();
      expect(gone.error, 'There is no folder /games/gone.');
      await gone.folders!.choose(const Folder('/games', isRepo: false));
      expect(gone.error, isNull);
      expect((await begin(null)).error, isNull);
    },
  );

  test(
    'the second press of a double click does nothing in what opened',
    () async {
      var t = fixedClock();
      final two = repoAt('/games/two')
        ..commits = [Commit(id: 'a' * 64, message: 'x', by: 'sam', time: 0)]
        ..moves = const [Move(branch: 'main', action: 'commit', now: null)];
      final disk = _Disk();
      final folders = chooser(disk, clock: () => t);
      final m = AppModel(
        modelsOf(repoAt('/games/one'), clock: () => t),
        folders: folders,
        open: (folder) => modelsOf(two, clock: () => t),
      );
      await m.start(null);
      t = t.add(const Duration(seconds: 1));
      // Into a folder; what is under the pointer then is not opened.
      await folders.choose(const Folder('/games', isRepo: false));
      await folders.choose(const Folder('/games/two', isRepo: true));
      expect((m.choosing, folders.at), (true, '/games'));
      t = t.add(const Duration(seconds: 1));
      await folders.choose(const Folder('/games/two', isRepo: true));
      await pumpEventQueue();
      expect((m.choosing, m.changes.undoes), (false, 'commit'));
      await m.changes.undo();
      expect(two.did, isEmpty);
      t = t.add(const Duration(seconds: 1));
      await m.changes.undo();
      expect(two.did, ['undo']);
    },
  );

  testWidgets('what was typed waits in its own repository', (tester) async {
    final m = await open(tester);
    m.changes.typeMessage('half a thought');
    await m.goTo('/games/two');
    expect(m.changes.message, isEmpty);
    await m.goTo('/games/one');
    expect(m.changes.message, 'half a thought');
    await m.goTo('/games/two');
    expect(m.changes.message, isEmpty);
  });

  testWidgets('files and tasks not saved yet wait there too', (tester) async {
    final m = await open(tester);
    void type(String name, String text) {
      m.code.setFind(name);
      m.code.create();
      m.code.type(text);
    }

    type('a.txt', 'one');
    type('b.txt', 'two');
    m.code.show('a.txt');
    m.agents.setTask('mend it');
    await m.goTo('/games/two');
    expect(m.code.docs, isEmpty);
    expect(m.agents.task, isEmpty);
    await m.goTo('/games/one');
    expect(m.code.docs.values.map((d) => d.text), ['one', 'two']);
    expect((m.code.current, m.agents.task), ('a.txt', 'mend it'));

    // How a save went would never be told.
    m.code.docs['a.txt']!.writes++;
    expect(m.canChoose, isFalse);
    await m.goTo('/games/two');
    expect(m.folder, '/games/one');
    m.code.docs['a.txt']!.writes--;
    expect(m.canChoose, isTrue);
  });

  testWidgets('it waits however the folder is written', (tester) async {
    final m = await open(tester);
    await m.goTo('/link/two');
    m.changes.typeMessage('two');
    await m.goTo('/games/one/');
    await m.goTo('/games/two');
    expect((m.folder, m.changes.message), ('/games/two', 'two'));
    await m.goTo('/games/one');
    await m.goTo('/link/two/');
    expect(m.changes.message, 'two');
  });

  test('words filled in for a merge do not outlast it', () async {
    final two = repoAt('/games/two');
    final still = two.statusValue;
    two.statusValue = const Status(
      branch: 'main',
      head: null,
      merging: 'side',
      root: '/games/two',
      changes: const [],
    );
    final m = AppModel(
      modelsOf(two),
      folders: chooser(_Disk()),
      open: (f) => modelsOf(f == '/games/two' ? two : repoAt(f)),
    );
    await m.refresh();
    expect(m.changes.message, 'Merge side into main');
    await m.goTo('/games/one');
    two.statusValue = still;
    await m.goTo('/games/two');
    expect(m.changes.message, isEmpty);
  });

  group('an answer that comes late', () {
    late _Disk disk;
    late AppModel m;
    late FoldersModel f;
    setUp(() async {
      disk = _Disk()..repos.add('/games/new');
      f = chooser(disk);
      m = AppModel(
        modelsOf(repoAt('/games/one')),
        folders: f,
        open: (folder) => modelsOf(repoAt(folder)),
      );
      await m.start('/games/one');
      await m.chooseFolder();
    });

    test('is for nobody after Back', () async {
      disk.slow['exists /games/two'] = Completer();
      f.type('/games/two');
      final going = f.goTyped();
      m.keepFolder();
      m.changes.typeMessage('half a thought');
      disk.slow['exists /games/two']!.complete();
      await going;
      await pumpEventQueue();
      expect((m.folder, m.changes.message), ('/games/one', 'half a thought'));
    });

    test('or after a screen was gone to', () async {
      disk.slow['exists /games/two'] = Completer();
      f.type('/games/two');
      final going = f.goTyped();
      await pumpEventQueue();
      await m.show(Screen.branches);
      disk.slow['exists /games/two']!.complete();
      await going;
      await pumpEventQueue();
      expect((m.folder, m.screen), ('/games/one', Screen.branches));
    });

    test('nor while it is asked what a typed folder is', () async {
      disk.slow['isRepo /games/two'] = Completer();
      f.type('/games/two');
      final going = f.goTyped();
      await pumpEventQueue();
      m.keepFolder();
      disk.slow['isRepo /games/two']!.complete();
      await going;
      await pumpEventQueue();
      expect(m.folder, '/games/one');
    });

    test('or while a repository is started', () async {
      disk.repos.remove('/games/new');
      final made = Completer<void>();
      final g = FoldersModel(
        disk,
        Recent(null),
        make: (_) => made.future,
        clock: slowly(),
      );
      final n = AppModel(
        modelsOf(repoAt('/games/one')),
        folders: g,
        open: (folder) => modelsOf(repoAt(folder)),
      );
      await n.start('/games/one');
      await n.chooseFolder();
      await g.choose(const Folder('/games/new', isRepo: false));
      final making = g.makeHere();
      await pumpEventQueue();
      n.keepFolder();
      made.complete();
      await making;
      await pumpEventQueue();
      expect((n.folder, n.choosing), ('/games/one', false));
    });

    test('does not take the place of the last choice', () async {
      disk.slow['real /games/two'] = Completer();
      f.openRecent('/games/two');
      f.openRecent('/games/new');
      await pumpEventQueue();
      expect(m.folder, '/games/new');
      disk.slow['real /games/two']!.complete();
      await pumpEventQueue();
      expect(m.folder, '/games/new');
    });

    test('does not say that another folder is missing', () async {
      disk.slow['exists /gone'] = Completer();
      f.type('/gone');
      final going = f.goTyped();
      await f.up();
      disk.slow['exists /gone']!.complete();
      await going;
      expect((f.at, f.error), ('/', null));
    });

    test('leaves what was typed since', () async {
      disk.slow['exists /games'] = Completer();
      f.type('/games');
      final going = f.goTyped();
      f.type('/games/tw');
      disk.slow['exists /games']!.complete();
      await going;
      expect((f.at, f.typed), ('/games', '/games/tw'));
    });
  });

  test('coming to the window while it starts reads nothing yet', () async {
    final disk = _Disk()..slow['real /games/new'] = Completer();
    final m = AppModel(
      modelsOf(_Damaged()),
      folders: chooser(disk),
      open: (folder) => modelsOf(repoAt(folder)),
    );
    final starting = m.start('/games/new');
    await m.refreshQuietly();
    // Nor is another one gone to, which would leave this one unread.
    expect(m.canChoose, isFalse);
    await m.chooseFolder();
    expect(m.choosing, isFalse);
    disk.slow['real /games/new']!.complete();
    await starting;
    expect((m.choosing, m.canKeep), (true, false));
    // And from then on it does.
    await m.folders!.choose(const Folder('/games/two', isRepo: true));
    await pumpEventQueue();
    expect(m.changes.status?.branch, 'main');
  });

  test('a way in quotes is that way', () async {
    final f = chooser(_Disk())..type(' "/games" ');
    await f.goTyped();
    expect((f.at, f.typed), ('/games', ''));
  });

  testWidgets('no answer in ten seconds is one: it cannot be read', (
    tester,
  ) async {
    Object? said;
    unawaited(
      IOOverrides.runZoned(
        () => const RealDisk()
            .inside('/slow')
            .then<void>((_) => said = 'read', onError: (Object e) => said = e),
        createDirectory: _Hangs.new,
      ),
    );
    await tester.pump(const Duration(seconds: 9));
    expect(said, isNull);
    await tester.pump(const Duration(seconds: 2));
    await tester.runAsync(pumpEventQueue);
    await tester.pump();
    expect(said, isA<FileSystemException>());
  });

  testWidgets('a disk gets three seconds to say what is there', (tester) async {
    const disk = RealDisk();
    final said = <String, Object?>{};
    IOOverrides.runZoned(
      () {
        for (final (what, asked) in [
          ('repo', disk.isRepo('/slow')),
          ('there', disk.exists('/slow')),
        ]) {
          unawaited(asked.then((yes) => said[what] = yes));
        }
      },
      createDirectory: _Hangs.new,
      createFile: _HangsFile.new,
    );
    await tester.pump(const Duration(milliseconds: 2900));
    expect(said, isEmpty);
    await tester.pump(const Duration(milliseconds: 200));
    expect(said, {'repo': null, 'there': null}, reason: 'that is not a no');
  });

  test('a disk that does not answer is not one without a repository', () async {
    disk = _Disk()..silent.add('/games/one');
    made = [];
    Future<void> make(String folder) async => made.add(folder);
    final f = FoldersModel(disk, Recent(null), clock: slowly(), make: make);
    // In the list it is a folder. Going into it asks again.
    await f.choose(const Folder('/games/one', isRepo: false));
    expect((f.at, f.holder, f.canMake), ('/games/one', null, false));
    expect(f.error, contains('/games/one does not answer'));
    expect(f.folders!.map((x) => x.path), ['/games/one/src']);
    // Nor is one inside it known not to be in one.
    await f.choose(const Folder('/games/one/src', isRepo: false));
    expect((f.canMake, f.error != null), (false, true));
    await f.makeHere();
    expect(made, isEmpty);
    disk.silent.clear();
    await f.refresh();
    expect((f.holder, f.error), ('/games/one', null));
  });

  test('typed, one that does not answer is not said to be gone', () async {
    for (final way in ['/games/one', '/gone']) {
      final f = chooser(_Disk()..silent.add(way))..type(way);
      await f.goTyped();
      expect(f.error, contains('$way does not answer'));
      expect((f.at, f.typed), ('/', way), reason: 'to press Go again');
    }
  });

  test('right before one is started it is asked again', () async {
    for (final silent in [false, true]) {
      disk = _Disk();
      made = [];
      final f = FoldersModel(
        disk,
        Recent(null),
        clock: slowly(),
        make: (folder) async => made.add(folder),
      )..onOpen = (_) => fail('there is nothing to open');
      await f.choose(const Folder('/games/new', isRepo: false));
      expect(f.canMake, isTrue);
      // Another program was first, or the disk went away.
      silent ? disk.silent.add('/games') : disk.repos.add('/games');
      await f.makeHere();
      expect(made, isEmpty);
      expect(
        f.error,
        contains(silent ? 'Nothing was started' : '/games is a repository'),
      );
      expect((f.canMake, f.holder), (false, silent ? null : '/games'));
    }
  });

  test('while a folder is read nothing can be started there', () async {
    final disk = _Disk();
    final f = chooser(disk);
    await f.choose(const Folder('/games/new', isRepo: false));
    expect(f.canMake, isTrue);
    disk.slow['/games'] = Completer();
    unawaited(f.choose(const Folder('/games', isRepo: false)));
    await pumpEventQueue();
    expect((f.at, f.canMake), ('/games', false));
    disk.slow['/games']!.complete();
    await pumpEventQueue();
    expect(f.canMake, isTrue);
  });

  test('why nothing was started stays with that folder', () async {
    final disk = _Disk();
    var now = fixedClock();
    final f = chooser(disk, clock: () => now);
    final opened = <String>[];
    f.onOpen = opened.add;
    await f.choose(const Folder('/games/new', isRepo: false));
    now = now.add(const Duration(seconds: 1));
    disk.repos.add('/games');
    await f.makeHere();
    expect(f.error, contains('nothing was started'));
    // Its button is now the one that opens the other repository: the second
    // press of a double click is not for that.
    expect(f.holder, '/games');
    f.openHere();
    expect(opened, isEmpty);
    now = now.add(const Duration(seconds: 1));
    f.openHere();
    expect(opened, ['/games']);
    await f.choose(const Folder('/games/one/src', isRepo: false));
    expect(f.error, isNull);
  });

  test('in a folder that cannot be read nothing can be started', () async {
    final disk = _Disk()..locked.add('/games/new');
    final f = chooser(disk);
    await f.choose(const Folder('/games/new', isRepo: false));
    expect(f.error, contains('cannot be read'));
    expect(f.canMake, isFalse);
    expect(f.controls().map((c) => c.id), isNot(contains('make-here')));
    // It was readable once: that does not count for another one.
    disk.locked.clear();
    await f.refresh();
    expect(f.canMake, isTrue);
    disk.locked.add('/games/new');
    await f.refresh();
    expect(f.canMake, isFalse);
  });

  test('one that was asked for is opened, however slow its disk', () async {
    final disk = _Disk()..silent.add('/games/one');
    expect(await startIn('/games/one/src', disk, ['/games/two']), isNotNull);
    final m = AppModel(
      modelsOf(repoAt('/games/one')),
      folders: chooser(disk),
      open: (f) => modelsOf(repoAt(f)),
    );
    await m.start('/games/one');
    expect((m.choosing, m.changes.status?.branch), (false, 'main'));
    // One that does not say whether it is there is not said to be gone.
    disk.silent
      ..clear()
      ..add('/gone');
    disk.noRepo.add('/gone');
    await m.start('/gone');
    expect((m.choosing, m.error), (true, null));
  });

  test('back from the folders, the repository is read again', () async {
    final source = repoAt('/games/one');
    final m = AppModel(
      modelsOf(source),
      screen: Screen.changes,
      folders: chooser(_Disk(), clock: slowly()),
      open: (f) => modelsOf(repoAt(f)),
    );
    await m.refresh();
    await m.chooseFolder();
    source.statusValue = const Status(
      branch: 'topic',
      head: null,
      merging: null,
      root: '/games/one',
      changes: [],
    );
    m.keepFolder();
    await pumpEventQueue();
    expect((m.choosing, m.changes.status!.branch), (false, 'topic'));
  });

  test('a folder that never answers keeps nobody', () async {
    final disk = _Disk();
    final f = chooser(disk);
    disk.slow['/games'] = Completer();
    unawaited(f.choose(const Folder('/games', isRepo: false)));
    await pumpEventQueue();
    await f.up();
    await pumpEventQueue();
    expect((f.at, f.loading), ('/', false));
    expect(f.folders!.map((x) => x.path), ['/games']);
  });

  testWidgets('a double click on the name does not go there and back', (
    tester,
  ) async {
    var t = fixedClock();
    final m = AppModel(
      modelsOf(repoAt('/games/one')),
      folders: chooser(_Disk(), clock: () => t),
      open: (f) => modelsOf(repoAt(f)),
    );
    await m.refresh();
    final reading = m.chooseFolder();
    expect((m.folders!.at, m.folders!.folders), ('/games', null));
    m.keepFolder();
    expect(m.choosing, isTrue);
    await reading;
    // Nor does it open or start something that came under it.
    final f = m.folders!;
    f.typed = '/games/one/src';
    await f.goTyped();
    f.openHere();
    f.typed = '/games/new';
    await f.goTyped();
    expect(f.canMake, isTrue);
    await f.makeHere();
    await tester.pumpAndSettle();
    expect(m.choosing, isTrue);
    t = t.add(const Duration(seconds: 1));
    m.keepFolder();
    expect(m.choosing, isFalse);
    // Opened again, it does not show the old list under the new name.
    unawaited(m.chooseFolder());
    expect((f.at, f.folders, f.holder), ('/games', null, null));
    await tester.pumpAndSettle();
  });

  testWidgets('nobody leaves while something is being done', (tester) async {
    final slow = _SlowMerge();
    final m = AppModel(
      modelsOf(slow),
      screen: Screen.branches,
      folders: chooser(_Disk()),
      open: (folder) => modelsOf(repoAt(folder)),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await m.branches.select('jump');
    final merging = m.branches.merge();
    await tester.pump();
    final name = (m.dumpState()['controls']! as List).first as Map;
    expect((name['id'], name['enabled']), ('open-folder', false));
    expect(onScreen(tester).all, contains('open-folder'));
    expect(onScreen(tester).tappable, isNot(contains('open-folder')));
    await m.chooseFolder();
    await m.goTo('/games/two');
    expect((m.choosing, m.folder), (false, '/games/one'));
    slow.go.complete();
    await merging;
    await tester.pumpAndSettle();
    expect(m.screen, Screen.changes);
    await m.chooseFolder();
    expect(m.choosing, isTrue);
  });

  testWidgets('an answer to the one before changes nothing here', (
    tester,
  ) async {
    final m = await open(tester);
    final old = m.branches;
    await m.goTo('/games/two');
    expect((old.onMerged, old.onRead), (null, null));
    await m.show(Screen.branches);
    await m.branches.select(null);
    m.branches.onMerged!(clean: false);
    await tester.pumpAndSettle();
    expect(m.screen, Screen.changes);
  });

  test('the list is of the folder asked for last', () async {
    final disk = _Disk();
    final f = chooser(disk);
    disk.slow['/'] = Completer();
    final first = f.refresh();
    await pumpEventQueue();
    await f.choose(const Folder('/games', isRepo: false));
    expect(f.folders, isNull, reason: 'not read yet');
    disk.slow['/']!.complete();
    await first;
    expect(f.at, '/games');
    expect(f.folders!.map((x) => x.path), contains('/games/new'));
  });

  test('a folder that cannot be read says so, and the way up works', () async {
    final disk = _Disk()..locked.add('/games/new');
    final f = chooser(disk);
    await f.choose(const Folder('/games/new', isRepo: false));
    expect(f.error, 'The folder /games/new cannot be read.');
    expect(f.folders, isEmpty);
    final can = {
      for (final c in f.controls())
        if (c.enabled) c.id,
    };
    expect(can, contains('up'));
    await f.up();
    expect((f.at, f.error), ('/games', null));
  });

  test('a repository is started once', () async {
    final made = <String>[];
    final f = FoldersModel(
      _Disk(),
      Recent(null),
      make: (folder) async => made.add(folder),
      clock: slowly(),
    );
    await f.choose(const Folder('/games/new', isRepo: false));
    final first = f.makeHere();
    await f.makeHere();
    await first;
    expect(made, ['/games/new']);
  });

  test('those opened before are listed when they are there', () async {
    final f = chooser(_Disk());
    await f.refresh();
    await pumpEventQueue();
    expect(f.known, ['/games/two']);
  });

  testWidgets('no repository is started in another, or in the home folder', (
    tester,
  ) async {
    final m = await open(tester);
    await m.chooseFolder();
    final f = m.folders!;
    await f.up();
    await tester.pumpAndSettle();
    expect(f.isHome, isTrue);
    expect(at('make-here'), findsNothing);
    expect(find.textContaining('your own folder'), findsOneWidget);
    same(tester, m);
    await f.makeHere();
    f.typed = '/games/one/src';
    await f.goTyped();
    await tester.pumpAndSettle();
    expect(at('make-here'), findsNothing);
    expect(find.text('Open one, which it is part of'), findsOneWidget);
    same(tester, m);
    await f.makeHere();
    // Also when a link leads there.
    await f.choose(const Folder('/link/one/src', isRepo: false));
    await f.makeHere();
    expect(made, isEmpty);
    await tester.pumpAndSettle();
    await tap(tester, 'open-here');
    expect(m.folder, '/games/one');
  });

  group('on this computer', () {
    late Directory dir;
    setUp(() {
      dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
    });
    String p(String s) => '${dir.path}${Platform.pathSeparator}$s';

    test(
      'folders are listed by name, repositories known by what is in them',
      () async {
        for (final n in ['b', 'A', '.hidden', 'c/.sc', 'd/.sc']) {
          Directory(p(n)).createSync(recursive: true);
        }
        File(p('file')).createSync();
        File(p('c/.sc/config.json')).createSync();
        final got = await const RealDisk().inside(dir.path);
        expect(
          [for (final f in got) (nameOf(f.path), f.isRepo)],
          [('A', false), ('b', false), ('c', true), ('d', false)],
        );
        expect(const RealDisk().above(p('b')), dir.path);
        expect(const RealDisk().above(''), isNull, reason: 'all the drives');
        final there = await const RealDisk().existing([dir.path, p('none')]);
        expect([for (final f in there) f.path], [dir.path]);
        // One way to write each.
        Link(p('to-b')).createSync(p('b'));
        final b = await const RealDisk().real(p('b'));
        for (final way in ['to-b', 'b/', 'c/../b', 'c/../to-b/.']) {
          expect(await const RealDisk().real(p(way)), b, reason: way);
        }
        expect(await const RealDisk().real(p('none')), p('none'));
      },
    );

    test('one that is not there, or not to be read, says so', () async {
      Future<Object?> of(String at) async {
        try {
          return await const RealDisk().inside(at);
        } on FileSystemException catch (e) {
          return e.path;
        }
      }

      expect(await of(p('none')), p('none'));
      Directory(p('shut')).createSync();
      expect(await of(p('shut')), isEmpty);
      Directory(p('shut/in')).createSync();
      if (Platform.isWindows) return;
      Process.runSync('chmod', ['000', p('shut')]);
      addTearDown(() => Process.runSync('chmod', ['700', p('shut')]));
      // (An administrator reads it all the same.)
      final asRoot = Process.runSync('ls', [p('shut')]).exitCode == 0;
      expect(await of(p('shut')), asRoot ? hasLength(1) : p('shut'));
      expect(await const RealDisk().exists(p('shut/in')), asRoot);
      expect(await const RealDisk().isRepo(p('shut/in')), isFalse);
      // (Closed to an administrator in a container too.)
      if (Platform.isLinux) {
        expect(await const RealDisk().exists('/proc/1/root/x'), isFalse);
      }
      final m = AppModel(
        modelsOf(repoAt(dir.path)),
        open: (folder) => modelsOf(repoAt(folder)),
        folders: FoldersModel(
          const RealDisk(),
          Recent(null),
          clock: slowly(),
          make: (_) async {},
        ),
      );
      await m.start(p('shut/in'));
      expect(m.canChoose, isTrue);
      expect(m.error, asRoot ? isNull : contains('There is no folder'));
    });

    test('without a home folder nothing is written', () {
      expect(RealDisk.homeIn(const {}), isNull);
      expect(Recent.of(const {}, null).file, isNull);
      expect(Recent.of(const {'SC_HOME': 'own'}, p('home')).file, isNull);
      expect(
        Recent.of({'SC_HOME': p('own')}, null).file!.path,
        startsWith(p('own')),
      );
    });

    test('where nothing can be kept, it is known while the app runs', () {
      File(p('own')).createSync();
      final r = Recent(File(p('own/app-recent.json')))..add('/a');
      expect(r.all, ['/a']);
    });

    test('what was opened is kept, in order, and no more than a few', () {
      final f = File(p('own/app-recent.json'));
      final r = Recent(f);
      for (var i = 0; i < 12; i++) {
        r.add('/r$i');
      }
      r.add('/r8');
      expect(Recent(f).all, r.all);
      expect(r.all.take(3), ['/r8', '/r11', '/r10']);
      expect(r.all, hasLength(Recent.most));
      expect(r.all.toSet(), hasLength(Recent.most), reason: 'each once');
      f.writeAsStringSync('{"not": "a list"}');
      expect(Recent(f).all, isEmpty);
      f.writeAsStringSync(jsonEncode(['/a', 3]));
      expect(Recent(f).all, ['/a']);
      expect(Recent.of({'SC_HOME': p('own')}, '/nowhere').all, [
        '/a',
      ], reason: 'where sc keeps its own things');
    });
  });

  testWidgets('a repository that cannot be read still says which it is', (
    tester,
  ) async {
    final m = AppModel(
      modelsOf(_Damaged()),
      asked: '/games/one',
      open: (folder) => modelsOf(_Damaged()),
      folders: FoldersModel(_Disk(), Recent(null), make: (_) async {}),
    );
    await tester.pumpWidget(ScApp.all(app: m));
    await m.refresh();
    await tester.pumpAndSettle();
    expect(find.text('one ▾'), findsOneWidget);
    expect(m.dumpState()['folder'], '/games/one');
    expect(m.error, contains('corrupt'));
    same(tester, m);
    await m.goTo('/games/two');
    await tester.pumpAndSettle();
    expect(find.text('two ▾'), findsOneWidget);
    // And the folders start beside it.
    await m.chooseFolder();
    expect(m.folders!.at, '/games');
  });
}

/// A folder on a drive that is gone: it never says what is in it.
class _Hangs implements Directory {
  _Hangs(this.path);
  @override
  Future<bool> exists() => Completer<bool>().future;
  @override
  final String path;
  @override
  Stream<FileSystemEntity> list({
    bool recursive = false,
    bool followLinks = true,
  }) => StreamController<FileSystemEntity>().stream;
  @override
  Object? noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

class _HangsFile implements File {
  _HangsFile(this.path);
  @override
  final String path;
  @override
  Future<bool> exists() => Completer<bool>().future;
  @override
  Object? noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

class _Damaged extends FakeScSource {
  _Damaged() : super(statusValue: repoAt('/x').statusValue);
  @override
  Future<Status> status() async =>
      throw const ScError('status', 1, 'sc: repository data is corrupt');
}

class _SlowMerge extends FakeScSource {
  _SlowMerge()
    : super(
        statusValue: repoAt('/games/one').statusValue,
        others: repoOf().others,
      );
  final go = Completer<void>();
  @override
  Future<bool> merge(String branch) async {
    await go.future;
    return super.merge(branch);
  }
}
