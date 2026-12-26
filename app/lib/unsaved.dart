// What was typed in a repository and is nowhere else yet, kept on this
// computer: the app can be closed, or die, without losing it.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'agents_model.dart';
import 'code_model.dart';
import 'sc_source.dart';

/// What was typed in one repository: the message of a commit, tasks for
/// agents, and files that are not saved, with the one on screen.
typedef Draft = ({
  String message,
  TaskDraft task,
  Map<String, Doc> docs,
  String? current,
});

extension DraftWords on Draft {
  List<String> get tasks => [
    for (final t in [task.task, ...task.waiting])
      if (t.trim().isNotEmpty) t,
  ];

  bool get isEmpty =>
      docs.isEmpty &&
      message.trim().isEmpty &&
      task.task.trim().isEmpty &&
      task.waiting.isEmpty;
}

/// What an app that is gone left of one repository. [folder] is null where
/// that cannot be read any more; [files] are those that were not saved, beside
/// a message and [tasks] for agents; [seen] is what tells whether it is still
/// the same.
typedef Left = ({
  String id,
  String? folder,
  List<String> files,
  bool message,
  int tasks,
  String seen,
});

/// One text of what was typed, and what it is: a file, the message, a task.
typedef Part = ({String name, String text});

List<Part> partsOf(Draft d) => [
  for (final x in d.docs.values) (name: x.path, text: x.text),
  if (d.message.trim().isNotEmpty) (name: 'The message', text: d.message),
  for (final t in d.tasks) (name: 'A task', text: t),
];

/// What two windows left. Where both had typed into one file, the second
/// text is a new file beside it; a second message is under the first. What is
/// there already does not come twice, as it could after a crash in between.
Draft both(Draft a, Draft b) {
  final docs = {...a.docs};
  for (final d in b.docs.values) {
    var path = d.path;
    for (var n = 2; docs.containsKey(path) && docs[path]!.text != d.text; n++) {
      path = '${d.path}.unsaved-$n';
    }
    if (docs.containsKey(path)) continue;
    docs[path] = path == d.path ? d : (Doc(path, 'new', '')..text = d.text);
  }
  final had = {'', a.task.task.trim(), ...a.task.waiting.map((t) => t.trim())};
  final tasks = [
    b.task.task,
    ...b.task.waiting,
  ].where((t) => had.add(t.trim()));
  return (
    message: switch ((a.message, b.message)) {
      (final x, final y) when x.trim().isEmpty => y,
      (final x, final y) when y.trim().isEmpty => x,
      // (Whole lines: "fix" is not in "prefix".)
      (final x, final y) when '\n$x\n'.contains('\n${y.trim()}\n') => x,
      (final x, final y) => '$x\n\n$y',
    },
    task: (
      task: a.task.task,
      waiting: [...a.task.waiting, ...tasks],
      why: a.task.why,
    ),
    docs: docs,
    current: a.current ?? b.current,
  );
}

/// Where what was typed is kept while it is nowhere else.
abstract interface class Keeper {
  /// What was left of the repository in [folder] when the app ended. Asked
  /// before anything of it is kept, and again each time it is opened: another
  /// window may have ended meanwhile. That is kept here from then on.
  Future<Draft?> claim(String folder);

  /// Keeps [draft] instead of what was kept before. False when it could not.
  Future<bool> keep(String folder, Draft draft);

  /// The lines to stop at that were kept for [folder]. They are no text that
  /// waits, so [left] does not name them. Empty: none.
  Future<String> stops(String folder);

  /// Keeps those instead, once [folder] was [claim]ed.
  Future<void> keepStops(String folder, String stops);

  /// What waits for repositories that nobody [claim]ed yet, here or in
  /// another window.
  Future<List<Left>> left();

  /// What was typed, to read it here: its repository may be gone. As it lies
  /// there when that is not known any more. Null when a window has it by now,
  /// it is not what was [Left.seen] any more, or it cannot be read.
  Future<List<Part>?> read(Left what);

  /// Deletes it for good. False when a window has it by now, it is not what
  /// was [Left.seen] any more, or it cannot be.
  Future<bool> forget(Left what);
}

typedef _Head = ({String folder, List<String> files, bool message, int tasks});

/// Files in the person's own SourceControl folder, that nobody else can read:
/// what is typed can be from a private file.
///
/// Two windows can show one repository. Each has a file of its own, and holds
/// a lock beside it; the system lets go of that however the app ends. What an
/// app that is gone left goes to the next one that opens the repository.
class DiskKeeper implements Keeper {
  DiskKeeper(this.dir, {this.shut});

  /// In [home], the person's own folder. Null: there is none.
  static DiskKeeper? of(String? home, {Future<void> Function()? shut}) =>
      home == null
      ? null
      : DiskKeeper(
          Directory('$home${Platform.pathSeparator}app-unsaved'),
          shut: shut,
        );

  final Directory dir;

  /// Closes [dir] to others where only `sc` knows how, as on Windows. Fails
  /// with an [ScError] when it cannot; then nothing is kept.
  final Future<void> Function()? shut;
  final _mine = <String, ({File file, RandomAccessFile lock})>{};
  Future<void> _turn = Future.value();
  static const _most = 16;

  /// How many letters are kept for one repository. The editor opens files of
  /// up to 4 MB, so this is many of the largest.
  static const mostText = 64 * 1024 * 1024;

  /// One after the other: an older text must not end up over a newer one.
  Future<T> _inTurn<T>(Future<T> Function() what) {
    final done = _turn.then((_) => what());
    _turn = done.then((_) {}, onError: (_) {});
    return done;
  }

  File _at(String folder, int n, String end) =>
      File('${dir.path}${Platform.pathSeparator}${_nameFor(folder)}-$n.$end');

  @override
  Future<Draft?> claim(String folder) => _inTurn(() async {
    try {
      await _makeDir();
    } on FileSystemException {
      return null;
    }
    await _mark();
    Draft? came;
    for (var n = 0; n < _most; n++) {
      final file = _at(folder, n, 'json');
      final mine = _mine[folder]?.file;
      if (mine?.path == file.path) continue;
      RandomAccessFile? lock;
      try {
        final there = await file.exists() || await _next(file).exists();
        if (mine != null && !there) continue;
        lock = await _lock(_at(folder, n, 'lock'));
        if (lock == null) continue;
        await _settle(file);
        final left = await file.exists() ? await _read(file, folder) : null;
        if (left != null) came = came == null ? left : both(came, left);
        if (mine == null) {
          _mine[folder] = (file: file, lock: lock);
          lock = null;
        } else if (left != null) {
          // It is with what this window has from now on.
          final has = await mine.exists() ? await _read(mine, folder) : null;
          if (await _write(folder, has == null ? left : both(has, left)))
            await file.delete();
        }
      } on FileSystemException {
        // The others are not less there.
      } finally {
        await lock?.close();
      }
    }
    return came;
  });

  @override
  Future<bool> keep(String folder, Draft draft) =>
      _inTurn(() => _write(folder, draft));

  Future<bool> _write(String folder, Draft draft) async {
    final file = _mine[folder]?.file;
    if (file == null) return draft.isEmpty;
    try {
      if (draft.isEmpty) {
        // (First what could not take its place: it would come back.)
        for (final f in [_next(file), file]) {
          if (await f.exists()) await f.delete();
        }
        return true;
      }
      final size = draft.docs.values.fold(0, (n, d) => n + d.text.length);
      if (size > mostText) return false;
      final j = _toJson(folder, draft);
      // Long text does not hold up the screen.
      return await _put(
        file,
        () async => size < 1 << 18 ? jsonEncode(j) : await _encoded(j),
      );
    } on FileSystemException {
      return false;
    }
  }

  /// Writes [file], whole or not at all. False where others could read it.
  Future<bool> _put(File file, Future<String> Function() text) async {
    if (shut == null && !Platform.isWindows && !await _closed()) return false;
    final next = _next(file);
    // Never into one that is there: it can be open, or be, elsewhere too.
    if (await next.exists()) await next.delete();
    await next.create(exclusive: true);
    await next.writeAsString(await text(), flush: true);
    await next.rename(file.path);
    return true;
  }

  File _stopsOf(String folder) =>
      File('${dir.path}${Platform.pathSeparator}${_nameFor(folder)}.stops');

  @override
  Future<String> stops(String folder) => _inTurn(() async {
    try {
      final file = _stopsOf(folder);
      if (!await file.exists()) return '';
      final j = jsonDecode(await file.readAsString()) as Map<String, Object?>;
      return j['folder'] == folder ? j['stops']! as String : '';
    } on Object {
      // Damaged: they are set again in a moment.
      return '';
    }
  });

  @override
  Future<void> keepStops(String folder, String stops) => _inTurn(() async {
    // Not where the folder could not be closed: a condition can hold
    // something of a private file.
    if (_mine[folder] == null) return;
    try {
      final file = _stopsOf(folder);
      if (stops.isNotEmpty) {
        await _put(
          file,
          () async => jsonEncode({'folder': folder, 'stops': stops}),
        );
      } else {
        // (And what an app that ended meanwhile did not finish.)
        for (final f in [_next(file), file]) {
          if (await f.exists()) await f.delete();
        }
      }
    } on FileSystemException {
      // Text that is kept matters more, and says so itself.
    }
  });

  /// How long the lines of a repository that is gone are kept since the app
  /// saw it last: it can be on a drive that is not plugged in.
  static const _gone = Duration(days: 30);

  /// Deletes the lines to stop at in [f] when nobody needs them any more.
  Future<void> _drop(File f) async {
    try {
      final j = jsonDecode(await f.readAsString());
      if (j case {'folder': final String folder}
          when await Directory(folder).exists()) {
        await f.setLastModified(DateTime.now());
        return;
      }
    } on FormatException {
      // Damaged, or another window is writing it.
    } on FileSystemException {
      return;
    }
    try {
      final age = DateTime.now().difference(await f.lastModified());
      if (age > _gone) await f.delete();
    } on FileSystemException {
      // The next time, then.
    }
  }

  @override
  Future<List<Left>> left() => _inTurn(() async {
    final all = <Left>[];
    try {
      if (!await dir.exists()) return all;
      // An older version may have left it open to others. (With a repository
      // open here, that closed it.)
      if (_mine.isEmpty) {
        try {
          await _makeDir();
        } on FileSystemException {
          // It is listed all the same.
        }
      }
      final files = [
        await for (final f in dir.list())
          if (f is File) f,
      ]..sort((a, b) => a.path.compareTo(b.path));
      final seen = <String>{};
      for (final f in files) {
        // What was put aside is nobody's.
        if (_aside.hasMatch(f.path)) {
          all.add((
            id: _id(f),
            folder: null,
            files: const [],
            message: false,
            tasks: 0,
            seen: await _seen(f),
          ));
        }
        final path = f.path.replaceFirst(RegExp(r'\.new$'), '');
        if (path.endsWith('.stops')) await _drop(f);
        if (!path.endsWith('.json') || !seen.add(path)) continue;
        final file = File(path);
        try {
          await _ifFree(file, () async {
            await _settle(file);
            if (!await file.exists()) return;
            final now = await _seen(file), head = await _head(file);
            all.add((
              id: _id(file),
              folder: head?.folder,
              files: head?.files ?? const [],
              message: head?.message ?? false,
              tasks: head?.tasks ?? 0,
              seen: now,
            ));
          });
        } on FileSystemException {
          // The others are not less there.
        }
      }
    } on FileSystemException {
      // What was seen so far.
    }
    return all;
  });

  @override
  Future<List<Part>?> read(Left what) async {
    List<Part>? parts;
    await _ifSame(what, (f) async {
      final path = f.path;
      parts = await Isolate.run(() => _partsIn(path));
    });
    return parts;
  }

  static List<Part> _partsIn(String path) {
    final text = utf8.decode(
      File(path).readAsBytesSync(),
      allowMalformed: true,
    );
    try {
      return partsOf(_fromJson(jsonDecode(text) as Map<String, Object?>));
    } on Object {
      return [(name: 'What is left of it', text: text)];
    }
  }

  @override
  Future<bool> forget(Left what) => _ifSame(what, (f) => f.delete());

  /// Does [act] with the file of [what], if no window has that and it is the
  /// same as it was. False when not.
  Future<bool> _ifSame(Left what, Future<void> Function(File f) act) =>
      _inTurn(() async {
        final f = File('${dir.path}${Platform.pathSeparator}${what.id}');
        var did = false;
        Future<void> go() async {
          if (await _next(f).exists() || await _seen(f) != what.seen) return;
          await act(f);
          did = true;
        }

        try {
          _aside.hasMatch(f.path) ? await go() : await _ifFree(f, go);
        } on FileSystemException {
          // Not done.
        }
        return did;
      });

  static Future<String> _seen(File f) async {
    final s = await f.stat();
    return '${s.size} ${s.modified.microsecondsSinceEpoch}';
  }

  /// Where the next text is written before it takes the place of [file].
  static File _next(File file) => File('${file.path}.new');

  /// After an app that died while it wrote: what is whole there is the newest.
  /// What is not is worth something only where there is nothing else.
  static Future<void> _settle(File file) async {
    final next = _next(file);
    if (!await next.exists()) return;
    if (await next.length() > 0 &&
        (!await file.exists() || await _head(next) != null)) {
      await next.rename(file.path);
    } else {
      await next.delete();
    }
  }

  /// What [f] is about. Null when it cannot be told. Long text does not hold
  /// up the screen.
  static Future<_Head?> _head(File f) async {
    final path = f.path;
    return await f.length() < 1 << 18
        ? _headOf(path)
        : Isolate.run(() => _headOf(path));
  }

  static _Head? _headOf(String path) {
    final bytes = File(path).readAsBytesSync();
    try {
      final j = jsonDecode(utf8.decode(bytes)) as Map<String, Object?>;
      final d = _fromJson(j);
      return (
        folder: j['folder']! as String,
        files: [...d.docs.keys],
        message: d.message.trim().isNotEmpty,
        tasks: d.tasks.length,
      );
    } on Object {
      return null;
    }
  }

  static final _aside = RegExp(r'\.json\.\d+$');

  /// (Apart, so that nothing of the keeper goes along.)
  static Future<String> _encoded(Map<String, Object?> j) =>
      Isolate.run(() => jsonEncode(j));
  static String _id(File f) => f.uri.pathSegments.last;

  /// Does [what] with the file of a window that is gone. Nothing when there
  /// is one that has it, this one too.
  Future<void> _ifFree(File f, Future<void> Function() what) async {
    if (_mine.values.any((m) => m.file.path == f.path)) return;
    final name = f.path.substring(0, f.path.length - '.json'.length);
    final lock = await _lock(File('$name.lock'));
    if (lock == null) return;
    try {
      await what();
    } finally {
      await lock.close();
    }
  }

  /// Lets go of all of it, as the end of the app does.
  Future<void> close() => _inTurn(() async {
    for (final m in _mine.values) {
      await m.lock.close();
    }
    _mine.clear();
  });

  Future<void> _makeDir() async {
    await dir.create(recursive: true);
    await _noLink(dir.path);
    if (shut case final shut?) {
      try {
        await shut();
      } on ScError catch (e) {
        throw FileSystemException(e.message, dir.path);
      }
    } else if (!Platform.isWindows && !await _closed()) {
      await Process.run('/bin/chmod', ['700', dir.path]);
      if (!await _closed()) {
        throw FileSystemException('cannot be closed to others', dir.path);
      }
    }
    // From here on nobody else puts one there.
    await for (final e in dir.list(followLinks: false)) {
      await _noLink(e.path);
    }
  }

  /// What is written to a link ends up elsewhere, where others may read it.
  static Future<void> _noLink(String path) async {
    if (await FileSystemEntity.isLink(path)) {
      throw FileSystemException('is a link', path);
    }
  }

  /// Backup programs that know this mark leave the folder out when they are
  /// told to go by it (bford.info/cachedir): private text is in the clear here.
  Future<void> _mark() async {
    final tag = File('${dir.path}${Platform.pathSeparator}CACHEDIR.TAG');
    try {
      if (await tag.exists()) return;
      await tag.writeAsString(
        'Signature: 8a477f597d28d172789f06886806bc55\n'
        '# Text typed in the SourceControl app and not saved yet.\n',
      );
    } on FileSystemException {
      // Text that is kept matters more.
    }
  }

  Future<bool> _closed() async =>
      !await FileSystemEntity.isLink(dir.path) &&
      (await dir.stat()).mode & 0x3f == 0;

  static Future<RandomAccessFile?> _lock(File f) async {
    final open = await f.open(mode: FileMode.append);
    try {
      return await open.lock(FileLock.exclusive);
    } on FileSystemException {
      await open.close();
      return null;
    }
  }

  /// Null when it is about another folder or cannot be read; then it is put
  /// aside, and not written over.
  static Future<Draft?> _read(File file, String folder) async {
    try {
      final j = jsonDecode(await file.readAsString()) as Map<String, Object?>;
      if (j['folder'] == folder) return _fromJson(j);
    } on Object {
      // Below.
    }
    await file.rename('${file.path}.${DateTime.now().millisecondsSinceEpoch}');
    return null;
  }

  static Map<String, Object?> _toJson(String folder, Draft d) => {
    'folder': folder,
    'message': d.message,
    'task': d.task.task,
    'waiting': d.task.waiting,
    'current': d.current,
    'files': [
      for (final x in d.docs.values)
        {'path': x.path, 'from': x.hash, 'windows': x.windows, 'text': x.text},
    ],
  };

  static Draft _fromJson(Map<String, Object?> j) => (
    message: j['message']! as String,
    task: (
      task: j['task']! as String,
      waiting: [...(j['waiting']! as List).cast<String>()],
      why: null,
    ),
    docs: {
      for (final f in (j['files']! as List).cast<Map<String, Object?>>())
        f['path']! as String: Doc.back(
          f['path']! as String,
          f['from']! as String,
          f['text']! as String,
          windows: f['windows']! as bool,
        ),
    },
    current: j['current'] as String?,
  );

  /// The same each time for one folder, and a name that any system takes. The
  /// folder itself stands in the file.
  static String _nameFor(String folder) {
    // FNV-1a, in two halves: SDK packages have no hash of their own.
    var a = 0x811c9dc5, b = 0x01000193;
    for (final x in utf8.encode(folder)) {
      a = ((a ^ x) * 0x01000193) & 0xffffffff;
      b = ((b ^ (x + 91)) * 0x01000193) & 0xffffffff;
    }
    String hex(int n) => n.toRadixString(16).padLeft(8, '0');
    return '${hex(a)}${hex(b)}';
  }
}
