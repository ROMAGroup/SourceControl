// What was typed in a repository and is nowhere else yet, kept on this
// computer: the app can be closed, or die, without losing it.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'agents_model.dart';
import 'code_model.dart';

/// What was typed in one repository: the message of a commit, tasks for
/// agents, and files that are not saved, with the one on screen.
typedef Draft = ({
  String message,
  TaskDraft task,
  Map<String, Doc> docs,
  String? current,
});

extension DraftWords on Draft {
  bool get isEmpty =>
      docs.isEmpty &&
      message.trim().isEmpty &&
      task.task.trim().isEmpty &&
      task.waiting.isEmpty;
}

/// Where what was typed is kept while it is nowhere else.
abstract interface class Keeper {
  /// What was left of the repository in [folder] when the app ended. Asked
  /// once for each, before anything of it is kept.
  Future<Draft?> claim(String folder);

  /// Keeps [draft] instead of what was kept before. False when it could not.
  Future<bool> keep(String folder, Draft draft);
}

/// Files in the person's own SourceControl folder, that nobody else can read:
/// what is typed can be from a private file.
///
/// Two windows can show one repository. Each has a file of its own, and holds
/// a lock beside it; the system lets go of that however the app ends. What an
/// app that is gone left goes to the next one that opens the repository.
class DiskKeeper implements Keeper {
  DiskKeeper(this.dir);

  /// In [home], the person's own folder. Null: there is none.
  static DiskKeeper? of(String? home) => home == null
      ? null
      : DiskKeeper(Directory('$home${Platform.pathSeparator}app-unsaved'));

  final Directory dir;
  final _mine = <String, ({File file, RandomAccessFile lock})>{};
  Future<void> _turn = Future.value();
  static const _most = 16;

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
    if (_mine.containsKey(folder)) return null;
    try {
      await _makeDir();
      Draft? all;
      for (var n = 0; n < _most; n++) {
        final file = _at(folder, n, 'json');
        final there = await file.exists();
        if (_mine.containsKey(folder) && !there) continue;
        final lock = await _lock(_at(folder, n, 'lock'));
        if (lock == null) continue;
        final left = there ? await _read(file, folder) : null;
        if (left != null) all = all == null ? left : _both(all, left);
        if (!_mine.containsKey(folder)) {
          _mine[folder] = (file: file, lock: lock);
          continue;
        }
        // It is with the others from now on.
        if (left != null && await _write(folder, all!)) await file.delete();
        await lock.close();
      }
      return all;
    } on FileSystemException {
      return null;
    }
  });

  @override
  Future<bool> keep(String folder, Draft draft) =>
      _inTurn(() => _write(folder, draft));

  Future<bool> _write(String folder, Draft draft) async {
    final file = _mine[folder]?.file;
    if (file == null) return draft.isEmpty;
    try {
      if (draft.isEmpty) {
        if (await file.exists()) await file.delete();
        return true;
      }
      // Whole or not at all.
      final next = File('${file.path}.new');
      await next.writeAsString(jsonEncode(_toJson(folder, draft)), flush: true);
      await next.rename(file.path);
      return true;
    } on FileSystemException {
      return false;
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
    // The person's profile is theirs alone, as it is for the keys in there.
    if (Platform.isWindows || await _closed()) return;
    await Process.run('/bin/chmod', ['700', dir.path]);
    if (!await _closed()) {
      throw FileSystemException('cannot be closed to others', dir.path);
    }
  }

  Future<bool> _closed() async => (await dir.stat()).mode & 0x3f == 0;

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

  /// What two windows left. Where both had typed into one file, the second
  /// text is a new file beside it.
  static Draft _both(Draft a, Draft b) {
    final docs = {...a.docs};
    for (final d in b.docs.values) {
      if (docs[d.path]?.text == d.text) continue;
      var path = d.path;
      for (var n = 2; docs.containsKey(path); n++) {
        path = '${d.path}.unsaved-$n';
      }
      docs[path] = path == d.path ? d : (Doc(path, 'new', '')..text = d.text);
    }
    final tasks = [
      b.task.task,
      ...b.task.waiting,
    ].where((t) => t.trim().isNotEmpty);
    return (
      message: a.message.trim().isEmpty ? b.message : a.message,
      task: (
        task: a.task.task,
        waiting: [...a.task.waiting, ...tasks],
        why: null,
      ),
      docs: docs,
      current: a.current ?? b.current,
    );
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
