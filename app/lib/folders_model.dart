// Which repository to work in: the ones opened before, and the folders of
// this computer to find another or to start one.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;

import 'package:flutter/services.dart';

import 'model.dart';
import 'sc_source.dart';
import 'unsaved.dart';

/// [way] as it is when it says all of the way, else counted from [folder]. On
/// Windows it can say all but the drive.
String wayFrom(String folder, String way, {bool? windows}) {
  if (!(windows ?? Platform.isWindows)) {
    if (way.startsWith('/')) return way;
    return folder.endsWith('/') ? '$folder$way' : '$folder/$way';
  }
  if (way.startsWith(RegExp(r'[A-Za-z]:|[/\\]{2}'))) return way;
  if (way.startsWith(RegExp(r'[/\\]'))) {
    return '${RegExp('^[A-Za-z]:').stringMatch(folder) ?? ''}$way';
  }
  return folder.endsWith(r'\') ? '$folder$way' : '$folder\\$way';
}

/// A folder to go into or open.
class Folder {
  const Folder(this.path, {required this.isRepo});
  final String path;

  /// SourceControl keeps this folder's history.
  final bool isRepo;
}

/// A disk that did not say in time what is in [folder].
class NoAnswer implements Exception {
  const NoAnswer(this.folder);
  final String folder;

  String get words =>
      '$folder does not answer. Is its disk slow, or out of reach? Press '
      'Refresh to try again.';
}

/// The folders of a computer.
abstract interface class Disk {
  /// Those in [at], by name; with `''`, where to start from (the drives of a
  /// Windows computer). Hidden ones are left out.
  /// A [FileSystemException] when it cannot be read.
  Future<List<Folder>> inside(String at);

  /// Asking takes a while where a drive or a server is gone, so nothing
  /// waits for it on screen. Null: no answer in time, which is not a no.
  Future<bool?> isRepo(String path);
  Future<bool?> exists(String path);

  /// The one way to write where [path] is, links followed; [path] itself when
  /// it is not there.
  Future<String> real(String path);

  /// The folder [path] is in; null at the top.
  String? above(String path);

  /// Where a person's files are.
  String get home;
}

class RealDisk implements Disk {
  const RealDisk();

  /// `sc` keeps settings in `~/.sc` too, so the folder alone does not tell.
  @override
  Future<bool?> isRepo(String path) => _soon(
    File([path, '.sc', 'config.json'].join(Platform.pathSeparator)).exists(),
  );

  @override
  Future<bool?> exists(String path) => _soon(Directory(path).exists());

  @override
  Future<String> real(String path) async {
    if (path.isEmpty) return path;
    final d = Directory(path).absolute;
    try {
      final to = await d.resolveSymbolicLinks().timeout(_wait);
      return plainFolder(to)!;
    } on Exception {
      return d.path;
    }
  }

  static const _wait = Duration(seconds: 3);

  /// What may not be looked at is not there.
  Future<bool?> _soon(Future<bool> there) => there
      .then<bool?>((yes) => yes)
      .timeout(_wait, onTimeout: () => null)
      .onError<FileSystemException>((_, _) => false);

  @override
  String? above(String path) {
    if (path.isEmpty) return null;
    final up = Directory(path).absolute.parent.path;
    if (up != Directory(path).absolute.path) return up;
    return Platform.isWindows ? '' : null;
  }

  @override
  String get home => homeIn(Platform.environment) ?? Directory.current.path;

  /// Null when the system does not say.
  static String? homeIn(Map<String, String> env) {
    final home = env[Platform.isWindows ? 'USERPROFILE' : 'HOME'] ?? '';
    return home.isEmpty ? null : home;
  }

  @override
  Future<List<Folder>> inside(String at) async {
    if (at.isEmpty) {
      return existing([
        for (var c = 65; c <= 90; c++) '${String.fromCharCode(c)}:\\',
      ]);
    }
    final found = <Folder>[];
    // What may not be read is left out; the rest is still of use. Without
    // any rest it is the folder itself.
    Object? bad;
    var any = false;
    final all = Directory(at)
        .list(followLinks: true)
        .handleError((Object e) => bad = e, test: (e) => e is Exception)
        .timeout(
          const Duration(seconds: 10),
          onTimeout: (sink) => sink
            ..addError(FileSystemException('No answer', at))
            ..close(),
        );
    await for (final e in all) {
      any = true;
      if (e is! Directory || nameOf(e.path).startsWith('.')) continue;
      // (Asked again when it is gone into.)
      found.add(Folder(e.path, isRepo: await isRepo(e.path) ?? false));
    }
    if (bad != null && !any) throw FileSystemException('$bad', at);
    String key(Folder f) => nameOf(f.path).toLowerCase();
    return found..sort((a, b) => key(a).compareTo(key(b)));
  }

  /// Those of [drives] that are there, all asked at once.
  Future<List<Folder>> existing(List<String> drives) async {
    final there = await Future.wait(drives.map(exists));
    return [
      for (final (i, d) in drives.indexed)
        if (there[i] ?? false) Folder(d, isRepo: false),
    ];
  }
}

/// The repository [folder] is, or is in. [NoAnswer] when that cannot be told.
Future<String?> repositoryOf(String folder, Disk disk) async {
  for (String? d = folder; d != null && d.isNotEmpty; d = disk.above(d)) {
    if (await disk.isRepo(d) ?? (throw NoAnswer(d))) return d;
  }
  return null;
}

/// Whether [folder] is in a repository, for one that was asked for. Without
/// an answer it is taken for one: `sc` waits longer for a slow disk, and says
/// what is wrong.
Future<bool> seemsInOne(String folder, Disk disk) async {
  try {
    return await repositoryOf(folder, disk) != null;
  } on NoAnswer {
    return true;
  }
}

/// The repositories opened last, newest first. Kept in a small file in the
/// person's own SourceControl folder; when that cannot be written, only for
/// as long as the app runs.
class Recent {
  Recent(this.file) {
    try {
      final j = jsonDecode(file?.readAsStringSync() ?? '[]');
      all.addAll((j as List<Object?>).whereType<String>().take(most));
    } on Object {
      // Missing or damaged: start again.
    }
  }

  /// In `$SC_HOME`, else `~/.sc`, as `sc` has it. With neither, nowhere:
  /// the folder it runs in may be a repository. (`sc` takes no part of a way
  /// there either.)
  factory Recent.of(Map<String, String> env, String? home) {
    final own = env['SC_HOME'] ?? '';
    if (own.isEmpty ? home == null : !File(own).isAbsolute) {
      return Recent(null);
    }
    final dir = own.isEmpty ? '$home${Platform.pathSeparator}.sc' : own;
    return Recent(File('$dir${Platform.pathSeparator}app-recent.json'));
  }

  static const most = 8;

  /// Null: only for as long as the app runs.
  final File? file;
  final all = <String>[];

  void add(String path) {
    if (all.firstOrNull == path) return;
    all
      ..remove(path)
      ..insert(0, path);
    if (all.length > most) all.removeRange(most, all.length);
    try {
      file
        ?..parent.createSync(recursive: true)
        ..writeAsStringSync(jsonEncode(all));
    } on FileSystemException {
      // Next time it starts without them.
    }
  }
}

/// What there is to know of a folder; [folders] is null when it cannot be
/// read. [silent]: it did not say whether it is in a repository.
typedef _Seen = ({
  List<Folder>? folders,
  NoAnswer? silent,
  String? holder,
  bool isHere,
  bool isHome,
});

/// State and actions of the screen that chooses a repository.
class FoldersModel extends ScreenModel {
  FoldersModel(
    this.disk,
    this.recent, {
    required this.make,
    this.keeper,
    super.clock,
    super.onEvent,
  }) : at = disk.home;

  /// Has what was typed and not saved, also in repositories not open now.
  final Keeper? keeper;

  /// What waits there, and whether its repository still is where it was.
  /// Null: that could not be told.
  List<({Left what, bool? there})> kept = const [];

  /// The one that the person was asked about: delete it?
  String? sureForget;

  static String keptId(Left l) => 'kept:${l.folder}';
  static String forgetId(Left l) => 'forget:${l.id}';
  static const forgetYes = 'forget-yes', forgetNo = 'forget-no';
  static String readId(Left l) => 'read:${l.id}';
  static String copyId(int part) => 'copy:$part';
  static const readClose = 'read-close';

  /// What waits, in words: all that [forget] would delete.
  static String waits(Left l) {
    if (l.folder == null) return 'it is damaged, so what it was is not known';
    final f = l.files;
    final all = [
      ...f.take(3),
      if (f.length > 3) '${f.length - 3} more files',
      if (l.message) 'a message',
      if (l.tasks > 0) l.tasks == 1 ? 'a task' : '${l.tasks} tasks',
    ];
    if (all.isEmpty) return 'only spaces';
    final last = all.removeLast();
    return all.isEmpty ? last : '${all.join(', ')} and $last';
  }

  /// What is being read of what waits, here: its repository may be gone.
  /// `starts`: as much of each part as is shown; copying gives all of it.
  /// `rows`: the lines of that, each with its part; null stands for its name,
  /// and for what is said at its end when it goes on.
  ({
    Left what,
    List<Part> parts,
    List<String> starts,
    List<({int part, String? line})> rows,
  })?
  reading;

  void _show(Left what, List<Part> parts) {
    // (Going to the end lays out every line.)
    var left = 60000;
    final starts = <String>[], rows = <({int part, String? line})>[];
    for (final (i, p) in parts.indexed) {
      final some = startOf(p.text, math.min(left, 20000));
      left -= some.length;
      starts.add(some);
      rows.add((part: i, line: null));
      if (some.isNotEmpty) {
        rows.addAll([for (final l in some.split('\n')) (part: i, line: l)]);
      }
      if (some.length < p.text.length) rows.add((part: i, line: null));
    }
    reading = (what: what, parts: parts, starts: starts, rows: rows);
  }

  static String startOf(String text, int most) {
    if (text.length <= most) return text;
    if (most == 0) return '';
    // (Not half of a letter that takes two.)
    final half = text.codeUnitAt(most - 1) & 0xfc00 == 0xd800;
    return text.substring(0, half ? most - 1 : most);
  }

  Future<void> readLeft(Left l) async {
    if (held || tooSoon(readId(l))) return;
    await perform(readId(l), () async {
      final parts = await keeper!.read(l);
      if (parts == null) {
        throw const ScError(
          'read',
          0,
          'It cannot be read: another window has it open or changed it, or '
              'its file is gone.',
        );
      }
      _show(l, parts);
    });
    moved();
  }

  Future<void> copyPart(int i) async {
    final p = reading!.parts[i];
    emit('action', {'id': copyId(i)});
    await Clipboard.setData(ClipboardData(text: p.text));
    notice = 'Copied: ${p.name}.';
    look = false;
    changed();
  }

  void closeReading() {
    if (tooSoon(readClose)) return;
    emit('action', {'id': readClose});
    reading = null;
    moved();
    changed();
  }

  Future<void> _readKept() async {
    final all = await keeper?.left() ?? const <Left>[];
    final there = await Future.wait([
      for (final l in all)
        l.folder == null ? Future.value(false) : disk.isRepo(l.folder!),
    ]);
    kept = [for (final (i, l) in all.indexed) (what: l, there: there[i])];
    if (!all.any((l) => l.id == sureForget)) sureForget = null;
    final r = reading?.what;
    if (!all.any((l) => l.id == r?.id && l.seen == r?.seen)) reading = null;
    changed();
  }

  void openKept(Left l) {
    if (l.folder case final f?) {
      emit('action', {'id': keptId(l)});
      open(f);
    }
  }

  /// Asks first: what is deleted is nowhere else.
  void askForget(Left l) {
    if (held || tooSoon(forgetId(l))) return;
    emit('action', {'id': forgetId(l)});
    sureForget = l.id;
    // Another button is where that one was.
    moved();
    changed();
  }

  void leaveForget() {
    emit('action', {'id': forgetNo});
    sureForget = null;
    moved();
    changed();
  }

  Future<void> forget() async {
    final l = [
      for (final k in kept)
        if (k.what.id == sureForget) k.what,
    ].firstOrNull;
    if (l == null || held || tooSoon(forgetYes)) return;
    await perform(forgetYes, () async {
      if (!await keeper!.forget(l)) {
        throw const ScError(
          'forget',
          0,
          'It was not deleted: another window has it open or changed it, or '
              'its file cannot be deleted.',
        );
      }
    });
    sureForget = null;
    moved();
    changed();
  }

  final Disk disk;
  final Recent recent;

  /// Makes the folder a repository.
  final Future<void> Function(String folder) make;

  /// Called with the repository that was chosen.
  void Function(String folder)? onOpen;

  /// The folder whose folders are listed.
  String at;
  List<Folder>? folders;

  /// What is being typed: a way to a folder.
  String typed = '';

  static String folderId(String path) => 'folder:$path';
  static String recentId(String path) => 'recent:$path';
  static const typedLabel = 'Folder: type or paste where it is';

  /// The repository that [at] is, or is in.
  String? holder;

  /// Those opened before that are still there.
  List<String> known = const [];

  /// `sc` keeps its own settings in the home folder, where a repository would
  /// keep its history.
  bool isHome = false;

  /// What is in [at] was read, and whether that is in a repository.
  bool _known = false;

  /// A repository can be started in [at]: not inside another one, whose
  /// files these are.
  bool get canMake => _known && at.isNotEmpty && holder == null && !isHome;

  int _wish = 0;

  /// The person asked for something, or left. What is given back tells
  /// whether that is still the last thing they asked for: an answer that took
  /// its time is for nobody then.
  bool Function() wish() {
    final mine = ++_wish;
    return () => mine == _wish;
  }

  /// Lists the folder that is asked for now, also when that became another
  /// one while it was read.
  @override
  Future<void> read() async {
    unawaited(_readKnown());
    unawaited(_readKept());
    while (true) {
      final left = _left = Completer();
      final got = await Future.any([_look(at), left.future]);
      if (got == null) continue;
      holder = got.holder;
      isHere = got.isHere;
      isHome = got.isHome;
      folders = got.folders ?? const [];
      _known = got.folders != null && got.silent == null;
      if (got.folders == null) {
        throw ScError('', 0, 'The folder $at cannot be read.');
      }
      if (got.silent case final s?) throw ScError('', 0, s.words);
      return;
    }
  }

  /// Completed when another folder is asked for: one that does not answer
  /// keeps nobody.
  Completer<_Seen?> _left = Completer();

  Future<_Seen?> _look(String here) async {
    final real = await disk.real(here);
    String? holder;
    NoAnswer? silent;
    try {
      holder = await repositoryOf(real, disk);
    } on NoAnswer catch (e) {
      silent = e;
    }
    final isHome = here.isNotEmpty && real == await disk.real(disk.home);
    List<Folder>? folders;
    try {
      folders = await disk.inside(here);
    } on FileSystemException {
      // Said when this is still the one that is asked for.
    }
    return (
      folders: folders,
      silent: silent,
      holder: holder,
      isHere: holder == real,
      isHome: isHome,
    );
  }

  Future<void> _readKnown() async {
    final all = [...recent.all];
    final there = await Future.wait(all.map(disk.isRepo));
    known = [
      for (final (i, r) in all.indexed)
        if (there[i] ?? false) r,
    ];
    changed();
  }

  @override
  Map<String, Object?> counts() => {'folders': folders?.length ?? 0};

  void type(String text) {
    if (text == typed) return;
    typed = text;
    changed();
  }

  /// To the folder that was typed: opened when it is a repository.
  Future<void> goTyped() async {
    final said = typed;
    var named = said.trim();
    // Windows copies the way to a folder with quotes around it.
    if (named.length > 1 && named.startsWith('"') && named.endsWith('"')) {
      named = named.substring(1, named.length - 1);
    }
    if (named.isEmpty) return;
    emit('action', {'id': 'go'});
    if (at.isNotEmpty) named = wayFrom(at, named);
    final still = wish();
    final there = await disk.exists(named);
    if (!still()) return;
    if (there == null) return _silent(NoAnswer(named));
    if (!there) return missing(named);
    final to = await disk.real(named);
    final isRepo = await disk.isRepo(to);
    if (!still()) return;
    if (isRepo == null) return _silent(NoAnswer(to));
    // What was typed meanwhile is for the next time.
    if (typed == said) typed = '';
    isRepo ? open(to) : await _to(to);
  }

  /// Says that a folder that was named is not there.
  void missing(String folder) {
    failed(ScError('folder', 0, 'There is no folder $folder.'), Went.opening);
    changed();
  }

  void _silent(NoAnswer e) {
    failed(ScError('folder', 0, e.words), Went.opening);
    changed();
  }

  /// From now on it is about [path]; what is in it is not read yet.
  void begin(String path) {
    wish();
    reading = null;
    at = path;
    folders = holder = null;
    isHere = isHome = _known = false;
    over(Went.opening);
    // Why nothing was started there is not about this one.
    over(Went.doing);
    // The rows are others now: the second press of a double click is not
    // for the one that came under it.
    moved();
    if (!_left.isCompleted) _left.complete(null);
    changed();
  }

  Future<void> _to(String path) async {
    begin(path);
    await refreshQuietly();
  }

  /// A repository opens; any other folder shows what is in it.
  Future<void> choose(Folder f) async {
    if (tooSoon(folderId(f.path))) return;
    emit('action', {'id': folderId(f.path)});
    f.isRepo ? open(f.path) : await _to(f.path);
  }

  Future<void> up() async {
    emit('action', {'id': 'up'});
    if (disk.above(at) case final to?) await _to(to);
  }

  void openRecent(String path) {
    emit('action', {'id': recentId(path)});
    open(path);
  }

  void open(String path) => onOpen?.call(path);

  void openHere() {
    final to = holder;
    if (to == null || tooSoon('open-here')) return;
    emit('action', {'id': 'open-here'});
    open(to);
  }

  /// [at] is a repository itself.
  bool isHere = false;

  /// What the button says that opens [holder].
  String get openWords =>
      isHere ? 'Open it' : 'Open ${nameOf(holder!)}, which it is part of';

  /// Starts a repository in this folder and opens it. Its files stay as
  /// they are, and private until a rule says otherwise.
  Future<void> makeHere() async {
    if (held || !canMake || tooSoon('make-here')) return;
    final here = at, still = wish();
    final made = await perform('make-here', () async {
      // It may have become one since, or be in one.
      try {
        final inOne = await repositoryOf(await disk.real(here), disk);
        if (inOne != null) {
          throw ScError(
            'init',
            0,
            '$inOne is a repository by now, so nothing was started in $here.',
          );
        }
      } on NoAnswer catch (e) {
        throw ScError('init', 0, 'Nothing was started. ${e.words}');
      }
      await make(here);
    });
    // Another button may be where that one was.
    if (!made) return moved();
    if (still()) open(here);
  }

  @override
  List<Control> controls() => [
    ...frameControls(),
    if (reading case final r?) ...[
      const Control(readClose, 'button', 'Close this text'),
      for (final (i, p) in r.parts.indexed)
        Control(copyId(i), 'button', 'Copy ${p.name}'),
    ] else
      ..._choices(),
  ];

  List<Control> _choices() => [
    for (final (:what, :there) in kept) ...[
      if (there ?? true) Control(keptId(what), 'row', 'Open ${what.folder}'),
      Control(
        readId(what),
        'button',
        'Read what waits for ${what.folder ?? 'nobody'}',
        enabled: !held,
      ),
      if (what.id != sureForget)
        Control(
          forgetId(what),
          'button',
          'Delete what waits for ${what.folder ?? 'nobody'}',
          enabled: !held,
        )
      else ...[
        Control(forgetYes, 'button', 'Delete for good', enabled: !held),
        const Control(forgetNo, 'button', 'Keep it'),
      ],
    ],
    for (final r in known) Control(recentId(r), 'row', 'Open $r'),
    const Control('typed', 'textfield', typedLabel),
    Control('go', 'button', 'Go', enabled: typed.trim().isNotEmpty),
    if (disk.above(at) != null) const Control('up', 'button', 'Up'),
    if (holder != null)
      Control('open-here', 'button', openWords)
    else if (canMake)
      Control('make-here', 'button', 'Start a repository here', enabled: !held),
    for (final f in folders ?? const <Folder>[])
      Control(
        folderId(f.path),
        'row',
        '${nameOf(f.path)}${f.isRepo ? ', a repository' : ''}',
      ),
  ];

  @override
  Map<String, Object?> dumpState() => {
    ...common('folders'),
    'at': at,
    'is_repository': isHere,
    'repository': holder,
    'typed': typed,
    'recent': known,
    'kept': [
      for (final (:what, :there) in kept)
        {
          'id': what.id,
          'repository': what.folder,
          'files': what.files,
          'message': what.message,
          'tasks': what.tasks,
          'there': there,
        },
    ],
    if (reading case final r?)
      'reading': {
        'id': r.what.id,
        // What was typed is on the screen, never here: it may be private.
        'parts': [
          for (final p in r.parts) {'name': p.name, 'letters': p.text.length},
        ],
      },
    'folders': [
      for (final f in folders ?? const <Folder>[])
        {'id': folderId(f.path), 'path': f.path, 'is_repository': f.isRepo},
    ],
  };
}
