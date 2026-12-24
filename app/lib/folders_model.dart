// Which repository to work in: the ones opened before, and the folders of
// this computer to find another or to start one.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'model.dart';
import 'sc_source.dart';

/// A folder to go into or open.
class Folder {
  const Folder(this.path, {required this.isRepo});
  final String path;

  /// SourceControl keeps this folder's history.
  final bool isRepo;
}

/// The folders of a computer.
abstract interface class Disk {
  /// Those in [at], by name; with `''`, where to start from (the drives of a
  /// Windows computer). Hidden ones are left out.
  /// A [FileSystemException] when it cannot be read.
  Future<List<Folder>> inside(String at);

  /// Asking takes a while where a drive or a server is gone, so nothing
  /// waits for it on screen.
  Future<bool> isRepo(String path);
  Future<bool> exists(String path);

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
  Future<bool> isRepo(String path) => _soon(
    File([path, '.sc', 'config.json'].join(Platform.pathSeparator)).exists(),
  );

  @override
  Future<bool> exists(String path) => _soon(Directory(path).exists());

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

  /// What does not answer, or may not be looked at, is not there.
  Future<bool> _soon(Future<bool> there) => there
      .timeout(_wait, onTimeout: () => false)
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
      found.add(Folder(e.path, isRepo: await isRepo(e.path)));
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
        if (there[i]) Folder(d, isRepo: false),
    ];
  }
}

/// The repository [folder] is, or is in.
Future<String?> repositoryOf(String folder, Disk disk) async {
  for (String? d = folder; d != null && d.isNotEmpty; d = disk.above(d)) {
    if (await disk.isRepo(d)) return d;
  }
  return null;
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
  /// the folder it runs in may be a repository.
  factory Recent.of(Map<String, String> env, String? home) {
    final own = env['SC_HOME'] ?? '';
    if (own.isEmpty && home == null) return Recent(null);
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

/// What there is to know of a folder; [folders] is null when it cannot be read.
typedef _Seen = ({
  List<Folder>? folders,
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
    super.clock,
    super.onEvent,
  }) : at = disk.home;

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

  /// A repository can be started in [at]: not inside another one, whose
  /// files these are.
  bool get canMake =>
      folders != null && at.isNotEmpty && holder == null && !isHome;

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
    while (true) {
      final left = _left = Completer();
      final got = await Future.any([_look(at), left.future]);
      if (got == null) continue;
      holder = got.holder;
      isHere = got.isHere;
      isHome = got.isHome;
      folders = got.folders ?? const [];
      if (got.folders == null) {
        throw ScError('', 0, 'The folder $at cannot be read.');
      }
      return;
    }
  }

  /// Completed when another folder is asked for: one that does not answer
  /// keeps nobody.
  Completer<_Seen?> _left = Completer();

  Future<_Seen?> _look(String here) async {
    final real = await disk.real(here);
    final holder = await repositoryOf(real, disk);
    final isHome = here.isNotEmpty && real == await disk.real(disk.home);
    List<Folder>? folders;
    try {
      folders = await disk.inside(here);
    } on FileSystemException {
      // Said when this is still the one that is asked for.
    }
    return (
      folders: folders,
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
        if (there[i]) r,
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
    final still = wish();
    final there = await disk.exists(named);
    if (!still()) return;
    if (!there) return missing(named);
    final to = await disk.real(named);
    final isRepo = await disk.isRepo(to);
    if (!still()) return;
    // What was typed meanwhile is for the next time.
    if (typed == said) typed = '';
    isRepo ? open(to) : await _to(to);
  }

  /// Says that a folder that was named is not there.
  void missing(String folder) {
    failed(ScError('folder', 0, 'There is no folder $folder.'), Went.opening);
    changed();
  }

  /// From now on it is about [path]; what is in it is not read yet.
  void begin(String path) {
    wish();
    at = path;
    folders = holder = null;
    isHere = isHome = false;
    over(Went.opening);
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
    if (await perform('make-here', () => make(here)) && still()) open(here);
  }

  @override
  List<Control> controls() => [
    ...frameControls(),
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
    'folders': [
      for (final f in folders ?? const <Folder>[])
        {'id': folderId(f.path), 'path': f.path, 'is_repository': f.isRepo},
    ],
  };
}
