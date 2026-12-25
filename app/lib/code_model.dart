// State and actions of the Code screen: files, the editor, and the commands
// that build, test and run the project; apart from widgets, like the others.
import 'dart:async';

import 'code_source.dart';
import 'debug_model.dart';
import 'editing.dart';
import 'editors.dart';
import 'language_model.dart';
import 'model.dart';
import 'sc_source.dart';

/// A file that is open, with what was typed into it.
class Doc {
  Doc(
    this.path,
    this.hash,
    String text, {
    this.windows = false,
    this.outside = false,
  }) : text = text,
       saved = text;

  /// One that was not saved when the app ended. What is on disk is not known
  /// before it is read.
  Doc.back(this.path, this.hash, this.text, {this.windows = false})
    : saved = null,
      outside = false;
  final String path;

  /// The state of the file this started from; `new`: there is none yet.
  String hash;
  String text;

  /// What is on disk, as far as was seen. Null: not read since the app ended.
  String? saved;

  /// Its lines end the way Windows ends them, and will again when saved.
  bool windows;

  /// Not a file of the project, such as one of the language's own library:
  /// only to be read.
  final bool outside;

  /// The file changed on disk since; saving would run over that.
  bool moved = false;

  /// Counts what was typed, saved and taken over: what was read from disk
  /// before any of these says nothing about how things stand after.
  int at = 0;

  /// The save that is under way, if any. One waits for the other.
  Future<void> writing = Future.value();
  int writes = 0;

  bool get dirty => text != saved || hash == 'new';
  int get lines => '\n'.allMatches(text).length + 1;
}

/// A row of the file list.
class FileRow {
  const FileRow(this.path, this.depth, {required this.folder, this.open});
  final String path;
  final int depth;
  final bool folder;
  final bool? open;
  String get name => path.split('/').last;
}

/// A place in a file that a command's output names.
class Place {
  const Place(this.path, this.line);
  final String path;
  final int line;
  String get id => 'place:$path:$line';
}

/// Most of an output that is kept on screen; `sc jobs show` has all of it.
const outputMax = 400000;

class CodeModel extends ScreenModel {
  CodeModel(
    this.source,
    this.changesOf, {
    super.clock,
    super.onEvent,
    Future<void> Function(Duration)? pause,
  }) : _pause = pause ?? Future<void>.delayed;
  final CodeSource source;

  /// Says which files changed since the last commit.
  final ScSource changesOf;
  final Future<void> Function(Duration) _pause;

  List<ProjectFile> files = const [];
  Map<String, String> edited = const {};
  Map<String, String> tasks = const {};
  bool hasSetup = false;

  /// Files that are open, in the order they were opened.
  final docs = <String, Doc>{};
  String? current;
  final openFolders = <String>{};

  /// What to find: names of files at once, text in them on [search].
  String find = '';
  List<Hit>? hits;

  /// Where the editor is to go, and the how manieth such wish this is.
  Wish? line;
  int _wishes = 0;

  /// Pressed once; a second press deletes.
  bool sureDelete = false;

  List<Job> jobs = const [];
  Job? job;
  String output = '';
  int _next = 0;

  /// Which of those who follow a command still counts.
  int _follower = 0;

  /// How often a file was made or deleted here.
  int _made = 0;
  String command = '';
  bool _gone = false;

  /// Cursors, and finding in the file on screen.
  late final editors = Editors(this, emit: emit);

  /// Errors, and what names in the code are.
  late final language = Languages(this, source.language, emit: emit);

  /// A program that stops where someone wants it to.
  late final debug = Debugging(this, source.debugger, emit: emit);

  @override
  void changed() {
    super.changed();
    language.follow();
    debug.follow();
  }

  static String fileId(String p) => 'file:$p';
  static String folderId(String p) => 'folder:$p';
  static String openId(String p) => 'open:$p';
  static String hitId(Hit h) => 'hit:${h.path}:${h.line}';
  static String taskId(String n) => 'task:$n';
  static String jobId(String id) => 'job:$id';

  Doc? get doc => docs[current];
  bool get running => job?.running ?? false;

  /// Something typed is on its way to disk.
  bool get saving => docs.values.any((d) => d.writes > 0);

  /// Files with something typed in them that is not on disk.
  Map<String, Doc> get unsaved => {
    for (final d in docs.values)
      if (d.dirty) d.path: d,
  };

  /// Files with something unsaved in them, from before another repository was
  /// open, or the app ended.
  void takeBack(Map<String, Doc> unsaved, String? at) {
    docs.addAll(unsaved);
    current = docs.containsKey(at) ? at : docs.keys.firstOrNull;
  }

  bool get canCreate =>
      hits == null &&
      find.trim().isNotEmpty &&
      !find.trim().endsWith('/') &&
      !files.any((f) => f.path == find.trim());

  @override
  void dispose() {
    _gone = true;
    language.dispose();
    debug.dispose();
    editors.dispose();
    super.dispose();
  }

  @override
  Future<void> read() async {
    var made = _made;
    var f = await source.files();
    final s = await changesOf.status();
    final e = await source.env();
    final j = await source.jobs();
    while (made != _made) {
      // From before something was made or deleted here.
      made = _made;
      f = await source.files();
    }
    files = f;
    edited = {for (final c in s.changes) c.path: c.change};
    tasks = e.tasks;
    hasSetup = e.setup.isNotEmpty;
    jobs = j;
    for (final d in docs.values.toList()) {
      await _look(d);
    }
    language.disk();
    if (job case final now?) {
      final newer = j.where((x) => x.id == now.id).firstOrNull;
      // One we follow tells by itself.
      if (newer != null && !running) job = newer;
    } else if (j.isNotEmpty) {
      unawaited(_follow(j.first));
    }
  }

  /// Takes over what happened to an open file on disk, unless something was
  /// typed into it.
  Future<void> _look(Doc d) async {
    if (d.outside || d.hash == 'new' && d.saved != null || d.writes > 0) return;
    final at = d.at;
    final FileText? now;
    try {
      now = await source.read(d.path);
    } on ScError catch (e) {
      // Asked of the file itself: a long list of files is cut.
      if (!e.message.contains('there is no file')) rethrow;
      if (d.at != at || !docs.containsKey(d.path)) return;
      if (d.hash == 'new') {
        d.saved = '';
      } else if (d.dirty) {
        d.moved = true;
      } else {
        _drop(d.path);
      }
      return;
    }
    if (d.at != at) return;
    if (d.saved == null) {
      // From before the app ended. It may be on disk by now.
      final it = Doc(d.path, now.hash, '');
      _take(it, now);
      if (it.text == d.text || now.hash == d.hash) d.saved = it.text;
      if (it.text == d.text) {
        d
          ..hash = now.hash
          ..windows = it.windows;
      }
    }
    if (now.hash == d.hash) return;
    if (d.dirty) {
      d.moved = true;
    } else {
      _take(d, now);
      // At once: other files are still to be read, and until it is on the
      // screen someone may write in the old text.
      changed();
    }
  }

  void _take(Doc d, FileText t) {
    d
      ..windows = _windows(t.text)
      ..text = _windows(t.text) ? t.text.replaceAll('\r\n', '\n') : t.text
      ..hash = t.hash
      ..at += 1
      ..moved = false;
    d.saved = d.text;
  }

  static bool _windows(String t) {
    final all = '\n'.allMatches(t).length;
    return all > 0 && '\r\n'.allMatches(t).length == all;
  }

  // ---- files ----

  /// What the file list shows: a tree, or with [find] every file whose path
  /// holds it.
  List<FileRow> get rows {
    final want = find.trim().toLowerCase();
    if (want.isNotEmpty) {
      return [
        for (final f in files)
          if (f.path.toLowerCase().contains(want))
            FileRow(f.path, 0, folder: false),
      ];
    }
    final out = <FileRow>[];
    // Folders first, then files, each by name.
    void add(String at, int depth, List<ProjectFile> of) {
      final inside = <String, List<ProjectFile>>{};
      final here = <ProjectFile>[];
      for (final f in of) {
        final cut = f.path.indexOf('/', at.length);
        if (cut < 0) {
          here.add(f);
        } else {
          (inside[f.path.substring(0, cut)] ??= []).add(f);
        }
      }
      for (final MapEntry(key: p, value: v) in inside.entries) {
        final open = openFolders.contains(p);
        out.add(FileRow(p, depth, folder: true, open: open));
        if (open) add('$p/', depth + 1, v);
      }
      for (final f in here) {
        out.add(FileRow(f.path, depth, folder: false));
      }
    }

    add('', 0, files);
    return out;
  }

  void toggle(String folder) {
    emit('action', {'id': folderId(folder)});
    if (!openFolders.remove(folder)) openFolders.add(folder);
    changed();
  }

  void setFind(String text) {
    if (text == find) return;
    find = text;
    hits = null;
    changed();
  }

  void clearFind() {
    emit('action', {'id': 'clear-find'});
    find = '';
    hits = null;
    changed();
  }

  /// Looks for [find] in the text of every file.
  Future<void> search() async {
    final what = find.trim();
    if (what.isEmpty) return;
    emit('action', {'id': 'search'});
    await _try(() async {
      final h = await source.search(what);
      if (find.trim() == what) hits = h;
    });
  }

  /// Opens a file, or shows it when it is open.
  Future<void> open(String path, {int? at, bool whole = true}) async {
    emit('action', {'id': fileId(path)});
    sureDelete = false;
    await _try(() async {
      if (!docs.containsKey(path)) {
        final t = await source.read(path);
        docs.putIfAbsent(path, () {
          final d = Doc(path, t.hash, '');
          _take(d, t);
          return d;
        });
      }
      current = path;
      var up = path;
      while (up.contains('/')) {
        up = up.substring(0, up.lastIndexOf('/'));
        openFolders.add(up);
      }
      line = _wish(at, whole);
    });
  }

  /// Shows a file that is not the project's, to be read.
  void showOutside(String path, String text) {
    docs.putIfAbsent(
      path,
      () => Doc(path, '', text.replaceAll('\r\n', '\n'), outside: true),
    );
    current = path;
    line = null;
    sureDelete = false;
    changed();
  }

  Wish? _wish(int? at, bool whole) =>
      at == null ? null : (line: at, n: ++_wishes, whole: whole);

  /// Goes to a line of an open file.
  void showLine(String path, int? at) {
    if (!docs.containsKey(path)) return;
    current = path;
    line = _wish(at, false);
    changed();
  }

  void create() {
    final p = find.trim();
    if (!canCreate) return;
    emit('action', {'id': 'create'});
    docs.putIfAbsent(p, () => Doc(p, 'new', ''));
    current = p;
    line = null;
    find = '';
    changed();
  }

  void show(String path) {
    emit('action', {'id': openId(path)});
    current = path;
    line = null;
    sureDelete = false;
    changed();
  }

  void type(String text) {
    final d = doc;
    if (d == null || d.outside || d.text == text) return;
    d.text = text;
    d.at++;
    sureDelete = false;
    changed();
  }

  Future<void> save() async {
    final d = doc;
    if (d == null || !d.dirty || d.moved) return;
    emit('action', {'id': 'save', 'path': d.path});
    await _save(d);
  }

  /// Saves over what somebody else did to the file.
  Future<void> overwrite() async {
    final d = doc;
    if (d == null || !d.moved) return;
    emit('action', {'id': 'overwrite', 'path': d.path});
    var now = 'new';
    try {
      now = (await source.read(d.path)).hash;
    } on ScError {
      // It is gone; it is made again.
    }
    await _save(d, over: now);
  }

  /// Saves what is typed when its turn comes: two at once would take each
  /// other for someone else.
  Future<void> _save(Doc d, {String? over}) {
    d.writes++;
    return d.writing = d.writing
        .then((_) => _write(d, over))
        .whenComplete(() => d.writes--);
  }

  Future<void> _write(Doc d, String? over) => _try(() async {
    if (over == null && (!d.dirty || d.moved)) return;
    final text = d.text;
    final seen = over ?? d.hash;
    d.at++;
    try {
      d.hash = await source.write(
        d.path,
        d.windows ? text.replaceAll(RegExp(r'\r?\n'), '\r\n') : text,
        seen,
      );
    } on ScError catch (e) {
      if (e.message.contains('changed by someone else')) d.moved = true;
      rethrow;
    }
    d
      ..saved = text
      ..at += 1
      ..moved = false;
    language.saved(d.path);
    if (!files.any((f) => f.path == d.path)) {
      _made++;
      files = await source.files();
    }
    edited = {
      for (final c in (await changesOf.status()).changes) c.path: c.change,
    };
  });

  /// Back to what is on disk.
  Future<void> revert() async {
    final d = doc;
    if (d == null || !(d.dirty || d.moved)) return;
    emit('action', {'id': 'revert', 'path': d.path});
    if (d.hash == 'new') {
      _drop(d.path);
      changed();
      return;
    }
    final text = d.text;
    await _try(() async {
      final now = await source.read(d.path);
      if (d.text == text) {
        _take(d, now);
        return;
      }
      // Typed since it was pressed: that stays, on top of what is there now.
      final since = d.text;
      _take(d, now);
      d.text = since;
    });
  }

  /// Closes the file on screen. Not while something typed is unsaved.
  void close() {
    final d = doc;
    if (d == null || d.dirty) return;
    emit('action', {'id': 'close', 'path': d.path});
    _drop(d.path);
    changed();
  }

  void _drop(String path) {
    docs.remove(path);
    if (current == path) current = docs.keys.lastOrNull;
    line = null;
    sureDelete = false;
  }

  Future<void> delete() async {
    final d = doc;
    if (d == null || d.hash == 'new' || d.outside) return;
    emit('action', {'id': 'delete', 'path': d.path, 'sure': sureDelete});
    if (!sureDelete) {
      sureDelete = true;
      changed();
      return;
    }
    await _try(() async {
      await source.delete(d.path);
      _drop(d.path);
      _made++;
      files = await source.files();
    });
  }

  // ---- commands ----

  void setCommand(String text) {
    if (text == command) return;
    command = text;
    changed();
  }

  /// `setup`, `build`, `test` or another task of the project. Saves first
  /// what is open: people expect to test what they see.
  Future<void> runTask(String name) async {
    emit('action', {'id': taskId(name)});
    error = null;
    if (await saveAll()) await _start(() => source.startTask(name));
  }

  Future<void> runCommand() async {
    final c = command.trim();
    if (c.isEmpty) return;
    // The log says that a command ran, not which: it may hold a secret.
    emit('action', {'id': 'run'});
    error = null;
    if (await saveAll()) await _start(() => source.startCommand(c));
  }

  bool get canDebug => command.trim().isNotEmpty && !debug.on;

  /// The same command, under a debugger.
  Future<void> debugCommand() async {
    if (canDebug) await debug.start(command);
  }

  /// False when something could not be saved; [error] says what. Running
  /// then would judge other files than those on screen.
  Future<bool> saveAll({String again = 'run it again'}) async {
    for (final d in docs.values.toList()) {
      if (!d.dirty) continue;
      if (!d.moved) await _save(d);
      if (d.moved) {
        error ??=
            '${d.path} was changed by someone else. Choose which '
            'version to keep, then $again.';
      }
      if (error != null) {
        changed();
        return false;
      }
    }
    return true;
  }

  Future<void> _start(Future<Job> Function() start) => _try(() async {
    final j = await start();
    jobs = [j, ...jobs.take(11)];
    unawaited(_follow(j));
  });

  Future<void> stop() async {
    final j = job;
    if (j == null || !j.running) return;
    emit('action', {'id': 'stop'});
    await _try(() => source.stopJob(j.id));
  }

  /// Shows an earlier command, or one that an agent runs.
  Future<void> showJob(Job j) async {
    emit('action', {'id': jobId(j.id)});
    await _follow(j);
  }

  /// Shows what [j] prints until it ends or another is shown.
  Future<void> _follow(Job j) async {
    final me = ++_follower;
    debug.hide();
    job = j;
    output = '';
    _next = 0;
    changed();
    while (!_gone && me == _follower) {
      final Output o;
      try {
        o = await source.output(j.id, _next);
      } on ScError catch (e) {
        if (me == _follower) failed(e, Went.doing);
        break;
      }
      if (_gone || me != _follower) return;
      job = o.job;
      _next = o.next;
      output += o.text;
      if (output.length > outputMax) {
        final cut = output.indexOf('\n', output.length - outputMax);
        output = output.substring(cut < 0 ? 0 : cut + 1);
      }
      jobs = [for (final x in jobs) x.id == j.id ? o.job : x];
      changed();
      if (o.text.isEmpty) {
        if (!o.job.running) {
          emit('state', {'job': j.id, 'state': o.job.state});
          break;
        }
        await _pause(const Duration(milliseconds: 250));
      }
    }
    changed();
  }

  static final _place = RegExp(r'([\w@+.-]+(?:[/\\][\w@+.-]+)*\.\w+):(\d+)');

  /// Files of the project that the output names with a line, first ones
  /// first: where to look when a build fails.
  List<Place> get places {
    // Asked for at each key that is typed.
    if (_places case (final o, final f, final v)
        when identical(o, output) && identical(f, files)) {
      return v;
    }
    final v = _findPlaces();
    _places = (output, files, v);
    return v;
  }

  (String, List<ProjectFile>, List<Place>)? _places;

  List<Place> _findPlaces() {
    final known = {for (final f in files) f.path};
    final seen = <String>{};
    final out = <Place>[];
    for (final m in _place.allMatches(output)) {
      final p = m[1]!.replaceAll('\\', '/');
      final path = known.contains(p)
          ? p
          : known.where((k) => p.endsWith('/$k')).firstOrNull;
      if (path == null) continue;
      final x = Place(path, int.parse(m[2]!));
      if (seen.add(x.id)) out.add(x);
      if (out.length == 8) break;
    }
    return out;
  }

  // ---- what every screen has ----

  Future<void> _try(Future<void> Function() what) async {
    try {
      await what();
      error = null;
    } on ScError catch (e) {
      failed(e, Went.doing);
    }
    changed();
  }

  /// The buttons over the output.
  List<String> get buttons => [
    if (hasSetup) 'setup',
    for (final t in const ['build', 'test'])
      if (tasks.containsKey(t)) t,
    for (final t in tasks.keys)
      if (t != 'build' && t != 'test') t,
  ];

  @override
  List<Control> controls() {
    final d = doc;
    return [
      ...frameControls(),
      const Control('find', 'textfield', 'Find files or text'),
      if (find.trim().isNotEmpty) ...[
        const Control('search', 'button', 'Search in files'),
        const Control('clear-find', 'button', 'Clear'),
      ],
      if (canCreate) Control('create', 'button', 'New file ${find.trim()}'),
      if (hits case final h?)
        for (final x in h) Control(hitId(x), 'row', '${x.path}, line ${x.line}')
      else
        for (final r in rows)
          Control(
            r.folder ? folderId(r.path) : fileId(r.path),
            'row',
            r.folder ? '${r.name}, folder' : r.path,
          ),
      for (final x in docs.values)
        Control(
          openId(x.path),
          'tab',
          x.dirty ? '${x.path}, not saved' : x.path,
        ),
      if (d != null) ...[
        if (!d.outside) ...[
          Control('save', 'button', 'Save', enabled: d.dirty && !d.moved),
          Control('revert', 'button', 'Undo all', enabled: d.dirty || d.moved),
        ],
        if (d.moved) const Control('overwrite', 'button', 'Save anyway'),
        Control('close', 'button', 'Close', enabled: !d.dirty),
        if (!d.outside)
          Control(
            'delete',
            'button',
            sureDelete ? 'Press again to delete' : 'Delete',
            enabled: d.hash != 'new',
          ),
        Control('editor', 'textfield', 'Text of ${d.path}'),
        ...editors.controls(),
        ...language.controls(),
      ],
      for (final t in buttons) Control(taskId(t), 'button', t),
      const Control('command', 'textfield', 'Command'),
      Control('run', 'button', 'Run', enabled: command.trim().isNotEmpty),
      Control('debug', 'button', 'Debug', enabled: canDebug),
      if (running) const Control('stop', 'button', 'Stop'),
      const Control('debugger', 'tab', 'Debugger'),
      for (final j in jobs)
        Control(jobId(j.id), 'tab', '${j.name}, ${jobWords(j.state)}'),
      if (debug.showing)
        ...debug.controls()
      else
        for (final p in places)
          Control(p.id, 'button', '${p.path}, line ${p.line}'),
    ];
  }

  /// Paths and how things stand. Never the text of a file, and of an output
  /// only where to read it: `sc files read`, `sc jobs show`.
  @override
  Map<String, Object?> dumpState() => {
    ...common('code'),
    'files': files.length,
    'changed': edited,
    'find': find,
    'open': [
      for (final d in docs.values)
        {
          'id': openId(d.path),
          'path': d.path,
          'dirty': d.dirty,
          'moved': d.moved,
          'lines': d.lines,
        },
    ],
    'current': current,
    'line': line?.line,
    'editor': editors.dump(),
    'language': language.dump(),
    'debug': debug.dump(),
    'jobs': [
      for (final j in jobs)
        {
          'id': jobId(j.id),
          'job': j.id,
          'name': j.name,
          'state': j.state,
          'exit': j.exit,
          'agent': j.agent,
        },
    ],
    'job': job?.id,
    'job_state': job?.state,
    'job_why': job?.why,
    'job_missing': job?.missing,
    'output_length': output.length,
    'places': [
      for (final p in places) {'id': p.id, 'path': p.path, 'line': p.line},
    ],
  };
}

String jobWords(String state) => switch (state) {
  'running' => 'running',
  'passed' => 'passed',
  'failed' => 'failed',
  'timed-out' => 'out of time',
  'stopped' => 'stopped',
  _ => state,
};
