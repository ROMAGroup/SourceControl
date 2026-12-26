// A program that stops where someone wants it to: where that is, what its
// variables hold, and what was said about it. Apart from widgets. The
// debuggers are `sc`'s: see `sc debug serve` in docs/debug.md.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'code_model.dart';
import 'editing.dart';
import 'language_source.dart';
import 'model.dart';
import 'sc_source.dart';

/// A line to stop at.
class Stopper {
  Stopper(this.line, [this.when = '']);

  /// Counted from 1.
  int line;

  /// Only when this holds, in the program's language. Empty: always.
  String when;

  /// Whether the debugger knows a place for it; null: nobody asked it.
  bool? ok;
  String? why;
}

/// Where the program is, one call in another.
class Call {
  const Call(
    this.id,
    this.name,
    this.path,
    this.line, {
    required this.outside,
    required this.file,
  });
  factory Call.fromJson(Json j) => Call(
    j['id']! as int,
    j['name'] as String? ?? '',
    j['path'] as String?,
    j['line'] as int?,
    outside: j['outside'] == true,
    file: j['file'] as String? ?? '',
  );
  final int id;
  final String name, file;

  /// Null: there is no file to show.
  final String? path;
  final int? line;
  final bool outside;

  String get at => line == null ? path ?? file : '${path ?? file}:$line';
}

/// Something that has a value, or several things together.
class Held {
  Held(this.name, this.value, this.type, this.ref, {this.scope = false});
  factory Held.fromJson(Json j) => Held(
    j['name'] as String? ?? '',
    j['value'] as String? ?? '',
    j['type'] as String? ?? '',
    j['ref'] as int? ?? 0,
  );
  final String name, value, type;

  /// What to ask for its parts with; 0: it has none.
  final int ref;
  final bool scope;
  bool open = false;

  /// Null until they were asked for.
  List<Held>? parts;
  bool more = false;
  String? error;
}

/// Something to be worked out at every stop.
class Watched {
  Watched(this.what);
  final String what;
  Held? held;
  String? error;
}

/// A row of the values: where it is in them, how deep, and what it is.
typedef ValueRow = (String id, int depth, Held held);

class Debugging extends ChangeNotifier {
  Debugging(this._of, this._make, {required this.emit});
  final CodeModel _of;
  final LanguageLink? Function() _make;
  final void Function(String event, Map<String, Object?> data) emit;

  LanguageLink? _link;
  int _starts = 0;
  bool _gone = false;

  /// The debugger is on the screen in place of what commands print.
  bool showing = false;

  /// Lines to stop at, by file.
  final stops = <String, List<Stopper>>{};

  /// The text that the lines of each file are of.
  final _text = <String, String>{};

  /// `building`, `starting`, `running`, `stopped` or `ended`; null: nothing
  /// was started.
  String? state;
  String? debugger;
  int? _stop;

  /// Why it stands still or ended, and what was said of that.
  String reason = '', text = '';
  int? code;

  List<(int id, String name)> threads = const [];
  int? thread;
  List<Call> frames = const [];
  bool moreFrames = false;

  /// Which of [frames] is looked at.
  int frame = 0;
  List<Held> scopes = const [];
  final watched = <Watched>[];

  /// What is being written, to be watched.
  String watch = '';

  /// What it could start, as `sc debug list` has it.
  List<String> offers = const [];

  /// What went wrong with the last thing that was asked.
  String? said;

  /// What the program printed, and before it its build.
  String output = '';

  bool get on => state != null && state != 'ended';
  bool get stopped => state == 'stopped';

  @override
  void dispose() {
    _gone = true;
    _link?.close();
    super.dispose();
  }

  void _changed() {
    if (!_gone) notifyListeners();
  }

  void _did(String id) => emit('action', {'id': id});

  // ---- lines to stop at ----

  static String stopId(String path, int line) => 'stop:$path:$line';
  static String dropId(String path, int line) => 'drop-stop:$path:$line';

  /// All of them, file by file.
  List<(String path, Stopper stop)> get all => [
    for (final p in stops.keys.toList()..sort())
      for (final s in stops[p]!) (p, s),
  ];

  /// All of them and what they stop for, to be kept until the app opens
  /// again. Empty when there is none.
  String get kept => stops.isEmpty
      ? ''
      : jsonEncode({
          for (final MapEntry(key: p, value: v) in stops.entries)
            p: [
              for (final s in v) {'line': s.line, 'if': s.when},
            ],
        });

  /// Those that were [kept]. Nothing starts, and no debugger hears of them.
  void takeBack(String kept) {
    if (kept.isEmpty) return;
    try {
      final all = {
        for (final MapEntry(key: p, value: v)
            in (jsonDecode(kept) as Map<String, Object?>).entries)
          p: [
            for (final s in (v! as List).cast<Map<String, Object?>>())
              Stopper(s['line']! as int, s['if']! as String),
          ],
      };
      stops.addAll(all);
    } on Object {
      // Damaged: they are set again in a moment.
    }
    _changed();
  }

  /// The line with the cursor, in a file where it could stop.
  (String path, int line)? get here {
    final b = _of.editors.buffer;
    if (b == null || b.locked) return null;
    return (b.path, b.lineAt(b.main.at) + 1);
  }

  Stopper? stopAt(String path, int line) =>
      stops[path]?.where((s) => s.line == line).firstOrNull;

  Stopper? get stopHere => switch (here) {
    (final p, final l) => stopAt(p, l),
    null => null,
  };

  static String hereWords(int line, Stopper? s) =>
      s == null ? 'Stop at line $line' : 'Do not stop at line $line';

  /// Lines go along with what is written above them.
  void follow() {
    for (final p in stops.keys.toList()) {
      final now = _of.docs[p]?.text;
      if (now == null) continue;
      final was = _text[p] ??= now;
      final e = Edit.between(was, now);
      _text[p] = now;
      if (e == null) continue;
      final kept = <Stopper>[];
      final move = lineAfter(was, e);
      for (final s in stops[p]!) {
        final n = move(s.line);
        if (n == null || kept.any((k) => k.line == n)) continue;
        s.line = n;
        kept.add(s);
      }
      kept.isEmpty ? stops.remove(p) : stops[p] = kept;
    }
  }

  /// Where a line of [was] is after [e]; null: it is gone. Counted, not
  /// taken apart into lines, because it is asked at every key.
  static int? Function(int line) lineAfter(String was, Edit e) {
    // The first and the last line that it touches.
    final first = _count(was, 0, e.from) + 1;
    final last = first + _count(e.removed, 0, e.removed.length);
    final by = _count(e.added, 0, e.added.length) - (last - first);
    // Its end stays with a line when something is put in front of it.
    // Without its end it is there still while a part of it is.
    final atEnd = e.from == was.length || was.startsWith('\n', e.from);
    final cut = e.from > 0 && !was.startsWith('\n', e.from - 1);
    return (line) => line < first
        ? line
        : line > last || line == last && !(atEnd && e.removed.isEmpty)
        ? line + by
        : line == first && (atEnd || cut)
        ? line
        : null;
  }

  static int _count(String s, int from, int to) {
    var n = 0;
    for (
      var i = s.indexOf('\n', from);
      i >= 0 && i < to;
      i = s.indexOf('\n', i + 1)
    ) {
      n++;
    }
    return n;
  }

  /// F9, or a press on the number of a line.
  void toggle([(String, int)? at]) {
    final to = at ?? here;
    if (to == null) return;
    final (path, line) = to;
    _did('stop-here');
    final all = stops[path] ??= [];
    if (stopAt(path, line) case final s?) {
      all.remove(s);
    } else {
      all
        ..add(Stopper(line))
        ..sort((a, b) => a.line - b.line);
      _text[path] = _of.docs[path]?.text ?? '';
    }
    if (all.isEmpty) stops.remove(path);
    unawaited(_tell(path));
    _changed();
  }

  void drop(String path, int line) {
    if (stopAt(path, line) == null) return;
    _did(dropId(path, line));
    stops[path]!.removeWhere((s) => s.line == line);
    if (stops[path]!.isEmpty) stops.remove(path);
    unawaited(_tell(path));
    _changed();
  }

  /// Stops there only when [text] holds.
  void when(String text) {
    final s = stopHere;
    if (s == null || s.when == text) return;
    s.when = text;
    _changed();
  }

  /// It is written: the program that runs hears of it.
  void whenDone() {
    if (here case (final path, _)) unawaited(_tell(path));
  }

  Future<void> _tell(String path) async {
    if (!on) return;
    await _ask('breakpoints', _lines(path));
  }

  Json _lines(String path) => {
    'path': path,
    'lines': [
      for (final s in stops[path] ?? const <Stopper>[])
        {'line': s.line, if (s.when.trim().isNotEmpty) 'if': s.when.trim()},
    ],
  };

  // ---- starting and going on ----

  /// Shows it, and looks what it could start. Starts nothing.
  Future<void> show() async {
    _did('debugger');
    showing = true;
    _changed();
    final a = await _ask('list');
    offers = [
      for (final c in a?['commands'] as List<Object?>? ?? const [])
        c! as String,
    ];
    _changed();
  }

  void hide() {
    if (!showing) return;
    showing = false;
    _changed();
  }

  /// Starts [command]: only ever because someone pressed for it.
  Future<void> start(String command) async {
    final c = command.trim();
    if (c.isEmpty || on) return;
    // Not which: it may hold a secret.
    _did('debug');
    showing = true;
    said = null;
    _changed();
    if (!await _of.saveAll(again: 'start it again')) return;
    output = '';
    _clear();
    state = 'starting';
    reason = text = '';
    code = null;
    for (final s in all) {
      s.$2
        ..ok = null
        ..why = null;
    }
    _changed();
    for (final p in {...stops.keys, ..._told}) {
      if (await _ask('breakpoints', _lines(p)) == null) {
        state = null;
        return _changed();
      }
    }
    _told
      ..clear()
      ..addAll(stops.keys);
    if (await _ask('start', {'command': c}) == null) {
      if (state == 'starting') state = null;
      _changed();
    }
  }

  /// Files whose lines the last program heard of.
  final _told = <String>{};

  /// `go`, `over`, `into`, `out` or `pause`.
  Future<void> move(String how) async {
    if (how == 'pause' ? state != 'running' : !stopped) return;
    _did('debug-$how');
    said = null;
    final q = how == 'pause' ? const <String, Object?>{} : _at();
    // Until it says so itself, which may be a while: nothing on the screen
    // is asked about any more.
    await _ask(how, q);
  }

  Json _at() => {'stop': _stop, 'thread': thread};

  Future<void> stop() async {
    if (!on) return;
    _did('debug-stop');
    await _ask('stop');
  }

  void _clear() {
    _stop = null;
    frames = const [];
    moreFrames = false;
    frame = 0;
    threads = const [];
    thread = null;
    scopes = const [];
    for (final w in watched) {
      w
        ..held = null
        ..error = null;
    }
  }

  // ---- where it stands ----

  /// The line that is next, in the file on the screen.
  int? lineIn(String path) {
    final f = _frame;
    return f != null && f.path == path ? f.line : null;
  }

  Call? get _frame => frame < frames.length ? frames[frame] : null;

  /// What the line is of [lineIn] of: where the program itself is.
  bool get atTop => frame == 0;

  Future<void> look(int i) async {
    if (!stopped || i >= frames.length) return;
    _did('frame:$i');
    frame = i;
    await _look();
  }

  Future<void> choose(int id) async {
    if (!stopped) return;
    _did('thread:$id');
    final n = _stop;
    final a = await _ask('stack', {'stop': n, 'thread': id});
    if (a == null || n != _stop) return;
    thread = id;
    _frames(a);
    frame = 0;
    await _look();
  }

  void _frames(Json j) {
    frames = [
      for (final f in j['frames'] as List<Object?>? ?? const [])
        Call.fromJson(f! as Json),
    ];
    moreFrames = j['more'] == true;
  }

  /// Shows the file of the frame, and what its variables hold.
  Future<void> _look() async {
    scopes = const [];
    _changed();
    final f = _frame, n = _stop;
    if (f == null) return;
    await Future.wait([_open(f, n), _values(f, n)]);
    _changed();
  }

  Future<void> _open(Call f, int? n) async {
    final path = f.path;
    if (path == null) return;
    if (f.outside) {
      if (!_of.docs.containsKey(path)) {
        final a = await _ask('read', {'path': path}, false);
        if (a == null || n != _stop) return;
        _of.showOutside(path, a['text']! as String);
      }
      _of.showLine(path, f.line);
    } else {
      await _of.open(path, at: f.line, whole: false);
    }
  }

  Future<void> _values(Call f, int? n) async {
    bool late() => n != _stop || _frame != f;
    final q = {'stop': n, 'frame': f.id};
    final a = await _ask('scopes', q, false);
    if (a == null || late()) return;
    final all = [
      for (final s in a['scopes'] as List<Object?>? ?? const [])
        Held(
          (s! as Json)['name'] as String? ?? '',
          '',
          (s as Json)['slow'] == true ? 'slow' : '',
          s['ref'] as int? ?? 0,
          scope: true,
        ),
    ];
    scopes = all;
    _changed();
    if (all.isNotEmpty && all.first.type != 'slow') await _parts(all.first);
    for (final w in watched) {
      if (late()) return;
      await _work(w, q);
    }
  }

  Future<void> _work(Watched w, Json at) async {
    try {
      final a = await _send('evaluate', {...at, 'text': w.what});
      if (at['stop'] != _stop) return;
      w
        ..held = Held.fromJson({...a, 'name': w.what})
        ..error = null;
    } on ScError catch (e) {
      if (at['stop'] != _stop) return;
      w
        ..held = null
        ..error = e.message;
    }
    _changed();
  }

  Future<void> _parts(Held h) async {
    h.open = true;
    final n = _stop;
    final from = h.parts?.length ?? 0;
    try {
      final a = await _send('variables', {
        'stop': n,
        'ref': h.ref,
        if (from > 0) 'from': from,
      });
      if (n != _stop) return;
      h
        ..error = null
        ..parts = [
          ...?h.parts,
          for (final v in a['variables'] as List<Object?>? ?? const [])
            Held.fromJson(v! as Json),
        ]
        ..more = a['more'] == true;
    } on ScError catch (e) {
      if (n != _stop) return;
      h.error = e.message;
    }
    _changed();
  }

  /// Most rows of values that are there at once.
  static const _most = 2000;

  /// The values as they are open, row by row. A row for more of a list has
  /// an id that ends in `+`.
  List<ValueRow> get values {
    final out = <ValueRow>[];
    void add(String id, int depth, Held h) {
      if (out.length >= _most) return;
      out.add((id, depth, h));
      if (!h.open) return;
      for (final (i, p) in (h.parts ?? const <Held>[]).indexed) {
        add('$id.$i', depth + 1, p);
      }
      if (h.more && out.length < _most) out.add(('$id.+', depth + 1, h));
    }

    for (final (i, w) in watched.indexed) {
      add('w$i', 0, w.held ?? (Held(w.what, '', '', 0)..error = w.error));
    }
    for (final (i, s) in scopes.indexed) {
      add('$i', 0, s);
    }
    return out;
  }

  static String valueId(String id) => 'value:$id';

  /// Opens a value, or closes it. One without parts shows all of its text.
  Future<void> press(String id) async {
    final row = values.where((v) => v.$1 == id).firstOrNull;
    if (row == null) return;
    _did(valueId(id));
    final h = row.$3;
    if (id.endsWith('+')) return _parts(h);
    if (h.open || h.ref == 0 || h.parts != null) {
      h.open = !h.open;
      return _changed();
    }
    await _parts(h);
  }

  void setWatch(String text) {
    if (text == watch) return;
    watch = text;
    _changed();
  }

  Future<void> addWatch() async {
    final what = watch.trim();
    if (what.isEmpty || watched.length == 50) return;
    _did('add-watch');
    watch = '';
    final w = Watched(what);
    watched.add(w);
    _changed();
    if (stopped && _frame != null) {
      await _work(w, {'stop': _stop, 'frame': _frame!.id});
    }
  }

  void dropWatch(int i) {
    if (i >= watched.length) return;
    _did('drop-watch:$i');
    watched.removeAt(i);
    _changed();
  }

  // ---- to and from sc ----

  void _begin() {
    final l = _make();
    if (l == null) return;
    _link = l;
    final me = ++_starts;
    l.events.listen((e) {
      if (!_gone && me == _starts) _heard(e);
    }, onError: (Object _) {});
  }

  Future<Json> _send(String what, [Json about = const {}]) {
    if (_link == null) _begin();
    final l = _link;
    if (l == null) {
      throw const ScError('debug', 1, 'There is no debugger here.');
    }
    return l.ask(what, about);
  }

  Future<Json?> _ask(
    String what, [
    Json about = const {},
    bool aloud = true,
  ]) async {
    try {
      return await _send(what, about);
    } on ScError catch (e) {
      if (aloud && !_gone) {
        said = e.message;
        _changed();
      }
      return null;
    }
  }

  void _heard(Json e) {
    switch (e['event']) {
      case 'state':
        _stands(e);
      case 'output' when e['kind'] != 'debugger':
        output += e['text'] as String? ?? '';
        if (output.length > outputMax) {
          final cut = output.indexOf('\n', output.length - outputMax);
          output = output.substring(cut < 0 ? 0 : cut + 1);
        }
        _changed();
      case 'breakpoints':
        final all = stops[e['path']] ?? const <Stopper>[];
        for (final (i, l)
            in (e['lines'] as List<Object?>? ?? const []).indexed) {
          if (i >= all.length) break;
          all[i]
            ..ok = (l! as Json)['ok'] == true
            ..why = (l as Json)['why'] as String?;
        }
        _changed();
      case 'gone':
        _link = null;
        _starts++;
        if (on) {
          _clear();
          state = 'ended';
          text = e['why'] as String? ?? '';
        }
        _changed();
    }
  }

  void _stands(Json e) {
    final was = state;
    state = e['state'] as String?;
    if (state != was) emit('state', {'debug': state});
    switch (state) {
      case 'starting':
        debugger = e['debugger'] as String?;
      case 'running' || 'building':
        _clear();
        reason = text = '';
      case 'stopped':
        _clear();
        _stop = e['stop'] as int?;
        reason = e['reason'] as String? ?? '';
        text = e['text'] as String? ?? '';
        thread = e['thread'] as int?;
        threads = [
          for (final t in e['threads'] as List<Object?>? ?? const [])
            ((t! as Json)['id']! as int, (t as Json)['name'] as String? ?? ''),
        ];
        _frames(e);
        frame = e['frame'] as int? ?? 0;
        showing = true;
        unawaited(_look());
      case 'ended':
        _clear();
        code = e['code'] as int?;
        text = e['why'] as String? ?? '';
        reason = e['stopped'] == true ? 'stop' : '';
        for (final (_, s) in all) {
          s
            ..ok = null
            ..why = null;
        }
    }
    _changed();
  }

  /// How it stands, in words.
  String get words {
    final f = frames.firstOrNull;
    final at = f == null ? '' : ' at ${f.at}';
    return switch (state) {
      null => '',
      'building' => 'Building it first.',
      'starting' => 'Starting.',
      'running' => 'Running.',
      'stopped' => switch (reason) {
        'breakpoint' => 'Stopped$at.',
        'step' => 'Stopped$at, one step on.',
        'pause' => 'Paused$at.',
        'entry' => 'Stopped at the beginning.',
        'panic' => 'It panicked: stopped before it ends.',
        'exception' => 'Stopped at an error$at.',
        _ => 'Stopped$at.',
      },
      _ when text.isNotEmpty => 'It did not work.',
      _ when reason == 'stop' => 'Ended.',
      _ => code == null || code == 0 ? 'It ended.' : 'It ended with $code.',
    };
  }

  // ---- for agents ----

  List<Control> controls() {
    final h = here, s = stopHere;
    return [
      if (h != null) Control('stop-here', 'toggle', hereWords(h.$2, s)),
      if (s != null) const Control('stop-if', 'textfield', 'Only when'),
      if (!on)
        for (final (i, _) in offers.indexed)
          Control('debug-this:$i', 'button', 'Debug offer ${i + 1}'),
      if (state == 'running') const Control('debug-pause', 'button', 'Pause'),
      if (stopped) ...const [
        Control('debug-go', 'button', 'Go on'),
        Control('debug-over', 'button', 'Step over'),
        Control('debug-into', 'button', 'Step into'),
        Control('debug-out', 'button', 'Step out'),
      ],
      if (on) const Control('debug-stop', 'button', 'End it'),
      if (threads.length > 1)
        for (final (id, _) in threads)
          Control('thread:$id', 'tab', 'Thread $id'),
      for (final (i, f) in frames.indexed)
        Control('frame:$i', 'row', 'Call $i, ${f.at}'),
      for (final (p, s) in all) ...[
        Control(stopId(p, s.line), 'row', '$p, line ${s.line}'),
        Control(dropId(p, s.line), 'button', 'Drop $p, line ${s.line}'),
      ],
      const Control('watch', 'textfield', 'Watch'),
      Control('add-watch', 'button', 'Add', enabled: watch.trim().isNotEmpty),
      for (final (i, _) in watched.indexed)
        Control('drop-watch:$i', 'button', 'Drop watch ${i + 1}'),
      for (final (id, _, _) in values) Control(valueId(id), 'row', 'Value $id'),
    ];
  }

  /// How it stands and where. No names, no values, no output and no
  /// expression: those are on the screen only, as the labels of the controls.
  Map<String, Object?> dump() => {
    'showing': showing,
    'state': state,
    'debugger': debugger,
    'reason': reason,
    'code': code,
    'failed': text.isNotEmpty && state == 'ended',
    'refused': said != null,
    'offers': offers.length,
    'thread': thread,
    'frame': stopped ? frame : null,
    'frames': [
      for (final (i, f) in frames.indexed)
        {
          'id': 'frame:$i',
          'path': f.path,
          'line': f.line,
          'outside': f.outside,
        },
    ],
    'stops': [
      for (final (p, s) in all)
        {
          'id': stopId(p, s.line),
          'path': p,
          'line': s.line,
          'if': s.when.trim().isNotEmpty,
          'ok': s.ok,
        },
    ],
    'watched': watched.length,
    'values': values.length,
    'output_length': output.length,
  };
}
