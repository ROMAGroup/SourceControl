// What language servers say of the open files, and what a person asks them:
// apart from widgets. The servers are `sc`'s: see language_source.dart.
import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';

import 'code_model.dart';
import 'editing.dart';
import 'language_source.dart';
import 'model.dart';
import 'sc_source.dart';

/// A line and a column, counted from 1.
typedef Spot = (int line, int column);

Spot _spot(Object? j) => switch (j) {
  [final int a, final int b] => (a, b),
  _ => (1, 1),
};

/// Something wrong in a file, or worth a look.
class Problem {
  const Problem(
    this.path,
    this.from,
    this.to,
    this.kind,
    this.text, [
    this.source = '',
  ]);
  factory Problem.fromJson(String path, Json j) {
    String s(String k) => j[k] as String? ?? '';
    return Problem(
      path,
      _spot(j['from']),
      _spot(j['to']),
      s('kind'),
      s('text'),
      '${s('source')} ${s('code')}'.trim(),
    );
  }
  final String path;
  final Spot from, to;

  /// `error`, `warning`, `note` or `hint`.
  final String kind;
  final String text, source;

  /// The same at another place.
  Problem at(Spot from, Spot to) => Problem(path, from, to, kind, text, source);
}

/// Where a problem is in the text now.
class Mark {
  const Mark(this.from, this.to, this.problem);
  final int from, to;
  final Problem problem;
}

/// How it stands with a server.
class ServerState {
  const ServerState(this.state, this.why, this.triggers);

  /// `starting`, `working`, `ready`, `asleep`, `off` or `ended`.
  final String state;
  final String? why;
  final Set<String> triggers;
}

/// Something that could be written at the cursor.
class Choice {
  Choice.fromJson(Json j)
    : item = j['item']! as int,
      label = j['label']! as String,
      detail = j['detail'] as String? ?? '',
      kind = j['kind'] as String? ?? '',
      text = j['text']! as String,
      from = j['from']! as int,
      after = j['after'] as int? ?? 0;
  final int item, from, after;
  final String label, detail, kind, text;
}

/// What is shown at a place in the text.
sealed class Popup {
  Popup(this.buffer, this.at) : given = buffer.given, version = buffer.version;

  /// The text it is about, and which one of it.
  final Buffer buffer;
  final int given;
  int version;

  /// The letter it is about.
  final int at;
}

/// What could be written, the best first.
class Choices extends Popup {
  Choices(
    super.buffer,
    super.at, {
    required this.server,
    required this.all,
    required this.shown,
    required this.whole,
    required this.line,
  });
  final String server;
  final List<Choice> all;
  List<Choice> shown;
  int on = 0;

  /// There are no more than these.
  final bool whole;

  /// The line it was asked in, counted from 0.
  final int line;
}

/// What is known about a name, and what is wrong there.
class About extends Popup {
  About(super.buffer, super.at, this.parts, this.problems);

  /// Text, and whether it is code.
  final List<(String, bool)> parts;
  final List<Problem> problems;
}

/// A place where something is defined.
class Target {
  const Target(this.path, this.from, this.to, {required this.outside});
  Target.fromJson(Json j)
    : path = j['path']! as String,
      from = _spot(j['from']),
      to = _spot(j['to']),
      outside = j['outside'] == true;
  final String path;
  final Spot from, to;

  /// It is not in the project.
  final bool outside;
}

/// Several of them.
class Targets extends Popup {
  Targets(super.buffer, super.at, this.all);
  final List<Target> all;
  int on = 0;
}

bool _part(int c) =>
    c >= 0x30 && c <= 0x39 ||
    c >= 0x41 && c <= 0x5A ||
    c >= 0x61 && c <= 0x7A ||
    c == 0x5F ||
    c >= 0x80;

/// How well [name] fits what is typed: lower is better, null not at all.
int? fits(String name, String word) {
  if (name.startsWith(word)) return 0;
  final n = name.toLowerCase(), w = word.toLowerCase();
  if (n.startsWith(w)) return 1;
  if (n.contains(w)) return 2;
  var at = 0;
  for (final c in w.codeUnits) {
    at = n.indexOf(String.fromCharCode(c), at) + 1;
    if (at == 0) return null;
  }
  return 3;
}

class Languages extends ChangeNotifier {
  Languages(this._of, this._make, {required this.emit});
  final CodeModel _of;
  final LanguageLink? Function() _make;
  final void Function(String event, Map<String, Object?> data) emit;

  LanguageLink? _link;
  int _starts = 0;
  bool _gone = false;

  /// Why there is no help at all.
  String? broken;

  /// The text of each file as it was last told, and of which its errors are.
  /// What was told lately has a number, which comes back with the errors.
  final _told = <String, String>{};
  final _lately = <int, String>{};
  int _tag = 0;
  final _based = <String, String>{};

  /// The server for each file, and why there is none.
  final _server = <String, String?>{}, _why = <String, String?>{};
  final servers = <String, ServerState>{};

  /// `sc language list`: what there is, and what to say before it starts.
  List<Json> offers = const [];
  final problems = <String, List<Problem>>{};

  /// Servers that a person does not want to hear about now.
  final _later = <String>{};

  /// The question before a server starts is on the screen, for this one.
  String? _asks;
  bool get asking => _asks != null && _asks == server;

  /// The list of problems is open.
  bool listed = false;

  /// The last word of a server, or why a question had no answer.
  String? said;
  Popup? popup;

  /// Where someone came from: the way back.
  final _backs = <(String, int)>[];
  bool get canGoBack => _backs.isNotEmpty;

  @override
  void dispose() {
    _gone = true;
    _due?.cancel();
    _link?.close();
    super.dispose();
  }

  void _changed() {
    if (!_gone) notifyListeners();
  }

  void _did(String id) => emit('action', {'id': id});

  // ---- what is told ----

  Timer? _due;

  /// The file on screen, as it was seen last.
  Buffer? _on;

  /// Tells what is open and what is written, a moment after it was.
  void follow() {
    if (_gone) return;
    // Another file, or another text of it: what was asked was about the last.
    final b = _of.editors.buffer;
    final p = popup;
    if (!identical(b, _on) ||
        p != null && (p.buffer != b || p.given != p.buffer.given)) {
      _on = b;
      close();
    }
    for (final p in _told.keys.toList()) {
      if (!_of.docs.containsKey(p)) {
        _forget(p);
        _tell('close', {'path': p});
      }
    }
    var letters = 0, some = false;
    for (final d in _of.docs.values) {
      if (!d.outside && !identical(_told[d.path], d.text)) {
        letters += d.text.length;
        some = true;
      }
    }
    if (!some || _open() == null) return;
    // A long file is told less often.
    _due?.cancel();
    _due = Timer(Duration(milliseconds: 120 + letters ~/ 2000), _flush);
  }

  void _forget(String path) {
    _told.remove(path);
    _based.remove(path);
    _marks.remove(path);
    _server.remove(path);
    _why.remove(path);
  }

  /// Tells everything now.
  Future<void> _flush() async {
    _due?.cancel();
    _due = null;
    for (final d in _of.docs.values.toList()) {
      if (d.outside || identical(_told[d.path], d.text)) continue;
      final fresh = !_told.containsKey(d.path);
      if (_told[d.path] == d.text) {
        _told[d.path] = d.text;
        continue;
      }
      // Not every file has a server, and that does not change by writing. One
      // that is too long has none until it is shorter.
      if (_server.containsKey(d.path) &&
          _server[d.path] == null &&
          (_why[d.path] == null || d.text.length > _most)) {
        _told[d.path] = d.text;
        continue;
      }
      _told[d.path] = d.text;
      final a = await _ask(fresh ? 'open' : 'change', {
        'path': d.path,
        'text': d.text,
        'tag': _number(d.text),
      });
      if (a == null || !_told.containsKey(d.path)) continue;
      final was = _server[d.path];
      _server[d.path] = a['server'] as String?;
      _why[d.path] = a['why'] as String?;
      if (was != _server[d.path] || fresh) {
        if (_server[d.path] != null && offers.isEmpty) await _look();
        _changed();
      }
    }
  }

  /// `sc` gives no help with files over 1 MB, which have at least as many
  /// bytes as letters.
  static const _most = 1 << 20;

  int _number(String text) {
    _lately[++_tag] = text;
    _lately.remove(_tag - 8);
    return _tag;
  }

  /// Files on the disk may have changed.
  void disk() {
    if (_told.isNotEmpty && _link != null) _tell('disk');
  }

  void saved(String path) {
    if (_server[path] == null) return;
    unawaited(_flush().then((_) => _ask('saved', {'path': path})));
  }

  void _tell(String what, [Json about = const {}]) =>
      unawaited(_ask(what, about));

  LanguageLink? _open() {
    if (_link != null || _gone || broken != null) return _link;
    final l = _link = _make();
    if (l == null) return null;
    _starts++;
    l.events.listen(_heard);
    return l;
  }

  /// Null when it has no answer; [said] may say why.
  Future<Json?> _ask(
    String what, [
    Json about = const {},
    bool aloud = false,
  ]) async {
    try {
      return await _open()?.ask(what, about);
    } on ScError catch (e) {
      if (aloud && !_gone) {
        said = e.message;
        _changed();
      }
      return null;
    }
  }

  Future<void> _look() async {
    final a = await _ask('list');
    offers = [
      for (final s in a?['servers'] as List<Object?>? ?? const []) s! as Json,
    ];
  }

  void _heard(Json v) {
    if (_gone) return;
    switch (v['event']) {
      case 'server':
        servers[v['server']! as String] = ServerState(
          v['state']! as String,
          v['why'] as String?,
          {for (final t in v['triggers'] as List<Object?>? ?? const []) '$t'},
        );
        if (popup is Choices && !helps) close();
      case 'errors':
        final p = v['path']! as String;
        final all = [
          for (final e in v['errors']! as List<Object?>)
            Problem.fromJson(p, e! as Json),
        ];
        all.isEmpty ? problems.remove(p) : problems[p] = all;
        _marks.remove(p);
        final told = _lately[v['tag']] ?? _told[p];
        if (told != null) _based[p] = told;
      case 'said':
        said = v['text'] as String?;
      case 'gone':
        _link = null;
        servers.clear();
        problems.clear();
        _marks.clear();
        close();
        for (final p in _told.keys.toList()) {
          _forget(p);
        }
        // Once more by itself; then only when a person asks.
        if (_starts >= 2) broken = v['why'] as String?;
        if (broken == null) follow();
    }
    _changed();
  }

  // ---- how it stands ----

  String? get _path => _of.doc?.path;

  /// The server for the file on screen.
  String? get server => _server[_path];
  ServerState? get state => servers[server];
  Json? get offer {
    for (final o in offers) {
      if (o['name'] == server) return o;
    }
    return null;
  }

  bool get helps =>
      const {'starting', 'working', 'ready', 'asleep'}.contains(state?.state);

  /// It is there and not on, or not there, and nobody said "not now".
  bool get offered =>
      server != null && state?.state == 'off' && !_later.contains(server);
  bool get installed => offer?['path'] != null;

  /// It ended in the sandbox, which it may not work in.
  bool get mayGoOut =>
      state?.state == 'ended' &&
      offer?['on'] == true &&
      offer?['sandbox'] == true;

  /// What a person has to know before saying yes.
  List<String> get question {
    final q = offer?[mayGoOut ? 'outside' : 'question'] as List<Object?>?;
    return [for (final l in q ?? const <Object?>[]) '$l'];
  }

  /// How it stands, in words; empty: there is nothing to say.
  String get words {
    if (broken case final w?) return w;
    if (_why[_path] case final w?) return w;
    final s = state, name = server;
    if (s == null || name == null) return '';
    return switch (s.state) {
      'starting' => '$name starts.',
      'working' =>
        s.why == null
            ? '$name reads the project.'
            : '$name reads the project: ${s.why}',
      'ended' => s.why ?? '$name stopped.',
      'off' when !offered => '',
      'off' when !installed =>
        '$name is not installed, so nothing here can say what is wrong in '
            'this file. Its makers say how to get it: ${offer?['get'] ?? ''}',
      'off' =>
        '$name can show errors, types and definitions here. It is not on for '
            'this project.',
      _ => '',
    };
  }

  // ---- a person's yes ----

  void ask() {
    _did('language-ask');
    _asks = server;
    unawaited(_look().then((_) => _changed()));
    _changed();
  }

  void later() {
    _did('language-later');
    _asks = null;
    if (server case final s? when state?.state == 'off') _later.add(s);
    if (broken != null) broken = '';
    _changed();
  }

  Future<void> turnOn() async {
    _did('language-on');
    final name = server, path = offer?['path'];
    if (name == null || path == null) return;
    final outside = mayGoOut;
    _asks = null;
    said = null;
    _changed();
    await _ask('on', {'name': name, 'seen': path, 'outside': outside}, true);
    await _look();
    _changed();
  }

  Future<void> turnOff() async {
    _did('language-off');
    if (server case final s?) {
      _later.add(s);
      await _ask('off', {'name': s}, true);
      await _look();
      _changed();
    }
  }

  void again() {
    _did('language-again');
    said = null;
    if (broken != null) {
      broken = null;
      _starts = 1;
      follow();
    } else if (server case final s?) {
      _tell('again', {'name': s});
    }
    _changed();
  }

  // ---- what is wrong ----

  /// Those in the file at [p], where they are in its text now.
  List<Problem> _in(String p) {
    final b = _of.editors.buffer;
    if (b == null || b.path != p || !_based.containsKey(p)) return problems[p]!;
    final marks = marksOf(b);
    if (_seen case (final m, final v) when identical(m, marks)) return v;
    Spot at(int i) {
      final n = b.lineAt(i);
      return (n + 1, i - b.startOf(n) + 1);
    }

    final v = [for (final m in marks) m.problem.at(at(m.from), at(m.to))];
    _seen = (marks, v);
    return v;
  }

  (List<Mark>, List<Problem>)? _seen;

  /// Of the file on screen first, then by path; the worst first.
  List<Problem> get all {
    const order = ['error', 'warning', 'note', 'hint'];
    final paths = problems.keys.toList()
      ..sort((a, b) => a == _path ? -1 : (b == _path ? 1 : a.compareTo(b)));
    return [
      for (final p in paths)
        ...[..._in(p)]..sort((a, b) {
          final k = order.indexOf(a.kind) - order.indexOf(b.kind);
          if (k != 0) return k;
          return a.from.$1 != b.from.$1
              ? a.from.$1 - b.from.$1
              : a.from.$2 - b.from.$2;
        }),
    ];
  }

  int count(String kind) => problems.keys.fold(
    0,
    (n, p) => n + _in(p).where((p) => p.kind == kind).length,
  );

  /// "2 errors, 1 warning"; empty: nothing is wrong.
  String get counted {
    String some(int n, String one) => n == 1 ? '1 $one' : '$n ${one}s';
    return [
      for (final k in const ['error', 'warning'])
        if (count(k) case final n when n > 0) some(n, k),
    ].join(', ');
  }

  /// The same for the button. Before it has read everything, a server that
  /// says nothing has not found nothing.
  String get found => counted.isNotEmpty
      ? counted
      : state?.state == 'ready'
      ? 'No errors'
      : 'No errors yet';

  void list() {
    _did('problems');
    listed = !listed;
    _changed();
  }

  /// The marks in each file, for the text they were last moved to.
  final _marks = <String, (List<Problem>, String, List<Mark>)>{};

  /// Where they are in [b], in order. What was written since they were found
  /// moves them; one whose start or end is taken out goes.
  List<Mark> marksOf(Buffer b) {
    final of = problems[b.path], base = _based[b.path];
    if (of == null || base == null) return const [];
    var (at, now) = switch (_marks[b.path]) {
      (final o, final t, final m) when identical(o, of) => (t, m),
      _ => (base, _found(of, base)),
    };
    if (Edit.between(at, b.text) case final e?) {
      now = [
        for (final m in now)
          if ((e.moves(m.from), e.moves(m.to)) case (final x?, final y?)
              when y > x || y == x && m.from == m.to)
            Mark(x, y, m.problem),
      ];
    }
    _marks[b.path] = (of, b.text, now);
    return now;
  }

  static List<Mark> _found(List<Problem> of, String base) {
    final starts = <int>[0];
    for (var i = base.indexOf('\n'); i >= 0; i = base.indexOf('\n', i + 1)) {
      starts.add(i + 1);
    }
    int endOf(int n) => n + 1 < starts.length ? starts[n + 1] - 1 : base.length;
    int at(Spot s) {
      final n = math.min(s.$1, starts.length) - 1;
      return math.min(starts[n] + s.$2 - 1, endOf(n));
    }

    final out = <Mark>[];
    for (final p in of) {
      var from = at(p.from), to = at(p.to);
      if (to <= from) {
        // Nothing to see at one place: the word there, or the letter before.
        while (to < base.length && _part(base.codeUnitAt(to))) {
          to++;
        }
        if (to == from) from = math.max(0, from - 1);
      }
      // In an empty file there is nothing to mark.
      out.add(Mark(from, math.max(from, to), p));
    }
    out.sort((x, y) => x.from != y.from ? x.from - y.from : x.to - y.to);
    return out;
  }

  /// Goes to the next one, in this file first.
  Future<void> next({bool back = false}) async {
    _did(back ? 'previous-problem' : 'next-problem');
    final b = _of.editors.buffer;
    final here = b == null ? const <Mark>[] : marksOf(b);
    final real = [
      for (final m in here)
        if (m.problem.kind == 'error' || m.problem.kind == 'warning') m,
    ];
    if (b != null && real.isNotEmpty) {
      final at = b.main.start;
      final to = back
          ? real.lastWhere((m) => m.from < at, orElse: () => real.last)
          : real.firstWhere((m) => m.from > at, orElse: () => real.first);
      _show(b, to.from, to.from);
      _about(b, to.from, const []);
      return;
    }
    final other = all.where((p) => p.kind == 'error').firstOrNull;
    if (other != null) await _toProblem(other);
  }

  /// Goes to the one at [i] of [all].
  Future<void> goTo(int i) async {
    final v = all;
    if (i >= v.length) return;
    _did('problem:$i');
    await _toProblem(v[i]);
  }

  Future<void> _toProblem(Problem p) =>
      _go(Target(p.path, p.from, p.from, outside: false));

  // ---- going there and back ----

  void _show(Buffer b, int from, int to) {
    b.place([Cursor(from, to)], far: true);
    _of.editors.write();
  }

  static int _offset(Buffer b, Spot s) {
    final n = (s.$1 - 1).clamp(0, b.lines - 1);
    return math.min(b.startOf(n) + s.$2 - 1, b.endOf(n));
  }

  Future<void> _go(Target t) async {
    final from = _path, was = _of.editors.buffer?.main.at;
    if (t.outside) {
      final a = await _ask('read', {'path': t.path}, true);
      if (a == null) return;
      _of.showOutside(a['path']! as String, a['text']! as String);
    } else if (t.path != from) {
      await _of.open(t.path);
    }
    if (_path != t.path || _gone) return;
    if (from != null && was != null) {
      _backs.add((from, was));
      if (_backs.length > 50) _backs.removeAt(0);
    }
    if (_of.editors.buffer case final b?) {
      _show(b, _offset(b, t.from), _offset(b, t.to));
    }
    _changed();
  }

  Future<void> goBack() async {
    if (_backs.isEmpty) return;
    _did('go-back');
    final (path, at) = _backs.removeLast();
    if (path != _path) {
      _of.docs.containsKey(path) ? _of.show(path) : await _of.open(path);
    }
    if (_path == path && !_gone) {
      if (_of.editors.buffer case final b?) {
        final to = b.whole(math.min(at, b.text.length));
        _show(b, to, to);
      }
    }
    _changed();
  }

  // ---- questions about a place ----

  /// Counts the questions: a late answer to an older one is for nobody.
  int _asked = 0;

  Json _where(Buffer b, int at) {
    final n = b.lineAt(at);
    return {'path': b.path, 'line': n + 1, 'column': at - b.startOf(n) + 1};
  }

  Future<Json?> _question(
    String what,
    Buffer b,
    int at, {
    bool aloud = false,
  }) async {
    if (_server[b.path] == null || b.locked) return null;
    await _flush();
    final a = await _ask(what, _where(b, at), aloud);
    // It says so when the text changed under it.
    if (a?['again'] != true) return a;
    return _ask(what, _where(b, at), aloud);
  }

  /// Nor is what was asked and not answered yet for anybody.
  void close() {
    _asked++;
    _more = false;
    if (popup == null) return;
    popup = null;
    _changed();
  }

  /// The same while the screen goes, when nobody is to be told.
  void drop() {
    _asked++;
    _more = false;
    popup = null;
  }

  void _about(Buffer b, int at, List<(String, bool)> parts) {
    final here = [
      for (final m in marksOf(b))
        if (m.from <= at && at <= m.to) m.problem,
    ];
    if (parts.isEmpty && here.isEmpty) {
      popup = null;
    } else {
      popup = About(b, b.wordAt(at).$1, parts, here);
    }
    _changed();
  }

  /// What the name at [at] is, or at the cursor.
  Future<void> about({int? at, bool pressed = true}) async {
    final b = _of.editors.buffer;
    if (b == null) return;
    if (pressed) {
      _did('about');
      _of.editors.write();
    }
    final to = at ?? b.main.at;
    final me = ++_asked;
    final a = await _question('hover', b, to, aloud: pressed);
    if (me != _asked || _gone) return;
    _about(b, to, [
      for (final p in a?['parts'] as List<Object?>? ?? const [])
        ((p! as Json)['text']! as String, (p as Json)['code'] == true),
    ]);
    if (pressed && popup == null && a != null) _nothing('about it');
  }

  void _nothing(String about) {
    said = 'Nothing is known $about.';
    _changed();
  }

  /// Goes to where the name at [at], or at the cursor, is defined.
  Future<void> definition({int? at}) async {
    final b = _of.editors.buffer;
    if (b == null) return;
    _did('definition');
    said = null;
    final to = at ?? b.main.at;
    close();
    final me = _asked;
    final a = await _question('definition', b, to, aloud: true);
    if (me != _asked || _gone || a == null) return;
    final all = [
      for (final p in a['places'] as List<Object?>? ?? const [])
        Target.fromJson(p! as Json),
    ];
    if (all.isEmpty) return _nothing('of where that is defined');
    if (all.length == 1) return _go(all.single);
    popup = Targets(b, b.wordAt(to).$1, all);
    _changed();
  }

  Future<void> goToTarget(int i) async {
    final p = popup;
    if (p is! Targets) return;
    _did('definition:$i');
    close();
    await _go(p.all[i]);
  }

  // ---- what could come ----

  /// The word in front of the cursor of [b].
  static (int, String) _word(Buffer b) {
    final at = b.main.at, from = b.startOf(b.lineAt(at));
    var a = at;
    while (a > from && _part(b.text.codeUnitAt(a - 1))) {
      a--;
    }
    return (a, b.text.substring(a, at));
  }

  bool _busy = false, _more = false;

  /// Something was written at the cursor.
  void wrote(Buffer b) {
    if (!helps || b.locked) return close();
    if (!b.main.isEmpty || b.main.at == 0) return close();
    final (from, word) = _word(b);
    if (popup case final Choices c when c.at == from) {
      if (_narrow(c, word)) {
        c.version = b.version;
        if (!c.whole) unawaited(complete(pressed: false));
        return _changed();
      }
    }
    popup = null;
    final last = b.text[b.main.at - 1];
    final starts = word.isNotEmpty && !_digit(word.codeUnitAt(0));
    if (starts || word.isEmpty && (state?.triggers.contains(last) ?? false)) {
      unawaited(complete(pressed: false));
    } else {
      _asked++;
      _more = false;
    }
    _changed();
  }

  static bool _digit(int c) => c >= 0x30 && c <= 0x39;

  /// Keeps those that fit [word]; false: there are none.
  bool _narrow(Choices c, String word) {
    final v = <(int, int, Choice)>[
      for (final (i, x) in c.all.indexed)
        if (fits(x.label, word) case final f?) (f, i, x),
    ]..sort((a, b) => a.$1 != b.$1 ? a.$1 - b.$1 : a.$2 - b.$2);
    if (v.isEmpty) return false;
    c
      ..shown = [for (final x in v) x.$3]
      ..on = 0;
    return true;
  }

  /// Shows what could be written at the cursor.
  Future<void> complete({bool pressed = true}) async {
    final b = _of.editors.buffer;
    if (b == null) return;
    if (pressed) {
      _did('complete');
      said = null;
      // Where it is to be seen.
      b.place(b.cursors, main: b.cursors.indexOf(b.main));
      _of.editors.write();
    }
    // One question at a time: the next is about what is written by then.
    if (_busy) {
      _more = true;
      return;
    }
    _busy = true;
    final me = ++_asked;
    final at = b.main.at;
    Json? a;
    try {
      a = await _question('complete', b, at, aloud: pressed);
    } finally {
      _busy = false;
    }
    if (_gone) return;
    final (from, word) = _word(b);
    final more = _more;
    _more = false;
    if (!identical(_of.editors.buffer, b)) return;
    if (me != _asked) {
      // About something from before; there is a newer word by now.
      if (more) await complete(pressed: false);
      return;
    }
    final line = b.lineAt(b.main.at);
    final wrote = b.startOf(line) + (a?['word'] as int? ?? 0) - 1;
    if (a != null && wrote == from) {
      final c = Choices(
        b,
        from,
        server: a['server']! as String,
        all: [
          for (final i in a['items'] as List<Object?>? ?? const [])
            Choice.fromJson(i! as Json),
        ],
        shown: const [],
        whole: a['all'] == true,
        line: line,
      );
      // Nothing to choose when it is all there already.
      final same = c.all.length == 1 && c.all.single.text == word;
      if (_narrow(c, word) && (pressed || !same)) {
        popup = c;
      } else {
        popup = null;
        if (pressed) said = 'Nothing is known that could come here.';
      }
    } else if (more) {
      return complete(pressed: false);
    } else {
      popup = null;
    }
    if (more && a?['all'] != true) unawaited(complete(pressed: false));
    _changed();
  }

  /// Moves in the list that is open.
  void step(int by) {
    switch (popup) {
      case final Choices c:
        c.on = _within(c.on, by, c.shown.length);
      case final Targets t:
        t.on = _within(t.on, by, t.all.length);
      default:
        return;
    }
    _changed();
  }

  static int _within(int on, int by, int of) =>
      by.abs() == 1 ? (on + by) % of : (on + by).clamp(0, of - 1);

  /// Enter or Tab: takes what is chosen in a list. False when there is
  /// none, or when it is written already.
  bool take() {
    switch (popup) {
      case final Choices c:
        final b = _of.editors.buffer;
        if (b != null && _word(b).$2 == c.shown[c.on].text) {
          close();
          return false;
        }
        unawaited(choose(c.on));
        return true;
      case final Targets t:
        unawaited(goToTarget(t.on));
        return true;
      default:
        return false;
    }
  }

  /// Writes the one at [i] of those shown.
  Future<void> choose(int i) async {
    final c = popup, b = _of.editors.buffer;
    if (c is! Choices || b == null || i >= c.shown.length) return;
    _did('completion:$i');
    final x = c.shown[i];
    close();
    final line = b.lineAt(b.main.at);
    // Of another text its places mean nothing.
    if (b != c.buffer || b.version != c.version || line != c.line) return;
    final from = b.startOf(line) + x.from - 1;
    final back = b.main.at - from;
    if (back < 0) return;
    final indent = RegExp(r'^[ \t]*').stringMatch(b.line(line))!;
    final before = Buffer(b.path, b.text);
    final what = x.text.replaceAll('\n', '\n$indent');
    b.put(what, back: back, on: x.after);
    _of.editors.write();
    final then = b.text, end = b.main.at;
    // Such as the import that it needs, with places in the text from before.
    final a = await _ask('pick', {'server': c.server, 'item': x.item});
    final also = a?['also'] as List<Object?>? ?? const [];
    if (_gone || also.isEmpty) return;
    // Someone may have written on since, or taken it back.
    final since = Edit.between(then, b.text);
    final stays = since == null ? end : since.moves(end - what.length);
    if (stays == null) return;
    if (!b.text.startsWith(what, since == null ? end - what.length : stays)) {
      return;
    }
    final all = Edit.between(before.text, b.text);
    final edits = <Edit>[];
    var last = 0;
    for (final e in also) {
      final j = e! as Json;
      final f = _offset(before, _spot(j['from']));
      final t = _offset(before, _spot(j['to']));
      final p = all?.moves(f), q = all?.moves(t);
      if (p == null || q == null || p < last || q < p) {
        edits.clear();
        break;
      }
      last = q;
      edits.add(Edit(p, b.text.substring(p, q), j['text']! as String));
    }
    if (edits.isEmpty || !identical(_of.editors.buffer, b)) {
      said =
          '${x.label} is written. What it needs elsewhere in the file, such as '
          'an import, is not: the text there changed.';
      return _changed();
    }
    b.change(edits);
  }

  // ---- for agents ----

  static const shownMost = 200;

  List<Control> controls() {
    if (_of.doc == null) return const [];
    final p = popup;
    final all = listed ? this.all : const <Problem>[];
    return [
      if (asking) ...[
        if (question.isNotEmpty)
          Control(
            'language-on',
            'button',
            mayGoOut ? 'Turn on without the sandbox' : 'Turn on',
          ),
        const Control('language-later', 'button', 'Not now'),
      ] else if (words.isNotEmpty && broken != '') ...[
        if (offered && installed || mayGoOut)
          const Control('language-ask', 'button', 'Turn on…'),
        if (state?.state == 'ended' || broken != null)
          const Control('language-again', 'button', 'Try again'),
        if (offered || broken != null)
          const Control('language-later', 'button', 'Not now'),
      ],
      if (helps) ...[
        Control('problems', 'toggle', found),
        Control(
          'next-problem',
          'button',
          'Next problem',
          enabled: counted.isNotEmpty,
        ),
        const Control('about', 'button', 'What is this'),
        const Control('definition', 'button', 'Go to definition'),
        const Control('complete', 'button', 'Complete'),
      ],
      if (canGoBack) const Control('go-back', 'button', 'Back'),
      if (helps && listed) ...[
        for (final (i, x) in all.take(shownMost).indexed)
          Control('problem:$i', 'row', _place(x)),
        const Control('language-off', 'button', 'Turn off'),
      ],
      if (p is Choices)
        for (var i = 0; i < p.shown.length; i++)
          Control('completion:$i', 'row', 'Completion ${i + 1}'),
      if (p is Targets)
        for (final (i, t) in p.all.indexed)
          Control('definition:$i', 'row', '${t.path}, line ${t.from.$1}'),
      if (p is About) const Control('about-text', 'text', 'What this is'),
    ];
  }

  static String problemWords(Problem p) =>
      '${p.kind}, ${p.path}, line ${p.from.$1}: ${p.text}';

  static String _place(Problem p) => '${p.kind}, ${p.path}, line ${p.from.$1}';

  /// How it stands and where something is wrong. Not the words of a server,
  /// which may hold some of a private file: those are on the screen only, as
  /// the labels of the controls.
  Map<String, Object?> dump() => {
    'server': server,
    'state': state?.state,
    'offered': offered,
    'installed': installed,
    'asking': asking,
    'errors': count('error'),
    'warnings': count('warning'),
    'problems': [
      for (final (i, p) in all.take(shownMost).indexed)
        {
          'id': 'problem:$i',
          'path': p.path,
          'line': p.from.$1,
          'column': p.from.$2,
          'kind': p.kind,
        },
    ],
    'popup': switch (popup) {
      null => null,
      final Choices c => {'is': 'choices', 'count': c.shown.length, 'on': c.on},
      final Targets t => {'is': 'targets', 'count': t.all.length, 'on': t.on},
      About() => {'is': 'about'},
    },
  };
}
