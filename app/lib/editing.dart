// The text of a file that is being written: its lines, its cursors, and the
// way back. Pure: no widgets, so tests and agents can use it alone.
//
// A change costs what it changes and one copy of the text, however long the
// file is. Every position is an offset in [Buffer.text].
import 'dart:math' as math;

import 'package:flutter/foundation.dart';
import 'package:flutter/widgets.dart' show CharacterRange;

import 'colours.dart';

/// Most cursors there can be: each letter typed is written at all of them.
const cursorsMax = 10000;

/// Where something is written: the text from [start] to [end] is chosen.
@immutable
class Cursor {
  const Cursor(this.base, this.at, {this.goal});
  const Cursor.on(int at) : this(at, at);

  /// Where choosing began, and where the cursor is.
  final int base, at;

  /// The column it wants, over lines that are too short for it.
  final int? goal;

  int get start => math.min(base, at);
  int get end => math.max(base, at);
  bool get isEmpty => base == at;

  @override
  bool operator ==(Object other) =>
      other is Cursor && other.base == base && other.at == at;
  @override
  int get hashCode => Object.hash(base, at);
  @override
  String toString() => isEmpty ? '$at' : '$base..$at';
}

/// [added] in place of [removed], which was at [from].
@immutable
class Edit {
  const Edit(this.from, this.removed, this.added);
  final int from;
  final String removed, added;
  int get to => from + removed.length;
  int get grows => added.length - removed.length;

  /// Where [at] is after this; null: it was in what is gone.
  int? moves(int at) => at <= from
      ? at
      : at >= to
      ? at + grows
      : null;

  /// The one place where [b] is not [a]; null: they are the same.
  static Edit? between(String a, String b) {
    if (identical(a, b)) return null;
    final most = math.min(a.length, b.length);
    var head = 0;
    while (head < most && a.codeUnitAt(head) == b.codeUnitAt(head)) {
      head++;
    }
    if (head == a.length && head == b.length) return null;
    var tail = 0;
    while (tail < most - head &&
        a.codeUnitAt(a.length - 1 - tail) ==
            b.codeUnitAt(b.length - 1 - tail)) {
      tail++;
    }
    return Edit(
      head,
      a.substring(head, a.length - tail),
      b.substring(head, b.length - tail),
    );
  }
}

/// Something that can be taken back as one.
class _Step {
  _Step(
    this.edits,
    this.before,
    this.first,
    this.after,
    this.last,
    this.typed,
    this.time,
  );
  List<Edit> edits;
  final List<Cursor> before;
  List<Cursor> after;

  /// Which of them was followed, before and after.
  final int first;
  int last;

  /// Typing goes on in the same step.
  bool typed;
  Duration time;

  /// In letters, roughly: a cursor takes room too.
  int get size => edits.fold(
    (before.length + after.length) * 20,
    (n, e) => n + e.removed.length + e.added.length + 20,
  );
}

/// What [Buffer.move] goes by.
enum By { letter, word, line, lineEnd, page, all }

/// To go to [line], counted from 1. Each [n] is another wish. [whole]: the
/// line is chosen, not only gone to.
typedef Wish = ({int line, int n, bool whole});

class Buffer extends ChangeNotifier {
  Buffer(
    this.path,
    String text, {
    Duration Function()? clock,
    this.locked = false,
  }) : _text = text,
       _clock = clock ?? _sinceStart {
    _index();
  }

  static final _watch = Stopwatch()..start();
  static Duration _sinceStart() => _watch.elapsed;

  final String path;

  /// Only to be read.
  final bool locked;
  final Duration Function() _clock;
  String _text;
  String get text => _text;

  /// Where each line starts.
  List<int> _starts = const [0];

  /// Counts the changes of the text.
  int version = 0;

  /// Counts the wishes to see the cursor.
  int wish = 0;

  /// The last of them that was followed: an editor that comes later follows
  /// the others.
  int seen = 0;

  /// The last such wish was to go somewhere else, not to write on.
  bool far = false;

  /// The last wish of [goto] that was followed.
  Wish? went;

  /// Where the screen was: down and across.
  double down = 0, across = 0;

  List<Cursor> _cursors = const [Cursor.on(0)];

  /// From the top down; they never touch.
  List<Cursor> get cursors => _cursors;
  int _main = 0;

  /// The one that was there first, or was added last.
  Cursor get main => _cursors[_main];

  late final Starts? _colours = switch (Language.of(path)) {
    final l? => Starts(l),
    null => null,
  };

  final _done = <_Step>[], _undone = <_Step>[];
  static const _kept = 16 << 20;

  bool get canUndo => _done.isNotEmpty;
  bool get canRedo => _undone.isNotEmpty;

  // ---- lines ----

  int get lines => _starts.length;
  int startOf(int line) => _starts[line];
  int endOf(int line) =>
      line + 1 < _starts.length ? _starts[line + 1] - 1 : _text.length;
  String line(int n) => _text.substring(startOf(n), endOf(n));

  int lineAt(int offset) {
    var a = 0, b = _starts.length;
    while (b - a > 1) {
      final m = (a + b) >> 1;
      _starts[m] <= offset ? a = m : b = m;
    }
    return a;
  }

  int? _longest;

  /// Letters in the longest line.
  int get longest {
    if (_longest case final l?) return l;
    var most = 0;
    for (var n = 0; n < _starts.length; n++) {
      most = math.max(most, endOf(n) - _starts[n]);
    }
    return _longest = most;
  }

  void _index() {
    final v = <int>[0];
    for (var at = _text.indexOf('\n'); at >= 0;) {
      v.add(at + 1);
      at = _text.indexOf('\n', at + 1);
    }
    _starts = v;
    _longest = null;
  }

  /// The coloured parts of line [n]; null when what comes before it was not
  /// looked at yet after [most] of time.
  List<Part>? partsOf(int n, {Duration? most}) {
    final c = _colours;
    if (c == null) return const [];
    final s = _coloured(n);
    if (s.isEmpty) return const [];
    final state = c.at(n, _coloured, most: most);
    return state == null ? null : c.language.parts(s, state).$1;
  }

  /// Line [n] as its colours are found: a packed one has none, and is not
  /// copied to see that.
  String _coloured(int n) =>
      endOf(n) - startOf(n) > colouredLine ? '' : line(n);

  /// The column of [offset], where a tab fills up to the next fourth.
  int columnOf(int offset) {
    final from = startOf(lineAt(offset));
    // What is far out in a packed line needs no exact column.
    if (offset - from > colouredLine) return offset - from;
    return _wide(_text.substring(from, offset));
  }

  static int _wide(String s) {
    if (!s.contains('\t')) return s.length;
    var c = 0;
    for (final u in s.codeUnits) {
      c += u == 0x09 ? 4 - c % 4 : 1;
    }
    return c;
  }

  /// The place in line [n] that is nearest to column [column].
  int _atColumn(int n, int column) {
    final from = startOf(n), to = _before(endOf(n));
    if (to - from > colouredLine) return whole(math.min(to, from + column));
    var c = 0;
    for (var at = from; at < to; at++) {
      final w = _text.codeUnitAt(at) == 0x09 ? 4 - c % 4 : 1;
      if (c + w > column) return whole(c + w / 2 > column ? at : at + 1);
      c += w;
    }
    return to;
  }

  // ---- one letter, one word ----

  /// Never in the middle of what a person sees as one letter.
  int whole(int offset) {
    if (offset <= 0 || offset >= _text.length) {
      return offset.clamp(0, _text.length);
    }
    final a = _text.codeUnitAt(offset - 1), b = _text.codeUnitAt(offset);
    if (a == 0x0D && b == 0x0A) return offset - 1;
    if (a < 0x300 && b < 0x300) return offset;
    final before = _letter(offset, false);
    return _letter(before, true) == offset ? offset : before;
  }

  /// Where a line that ends at [end] ends for a cursor: in front of a `\r`,
  /// in a file with line ends of both kinds.
  int _before(int end) =>
      end > 0 &&
          end < _text.length &&
          _text.codeUnitAt(end) == 0x0A &&
          _text.codeUnitAt(end - 1) == 0x0D
      ? end - 1
      : end;

  int _letter(int at, bool forward) {
    if (forward ? at >= _text.length : at <= 0) return at;
    final next = _text.codeUnitAt(forward ? at : at - 1);
    if (next == 0x0A) return forward ? at + 1 : _before(at - 1);
    if (forward && next == 0x0D && _before(at + 1) == at) return at + 2;
    final n = lineAt(at);
    // One is rarely longer than a few; this many are enough to find its ends.
    final a = math.max(startOf(n), at - 64), b = math.min(endOf(n), at + 64);
    final s = _text.substring(a, b);
    final r = CharacterRange.at(s, at - a);
    if (r.isNotEmpty) {
      // It stood inside one.
      return a +
          (forward ? s.length - r.stringAfterLength : r.stringBeforeLength);
    }
    if (forward) {
      return r.moveNext() ? at + r.current.length : at;
    }
    return r.moveBack() ? at - r.current.length : at;
  }

  static int _kind(int c) {
    if (c == 0x20 || c == 0x09 || c == 0x0D || c == 0xA0) return 0;
    if (c >= 0x30 && c <= 0x39 ||
        c >= 0x41 && c <= 0x5A ||
        c >= 0x61 && c <= 0x7A ||
        c == 0x5F ||
        c >= 0x80) {
      return 1;
    }
    return 2;
  }

  int _word(int at, bool forward) {
    final n = lineAt(at), from = startOf(n), to = _before(endOf(n));
    if (forward) {
      if (at >= to) return math.min(endOf(n) + 1, _text.length);
      while (at < to && _kind(_text.codeUnitAt(at)) == 0) {
        at++;
      }
      if (at == to) return at;
      final k = _kind(_text.codeUnitAt(at));
      while (at < to && _kind(_text.codeUnitAt(at)) == k) {
        at++;
      }
      return at;
    }
    if (at == from) return at == 0 ? 0 : _before(at - 1);
    while (at > from && _kind(_text.codeUnitAt(at - 1)) == 0) {
      at--;
    }
    if (at == from) return at;
    final k = _kind(_text.codeUnitAt(at - 1));
    while (at > from && _kind(_text.codeUnitAt(at - 1)) == k) {
      at--;
    }
    return at;
  }

  /// The word around [at], or what else stands there together.
  (int, int) wordAt(int at) {
    final n = lineAt(at), from = startOf(n), to = _before(endOf(n));
    at = math.min(at, to);
    if (from == to) return (from, to);
    int kindAt(int i) => _kind(_text.codeUnitAt(i));
    var k = at < to ? kindAt(at) : kindAt(at - 1);
    // At the end of a word is on it.
    if (k != 1 && at > from && kindAt(at - 1) == 1) k = 1;
    var a = at, b = at;
    while (a > from && kindAt(a - 1) == k) {
      a--;
    }
    while (b < to && kindAt(b) == k) {
      b++;
    }
    return (a, b);
  }

  // ---- cursors ----

  /// Puts the cursors at [all]; [main] is the one that is followed.
  void place(
    List<Cursor> all, {
    int? main,
    bool show = true,
    bool far = false,
  }) {
    if (all.isEmpty) return;
    _put(all, main ?? all.length - 1);
    _wrote();
    if (show) _look(far);
    notifyListeners();
  }

  void placeAt(int at, {bool show = true}) =>
      place([Cursor.on(whole(at))], show: show);

  void _look(bool far) {
    wish++;
    this.far = far;
  }

  /// Never outside the text, or between a `\r` and its `\n`.
  int _fits(int at) => _before(at.clamp(0, _text.length));

  void _put(List<Cursor> all, int main) {
    all = [
      for (final c in all)
        if (_fits(c.base) == c.base && _fits(c.at) == c.at)
          c
        else
          Cursor(_fits(c.base), _fits(c.at)),
    ];
    final keep = all[main];
    final v = [...all]
      ..sort((a, b) => a.start != b.start ? a.start - b.start : a.end - b.end);
    final out = <Cursor>[];
    Cursor? now;
    for (final c in v) {
      if (out.lastOrNull case final l?
          when c.start < l.end ||
              c.start == l.end && (c.isEmpty || l.isEmpty)) {
        // Two that meet are one from then on.
        final back = c.isEmpty ? l.at < l.base : c.at < c.base;
        final a = l.start, b = math.max(l.end, c.end);
        final one = back ? Cursor(b, a) : Cursor(a, b);
        final was = identical(now, l) || identical(c, keep);
        out.last = one;
        if (was) now = one;
        continue;
      }
      out.add(c);
      if (identical(c, keep)) now = c;
    }
    if (out.length > cursorsMax) {
      out.removeRange(cursorsMax, out.length);
      if (!out.contains(now)) now = out.last;
    }
    _cursors = List.unmodifiable(out);
    _main = math.max(0, out.indexWhere((c) => identical(c, now)));
  }

  /// Moves every cursor; [extend] chooses the text on the way.
  void move(By by, bool forward, {bool extend = false, int page = 20}) {
    Cursor one(Cursor c) {
      if (!extend && !c.isEmpty && (by == By.letter)) {
        return Cursor.on(forward ? c.end : c.start);
      }
      int? goal;
      final int to;
      switch (by) {
        case By.letter:
          to = _letter(c.at, forward);
        case By.word:
          to = _word(c.at, forward);
        case By.lineEnd:
          final n = lineAt(c.at), from = startOf(n);
          if (forward) {
            to = _before(endOf(n));
          } else {
            // To where the code starts first, then to where the line does.
            var a = from;
            while (a < endOf(n) && _kind(_text.codeUnitAt(a)) == 0) {
              a++;
            }
            to = c.at == a ? from : a;
          }
        case By.all:
          to = forward ? _text.length : 0;
        case By.line || By.page:
          goal = c.goal ?? columnOf(c.at);
          final n = lineAt(c.at);
          final m = n + (by == By.line ? 1 : page) * (forward ? 1 : -1);
          if (m < 0) {
            to = 0;
          } else if (m >= lines) {
            to = _text.length;
          } else {
            to = _atColumn(m, goal);
          }
      }
      return Cursor(extend ? c.base : to, to, goal: goal);
    }

    place([for (final c in _cursors) one(c)], main: _main);
  }

  void chooseAll() => place([Cursor(0, _text.length)], show: false);

  void chooseLine(int n) =>
      place([Cursor(startOf(n), endOf(n))], show: true, far: true);

  /// Line [n], counted from 1, when [wished] is another wish than before.
  void goto(Wish? wished) {
    if (wished == null || wished == went) return;
    went = wished;
    final n = (wished.line - 1).clamp(0, lines - 1);
    if (wished.whole) return chooseLine(n);
    // Past what is in front of its words.
    final at = startOf(n);
    var to = at;
    while (to < endOf(n) && ' \t'.contains(text[to])) {
      to++;
    }
    place([Cursor.on(to)], show: true, far: true);
  }

  /// Leaves one cursor. False when there was nothing to leave.
  bool alone() {
    if (_cursors.length > 1) {
      place([main]);
    } else if (!main.isEmpty) {
      place([Cursor.on(main.at)]);
    } else {
      return false;
    }
    return true;
  }

  /// One more cursor in the line above the first, or below the last.
  void addLine({required bool below}) {
    final c = below ? _cursors.last : _cursors.first;
    final n = lineAt(c.at) + (below ? 1 : -1);
    if (n < 0 || n >= lines) return;
    final goal = c.goal ?? columnOf(c.at);
    final to = _atColumn(n, goal);
    place([..._cursors, Cursor(to, to, goal: goal)]);
  }

  /// A cursor more at [at], or one less when there is one.
  void toggleAt(int at) {
    final on = _cursors.indexWhere((c) => c.start <= at && at <= c.end);
    if (on < 0) {
      place([..._cursors, Cursor.on(whole(at))]);
    } else if (_cursors.length > 1) {
      place([..._cursors]..removeAt(on));
    }
  }

  /// Chooses the word at the cursor; when text is chosen, the next place
  /// that holds the same, as well.
  void addNext() {
    if (_wordsFirst()) return;
    final what = _text.substring(main.start, main.end);
    // From the last one on, and from the top again up to there.
    for (final (from, to) in [(main.end, _text.length), (0, main.start)]) {
      var at = _text.indexOf(what, from);
      while (at >= 0 && at < to) {
        if (!_meets(at, at + what.length)) {
          place([..._cursors, Cursor(at, at + what.length)]);
          return;
        }
        at = _text.indexOf(what, at + 1);
      }
    }
  }

  /// Chooses every place that holds what is chosen, or the word at the
  /// cursor.
  void addAll() {
    _wordsFirst();
    final what = _text.substring(main.start, main.end);
    if (what.isEmpty) return;
    final all = <Cursor>[];
    for (
      var at = _text.indexOf(what);
      at >= 0 && all.length < cursorsMax;
      at = _text.indexOf(what, at + what.length)
    ) {
      all.add(Cursor(at, at + what.length));
    }
    place(all, main: math.max(0, all.indexOf(main)), show: false);
  }

  bool _meets(int a, int b) {
    // The first that ends behind [a].
    var i = 0, j = _cursors.length;
    while (i < j) {
      final m = (i + j) >> 1;
      _cursors[m].end > a ? j = m : i = m + 1;
    }
    return i < _cursors.length && _cursors[i].start < b;
  }

  bool _wordsFirst() {
    if (_cursors.every((c) => !c.isEmpty)) return false;
    place(
      [
        for (final c in _cursors)
          if (c.isEmpty)
            switch (wordAt(c.at)) {
              (final a, final b) => Cursor(a, b),
            }
          else
            c,
      ],
      main: _main,
      show: false,
    );
    return true;
  }

  // ---- writing ----

  /// The next letter starts a step of its own.
  void _wrote() {
    if (_done.isNotEmpty) _done.last.typed = false;
  }

  /// Makes [edits], which are in order and do not meet.
  void _apply(List<Edit> edits) {
    if (edits.isEmpty) return;
    version++;
    final first = lineAt(edits.first.from);
    final changed = <(int, int, int)>[];
    var moved = 0;
    if (_colours != null) {
      for (final e in edits) {
        final n = lineAt(e.from), out = lineAt(e.to) - n;
        final into = '\n'.allMatches(e.added).length;
        changed.add((n + moved, out, into));
        moved += into - out;
      }
    }
    if (edits.length == 1) {
      final e = edits.single;
      _text = _text.replaceRange(e.from, e.to, e.added);
      final last = lineAt(e.to);
      final fresh = <int>[];
      for (var at = e.added.indexOf('\n'); at >= 0;) {
        fresh.add(e.from + at + 1);
        at = e.added.indexOf('\n', at + 1);
      }
      // Lines after it moved.
      final grows = e.grows;
      if (grows != 0) {
        for (var n = last + 1; n < _starts.length; n++) {
          _starts[n] += grows;
        }
      }
      if (last > first || fresh.isNotEmpty) {
        _starts.replaceRange(first + 1, last + 1, fresh);
      }
      _longest = null;
    } else {
      final out = StringBuffer();
      var at = 0;
      for (final e in edits) {
        out
          ..write(_text.substring(at, e.from))
          ..write(e.added);
        at = e.to;
      }
      out.write(_text.substring(at));
      _text = out.toString();
      _index();
    }
    _colours?.changed(changed, _coloured);
  }

  /// [edits] as one step that can be taken back. Afterwards the cursors are
  /// at [after], or behind what was added.
  /// With [still], it goes on with the last step after any time.
  void _do(
    List<Edit> edits, {
    List<Cursor>? after,
    bool typed = false,
    bool still = false,
  }) {
    if (locked) return;
    if (after == null) {
      var by = 0;
      after = [];
      for (final e in edits) {
        after.add(Cursor.on(e.from + by + e.added.length));
        by += e.grows;
      }
    }
    edits = [
      for (final e in edits)
        if (e.removed.isNotEmpty || e.added.isNotEmpty) e,
    ];
    if (edits.isEmpty) return;
    final before = _cursors, main = _main;
    _apply(edits);
    _put(after, math.min(main, after.length - 1));
    _look(false);
    _undone.clear();
    final now = _clock();
    if (typed && _goesOn(edits, still ? _done.lastOrNull?.time ?? now : now)) {
      _done.last
        ..after = _cursors
        ..last = _main
        ..time = now;
    } else {
      _done.add(_Step(edits, before, main, _cursors, _main, typed, now));
      var size = 0, n = _done.length;
      while (n > 0 && (size += _done[n - 1].size) < _kept) {
        n--;
      }
      // The last one stays, however large.
      if (n > 0) _done.removeRange(0, math.min(n, _done.length - 1));
    }
    notifyListeners();
  }

  /// Joins [more] with the last step, when it was written right behind it.
  bool _goesOn(List<Edit> more, Duration now) {
    final l = _done.lastOrNull;
    if (l == null ||
        !l.typed ||
        now - l.time > const Duration(seconds: 1) ||
        l.edits.length != more.length) {
      return false;
    }
    final one = <Edit>[];
    var by = 0;
    for (final (i, e) in l.edits.indexed) {
      final m = more[i];
      final end = e.from + by + e.added.length;
      if (m.to != end) return false;
      if (m.removed.length <= e.added.length) {
        final stays = e.added.length - m.removed.length;
        one.add(Edit(e.from, e.removed, e.added.substring(0, stays) + m.added));
      } else {
        final further = m.removed.length - e.added.length;
        one.add(
          Edit(
            e.from - further,
            m.removed.substring(0, further) + e.removed,
            m.added,
          ),
        );
      }
      by += e.grows;
    }
    l.edits = one;
    return true;
  }

  /// Writes [what] at every cursor, in place of what is chosen there.
  /// [back]: that many letters before the cursor go too.
  /// [still]: an input method goes on with the same letter.
  void write(String what, {int back = 0, bool still = false}) {
    var last = 0;
    _do(
      [
        for (final c in _cursors)
          () {
            final from = math.max(last, c.start - back);
            last = c.end;
            return Edit(from, _text.substring(from, c.end), what);
          }(),
      ],
      typed: true,
      still: still,
    );
  }

  /// Writes [what] in place of the [back] letters before the cursor and the
  /// [on] behind it, as one step; at other cursors only where the same
  /// letters stand.
  void put(String what, {required int back, int on = 0}) {
    final c = main;
    if (c.at - back < 0 || c.at + on > _text.length) return;
    final before = _text.substring(c.at - back, c.at);
    final behind = _text.substring(c.at, c.at + on);
    var last = 0;
    _wrote();
    _do([
      for (final x in _cursors)
        () {
          // What is chosen goes too, as with every letter written.
          var a = math.max(last, x.start), b = math.max(a, x.end);
          if (x.at - back >= last && _text.startsWith(before, x.at - back)) {
            a = math.min(a, x.at - back);
          }
          if (x.at >= last && _text.startsWith(behind, x.at)) {
            b = math.max(b, x.at + on);
          }
          last = b;
          return Edit(a, _text.substring(a, b), what);
        }(),
    ]);
  }

  /// A new line starts where the one before it did.
  void newLine() => _do([
    for (final c in _cursors)
      () {
        final from = startOf(lineAt(c.start));
        var a = from;
        while (a < c.start &&
            const [0x20, 0x09].contains(_text.codeUnitAt(a))) {
          a++;
        }
        return Edit(
          c.start,
          _text.substring(c.start, c.end),
          '\n${_text.substring(from, a)}',
        );
      }(),
  ], typed: true);

  /// What Tab writes: what the lines of the file already start with. Over
  /// several lines, all of them move.
  void tab() {
    final by = indentOf(_text);
    if (_cursors.every((c) => lineAt(c.start) == lineAt(c.end))) {
      write(by);
      return;
    }
    final at = <int>{};
    for (final c in _cursors) {
      final last = lineAt(c.end);
      for (var n = lineAt(c.start); n <= last; n++) {
        // Not one that is empty, or that is only reached.
        if (startOf(n) == endOf(n)) continue;
        if (!c.isEmpty && n == last && startOf(n) == c.end) continue;
        at.add(startOf(n));
      }
    }
    final edits = [for (final a in at.toList()..sort()) Edit(a, '', by)];
    _do(edits, after: _moved(edits));
  }

  /// The cursors after [edits], each with its text; something added right
  /// where one is comes before it.
  List<Cursor> _moved(List<Edit> edits) {
    final by = List<int>.filled(edits.length + 1, 0);
    for (final (i, e) in edits.indexed) {
      by[i + 1] = by[i] + e.grows;
    }
    int after(int at) {
      var a = 0, b = edits.length;
      while (a < b) {
        final m = (a + b) >> 1;
        edits[m].from <= at ? a = m + 1 : b = m;
      }
      if (a == 0) return at;
      final e = edits[a - 1];
      return e.to <= at ? at + by[a] : e.from + by[a - 1] + e.added.length;
    }

    return [for (final c in _cursors) Cursor(after(c.base), after(c.at))];
  }

  /// Takes out what is chosen; where nothing is, up to where [move] would go.
  void remove(By by, bool forward) {
    final v = <(int, int)>[];
    for (final c in _cursors) {
      var a = c.start, b = c.end;
      if (c.isEmpty) {
        final to = switch (by) {
          By.letter => _letter(c.at, forward),
          By.word => _word(c.at, forward),
          _ => forward ? _before(endOf(lineAt(c.at))) : startOf(lineAt(c.at)),
        };
        a = math.min(a, to);
        b = math.max(b, to);
      }
      // Two may want the same letters.
      if (v.lastOrNull case final l? when a < l.$2) {
        a = l.$2;
        b = math.max(a, b);
      }
      v.add((a, b));
    }
    _do([
      for (final (a, b) in v) Edit(a, _text.substring(a, b), ''),
    ], typed: by == By.letter && _cursors.every((c) => c.isEmpty));
  }

  /// What is chosen, for the clipboard; null: nothing is.
  String? get chosen {
    final v = [
      for (final c in _cursors)
        if (!c.isEmpty) _text.substring(c.start, c.end),
    ];
    return v.isEmpty ? null : v.join('\n');
  }

  /// Writes [what]; as many lines as there are cursors go one to each.
  void paste(String what) {
    final s = what.replaceAll('\r\n', '\n');
    final rows = s.split('\n');
    if (rows.length > 1 && rows.last.isEmpty) rows.removeLast();
    final each = _cursors.length > 1 && rows.length == _cursors.length;
    _wrote();
    _do([
      for (final (i, c) in _cursors.indexed)
        Edit(c.start, _text.substring(c.start, c.end), each ? rows[i] : s),
    ]);
  }

  /// [edits], in order, as one step. The cursor stays with its text.
  void change(List<Edit> edits, {List<Cursor>? after}) =>
      _do(edits, after: after ?? _moved(edits));

  /// The whole text, from someone who has all of it: another program, a
  /// screen reader, an agent. Only what differs is changed.
  void setText(String to) {
    final e = Edit.between(_text, to);
    if (e == null) return;
    int stays(int at) {
      if (at <= e.from) return at;
      if (at >= e.to) return at + e.grows;
      // In what is new: as far in as it was.
      final n = math.min(at, e.from + e.added.length);
      final half = n < to.length && to.codeUnitAt(n) & 0xFC00 == 0xDC00;
      return half ? n - 1 : n;
    }

    change(
      [e],
      after: [for (final c in _cursors) Cursor(stays(c.base), stays(c.at))],
    );
  }

  /// The same while the screen is being drawn: nobody is told.
  void follow(String to) {
    if (identical(to, _text)) return;
    if (to == _text) {
      // The same letters: the next look costs nothing.
      _text = to;
      return;
    }
    given++;
    _silent = true;
    try {
      setText(to);
    } finally {
      _silent = false;
    }
  }

  /// How often another text came in from outside.
  int given = 0;

  bool _silent = false;
  @override
  void notifyListeners() {
    if (!_silent) super.notifyListeners();
  }

  void undo() {
    if (_done.isEmpty) return;
    final s = _done.removeLast()..typed = false;
    var by = 0;
    final back = <Edit>[];
    for (final e in s.edits) {
      back.add(Edit(e.from + by, e.added, e.removed));
      by += e.grows;
    }
    _apply(back);
    _put(s.before, s.first);
    _undone.add(s);
    _look(false);
    notifyListeners();
  }

  void redo() {
    if (_undone.isEmpty) return;
    final s = _undone.removeLast();
    _apply(s.edits);
    _put(s.after, s.last);
    _done.add(s);
    _look(false);
    notifyListeners();
  }
}

/// What Tab writes in a file: what its lines already start with.
String indentOf(String text) {
  final m = RegExp(r'^(\t| {2,8})(?=\S)', multiLine: true).firstMatch(text);
  return m?[1] ?? '    ';
}
