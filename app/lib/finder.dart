// Finding and replacing in the file that is open. Pure: no widgets, so tests
// and agents can use it alone.
import 'dart:async';
import 'dart:isolate';
import 'dart:math' as math;

import 'package:flutter/foundation.dart';

import 'editing.dart';

/// Most places that are marked and counted.
const foundMax = 20000;

/// How to look for something.
@immutable
class Wanted {
  const Wanted(
    this.what, {
    this.sameCase = false,
    this.words = false,
    this.pattern = false,
  });
  final String what;

  /// Capitals count; whole words only; [what] is a regular expression.
  final bool sameCase, words, pattern;

  RegExp get _re {
    final s = pattern ? what : RegExp.escape(what);
    RegExp of(String s, {required bool unicode}) =>
        RegExp(s, caseSensitive: sameCase, multiLine: true, unicode: unicode);
    try {
      return of(
        words ? '(?<![\\p{L}\\p{N}_])(?:$s)(?![\\p{L}\\p{N}_])' : s,
        unicode: true,
      );
    } on FormatException {
      // A backslash that is not needed, as in `\-`, is only taken without.
      return of(words ? '(?<!\\w)(?:$s)(?!\\w)' : s, unicode: false);
    }
  }

  /// All of it in [text], but nothing empty and no half letters.
  Iterable<RegExpMatch> _all(String text) {
    bool half(int at) =>
        at < text.length && text.codeUnitAt(at) & 0xFC00 == 0xDC00;
    return _re
        .allMatches(text)
        .where((m) => m.end > m.start && !half(m.start) && !half(m.end));
  }

  /// What is wrong with it, if anything is.
  String? get wrong {
    try {
      _re;
      return null;
    } on FormatException catch (e) {
      return 'That pattern does not work: ${e.message}';
    }
  }

  /// Where it is in [text]: the first [most].
  List<(int, int)> find(String text, int most) => [
    for (final m in _all(text).take(most)) (m.start, m.end),
  ];

  /// [to] in place of all of it in [text].
  List<Edit> replace(String text, String to) => [
    for (final m in _all(text)) _edit(m, to),
  ];

  /// [to] in place of what starts at [at].
  Edit? replaceAt(String text, int at, String to) {
    final m = _re.matchAsPrefix(text, at) as RegExpMatch?;
    return m == null ? null : _edit(m, to);
  }

  Edit _edit(RegExpMatch m, String to) =>
      Edit(m.start, m[0]!, pattern ? _filled(to, m) : to);

  static final _fill = RegExp(r'\\([nt\\])|\$(\d{1,2}|[&$])');

  /// `$1`, `$&`, `\n` and `\t` in what a pattern is replaced with.
  static String _filled(String to, RegExpMatch m) =>
      to.replaceAllMapped(_fill, (r) {
        final g = r[2];
        return switch (r[1] ?? g!) {
          'n' => '\n',
          't' => '\t',
          r'\' => r'\',
          '&' => m[0]!,
          r'$' => r'$',
          final n when int.parse(n) <= m.groupCount => m[int.parse(n)] ?? '',
          _ => r[0]!,
        };
      });
}

/// What is asked: how to look, in which text, what to put there, and where.
typedef _Ask = (Wanted, String text, String to, int at);

/// Asks on its own, because a pattern can take for ever.
class _Apart<R> {
  _Apart(R Function(_Ask) how, _Ask of) {
    answer = _run(how, of);
  }

  static const _limit = Duration(seconds: 3);

  /// Null when it was not done after [_limit], or was ended.
  late final Future<R?> answer;
  final _said = ReceivePort();
  Isolate? _works;
  bool _over = false;

  Future<R?> _run(R Function(_Ask) how, _Ask of) async {
    final first = Completer<R?>();
    _said.listen(
      (a) => first.complete(a as R?),
      onDone: () => first.isCompleted ? null : first.complete(null),
    );
    final limit = Timer(_limit, end);
    _works = await Isolate.spawn(_answer<R>, (_said.sendPort, how, of));
    if (_over) end();
    final a = await first.future;
    limit.cancel();
    end();
    return a;
  }

  void end() {
    _over = true;
    _works?.kill(priority: Isolate.immediate);
    _said.close();
  }
}

void _answer<R>((SendPort, R Function(_Ask), _Ask) a) =>
    Isolate.exit(a.$1, a.$2(a.$3));

List<(int, int)> _find(_Ask a) => a.$1.find(a.$2, foundMax + 1);
List<Edit> _replace(_Ask a) => a.$1.replace(a.$2, a.$3);
List<Edit> _replaceOne(_Ask a) => [?a.$1.replaceAt(a.$2, a.$4, a.$3)];

/// What is looked for in the open file, and where it is.
class Search extends ChangeNotifier {
  Search({this.pause = const Duration(milliseconds: 150)});

  /// How long to wait for the next letter before looking takes time.
  final Duration pause;

  /// Up to this many letters, looking at each key is not felt.
  static const _short = 300000;

  bool isOpen = false;

  /// The row to replace is open too.
  bool replaces = false;
  Wanted wanted = const Wanted('');

  /// It was taken from the file, not written by someone.
  bool get taken => _raw != null;

  /// What was taken, as it is in the file.
  String? _raw;
  String to = '';

  /// Counts the wishes to write what to look for.
  int wish = 0;

  Buffer? _of;
  int _version = -1;
  List<(int, int)> found = const [];

  /// There are more than [foundMax].
  bool more = false;

  /// Why nothing was looked for.
  String? wrong;

  /// What replacing did, until the next thing is done.
  String? done;
  Timer? _timer;
  _Apart<List<(int, int)>>? _apart;

  /// Until what is looked for now is known.
  Completer<void>? _looking;
  bool _gone = false;

  @override
  void dispose() {
    _gone = true;
    _none();
    _of?.removeListener(_changed);
    super.dispose();
  }

  void _tell() {
    if (!_gone) notifyListeners();
  }

  /// Looks in [b] from now on, as it is now. Called while the screen is
  /// drawn, so nobody is told: who draws it reads what is here after.
  void follow(Buffer? b) {
    if (!identical(b, _of)) {
      _of?.removeListener(_changed);
      _of = b?..addListener(_changed);
      _version = -1;
      done = null;
    }
    if (b == null || isOpen && b.version != _version) _look();
  }

  void _changed() {
    if (!isOpen) return;
    if (_of!.version != _version) {
      done = null;
      _look();
    }
    // Which one the cursor is on.
    _tell();
  }

  /// Opens; with [take], what is chosen in the text is looked for, when that
  /// is part of a line. With [write] the keyboard goes there.
  void open({bool replace = false, bool take = true, bool write = true}) {
    final s = take ? _of?.chosen : null;
    isOpen = true;
    replaces = replaces || replace;
    done = null;
    if (write) wish++;
    if (s != null && !s.contains('\n') && s.length <= 200) {
      final w = wanted;
      wanted = Wanted(
        w.pattern ? RegExp.escape(s) : s,
        sameCase: w.sameCase,
        words: w.words,
        pattern: w.pattern,
      );
      _raw = s;
    }
    _look();
    _tell();
  }

  void close() {
    isOpen = false;
    done = null;
    _none();
    _tell();
  }

  void want(Wanted w) {
    if (!_alike(w.what, wanted.what)) _raw = null;
    wanted = w;
    done = null;
    _look();
    _tell();
  }

  /// One was made of the other: written on, or shortened.
  static bool _alike(String a, String b) =>
      a.isNotEmpty &&
      b.isNotEmpty &&
      (a.codeUnits.first == b.codeUnits.first ||
          a.codeUnits.last == b.codeUnits.last);

  /// Takes what is looked for as a pattern, or as it is written again. What
  /// was taken from the file goes on meaning itself.
  void turn() {
    final w = wanted, raw = _raw;
    final whole =
        raw != null && w.what == (w.pattern ? RegExp.escape(raw) : raw);
    wanted = Wanted(
      !whole
          ? w.what
          : w.pattern
          ? raw
          : RegExp.escape(raw),
      sameCase: w.sameCase,
      words: w.words,
      pattern: !w.pattern,
    );
    done = null;
    _look();
    _tell();
  }

  void _none() {
    _timer?.cancel();
    _apart?.end();
    _apart = null;
    found = const [];
    more = false;
    wrong = null;
    // Who waits asks again.
    final was = _looking;
    _looking = null;
    was?.complete();
  }

  void _look() {
    _none();
    final b = _of;
    if (b == null || !isOpen || wanted.what.isEmpty) {
      _version = b?.version ?? -1;
      return;
    }
    _version = b.version;
    wrong = wanted.wrong;
    if (wrong != null) return;
    if (!wanted.pattern && b.text.length <= _short) {
      _take(wanted.find(b.text, foundMax + 1));
      return;
    }
    final me = _looking = Completer<void>();
    _timer = Timer(pause, () async {
      final w = wanted, text = b.text;
      final v = w.pattern
          ? await (_apart = _Apart(_find, (w, text, '', 0))).answer
          : w.find(text, foundMax + 1);
      // Something else is looked for by now.
      if (!identical(me, _looking)) return;
      _looking = null;
      if (v == null) {
        wrong = _long;
      } else {
        _take(v);
      }
      me.complete();
      _tell();
    });
  }

  static const _long = 'Looking for that pattern takes too long.';

  void _take(List<(int, int)> v) {
    more = v.length > foundMax;
    found = more ? v.sublist(0, foundMax) : v;
  }

  bool get looking => _looking != null;

  /// There is something to go to, or there may be soon.
  bool get some => found.isNotEmpty || looking;

  /// Waits until [found] is what is in the text as it is now.
  Future<void> get ready async {
    while (_looking != null) {
      await _looking!.future;
    }
  }

  /// Which of [found] is chosen in the text, counted from 1; 0: none.
  int get current {
    final c = _of?.main;
    if (c == null || c.isEmpty) return 0;
    final i = _after(c.start);
    return i < found.length && found[i] == (c.start, c.end) ? i + 1 : 0;
  }

  /// The first of [found] that starts at [at] or behind it.
  int _after(int at) {
    var a = 0, b = found.length;
    while (a < b) {
      final m = (a + b) >> 1;
      found[m].$1 >= at ? b = m : a = m + 1;
    }
    return a;
  }

  /// Chooses the next place, or the one before; around the end it goes on.
  Future<void> go({bool back = false}) async {
    done = null;
    await ready;
    final b = _of;
    if (b == null || found.isEmpty) {
      _tell();
      return;
    }
    final c = b.main;
    final int i;
    if (back) {
      final before = _after(c.start) - 1;
      i = before < 0 ? found.length - 1 : before;
    } else {
      final next = _after(current > 0 ? c.start + 1 : c.start);
      i = next == found.length ? 0 : next;
    }
    final (from, end) = found[i];
    b.place([Cursor(from, end)], far: true);
  }

  /// A cursor at each place.
  Future<void> chooseAll() async {
    done = null;
    await ready;
    final n = math.min(found.length, cursorsMax);
    if (n == 0) return;
    _of?.place(
      [for (final (a, b) in found.take(n)) Cursor(a, b)],
      main: 0,
      show: false,
    );
  }

  /// Replaces the place that is chosen and goes on to the next; when none
  /// is, only goes there, so that nobody replaces what they have not seen.
  Future<void> replace() async {
    await ready;
    if (found.isEmpty) return;
    if (current == 0) return go();
    final v = await _edits(_replaceOne, found[current - 1].$1);
    if (v == null) return;
    if (v.firstOrNull case final e?) {
      _of!.change([e], after: [Cursor.on(e.from + e.added.length)]);
    }
    await go();
  }

  Future<void> replaceAll() async {
    await ready;
    if (found.isEmpty) return;
    final v = await _edits(_replace, 0);
    if (v == null) return;
    _of!.change(v);
    done =
        'Replaced ${v.length}. Ctrl+Z brings '
        '${v.length == 1 ? 'it' : 'them'} back.';
    _tell();
  }

  /// What to change; null when it is not to be done any more, because the
  /// text is another one by now, or because it took too long.
  Future<List<Edit>?> _edits(List<Edit> Function(_Ask) how, int at) async {
    final b = _of;
    if (b == null) return null;
    final version = b.version;
    final ask = (wanted, b.text, to, at);
    final v = wanted.pattern ? await _Apart(how, ask).answer : how(ask);
    if (_gone || !identical(b, _of) || b.version != version) return null;
    if (v == null) {
      wrong = _long;
      _tell();
    }
    return v;
  }

  /// How it stands, in words.
  String get words {
    if (done case final d?) return d;
    if (wrong case final w?) return w;
    if (wanted.what.isEmpty) return '';
    if (looking) return 'Looking…';
    if (found.isEmpty) return 'Not in this file';
    final all = more ? 'more than $foundMax' : '${found.length}';
    return current > 0 ? '$current of $all' : '$all found';
  }
}
