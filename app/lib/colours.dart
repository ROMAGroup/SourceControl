// What the parts of code are, line by line, so that a change costs one line
// and not the file. Pure: no widgets.

/// Longer lines (a packed script, data) have one colour.
const colouredLine = 10000;

/// A part of a line: where it starts and ends, and what it is (`remark`,
/// `text`, `number` or `word`).
typedef Part = (int start, int end, String what);

const _words = {
  'abstract', 'as', 'async', 'await', 'break', 'case', 'catch', 'class', //
  'const', 'continue', 'crate', 'def', 'default', 'do', 'dyn', 'elif', 'else',
  'enum', 'export', 'extends', 'extern', 'false', 'final', 'finally', 'fn',
  'for', 'from', 'func', 'function', 'go', 'if', 'impl', 'implements', 'import',
  'in', 'interface', 'is', 'let', 'loop', 'match', 'mod', 'move', 'mut',
  'namespace', 'new', 'nil', 'None', 'not', 'null', 'or', 'override', 'package',
  'pass', 'private', 'protected', 'pub', 'public', 'raise', 'ref', 'required',
  'return', 'self', 'Self', 'static', 'struct', 'super', 'switch', 'template',
  'this', 'throw', 'trait', 'true', 'True', 'False', 'try', 'type', 'typedef',
  'typename', 'union', 'unsafe', 'use', 'using', 'var', 'virtual', 'void',
  'where', 'while', 'with', 'yield',
};

const _slashes = {
  'rs', 'dart', 'js', 'ts', 'jsx', 'tsx', 'mjs', 'c', 'h', 'cc', 'cpp', //
  'hpp', 'cs', 'java', 'kt', 'go', 'swift', 'json', 'jsonc', 'css', 'scss',
  'glsl', 'wgsl', 'hlsl',
};
const _hashes = {
  'py', 'sh', 'bash', 'toml', 'yaml', 'yml', 'rb', 'cfg', 'ini', //
  'Makefile', 'Dockerfile', 'cmake', 'ps1', 'sc-env', 'sc-visibility',
  'sc-governance', 'gitignore',
};
const _dashes = {'lua', 'sql'};

/// Something that can go on over the end of a line.
class _Long {
  const _Long(this.what, this.end);
  final String what;
  final RegExp end;
}

/// How the parts of one language are told apart.
class Language {
  Language._(this._parts, this._long, this._starts);

  /// For the file at [path]; null: it has one colour.
  static Language? of(String path) {
    final name = path.split('/').last;
    final end = name.contains('.') ? name.split('.').last.toLowerCase() : name;
    return _made.putIfAbsent(end, () => _make(end));
  }

  static final _made = <String, Language?>{};

  static Language? _make(String end) {
    final remark = _slashes.contains(end)
        ? '//.*'
        : _hashes.contains(end)
        ? '#.*'
        : _dashes.contains(end)
        ? '--.*'
        : null;
    if (remark == null) return null;
    final text = RegExp(r'(?:\\.|[^"\\])*"');
    // What starts something long, in the order they are looked for.
    final long = <String, _Long>{
      if (_slashes.contains(end)) r'/\*': _Long('remark', RegExp(r'.*?\*/')),
      if (end == 'py' || end == 'toml') ...{
        '"""': _Long('text', RegExp(r'(?:\\.|[^\\])*?"""')),
        "'''": _Long('text', RegExp(r"(?:\\.|[^\\])*?'''")),
      },
      if (const {'js', 'ts', 'jsx', 'tsx', 'mjs', 'go'}.contains(end))
        '`': _Long('text', RegExp(r'(?:\\.|[^`\\])*`')),
      // In other languages a quote left open is a mistake in one line.
      if (const {'rs', 'sh', 'bash'}.contains(end)) '"': _Long('text', text),
    };
    // In Rust a quote also names a lifetime.
    final single = end == 'rs' ? r"'(?:\\.|[^'\\])'" : r"'(?:\\.|[^'\\])*'";
    return Language._(
      RegExp(
        '($remark)|(${long.isEmpty ? r'(?!)' : long.keys.join('|')})|("(?:\\\\.|[^"\\\\])*"|$single)|'
        r'\b(\d[\w.]*)\b|\b([A-Za-z_]\w*)\b',
      ),
      long.values.toList(),
      [for (final k in long.keys) k.replaceAll(r'\', '')],
    );
  }

  final RegExp _parts;
  final List<_Long> _long;
  final List<String> _starts;

  /// The parts of [line], which starts inside [state] (0: nothing long), and
  /// what the next line starts inside.
  (List<Part>, int) parts(String line, int state) {
    if (line.isEmpty || line.length > colouredLine) return (const [], state);
    final out = <Part>[];
    var at = 0;
    if (state > 0) {
      final m = _long[state - 1].end.matchAsPrefix(line);
      if (m == null) return ([(0, line.length, _long[state - 1].what)], state);
      out.add((0, m.end, _long[state - 1].what));
      at = m.end;
    }
    while (at < line.length) {
      final m = _parts.allMatches(line, at).firstOrNull;
      if (m == null) break;
      at = m.end;
      if (m[1] != null) {
        out.add((m.start, m.end, 'remark'));
      } else if (m[2] case final start?) {
        final n = _starts.indexOf(start);
        final end = _long[n].end.matchAsPrefix(line, m.end);
        out.add((m.start, end?.end ?? line.length, _long[n].what));
        if (end == null) return (out, n + 1);
        at = end.end;
      } else if (m[3] != null) {
        out.add((m.start, m.end, 'text'));
      } else if (m[4] != null) {
        out.add((m.start, m.end, 'number'));
      } else if (_words.contains(m[5])) {
        out.add((m.start, m.end, 'word'));
      }
      if (m.end == m.start) at++;
    }
    return (out, 0);
  }
}

/// The parts of [text] that have a colour, in order.
List<Part> codeParts(String path, String text) {
  final of = Language.of(path);
  if (of == null) return const [];
  final out = <Part>[];
  var from = 0, state = 0;
  for (final line in text.split('\n')) {
    final (parts, next) = of.parts(line, state);
    for (final (a, b, what) in parts) {
      out.add((from + a, from + b, what));
    }
    state = next;
    from += line.length + 1;
  }
  return out;
}

/// What each line of a text starts inside of, found once and only as far as
/// it is needed.
class Starts {
  Starts(this.language);
  final Language language;
  final _known = <int>[0];

  /// Longest a change is followed down the file at once; what is further is
  /// found when it is needed.
  static const _follow = 500;

  /// The text changed: [edits] are, from the top down, the line where one
  /// begins (in the new text), how many line ends it took out and how many it
  /// brought. Mostly that says nothing new about the lines below.
  void changed(
    List<(int line, int out, int into)> edits,
    String Function(int) lineOf,
  ) {
    final moves = edits.where((e) => e.$2 != e.$3).length;
    if (moves > 64) {
      _cut(edits.first.$1 + 1);
      return;
    }
    for (final (line, out, into) in edits) {
      if (line + 1 >= _known.length) break;
      if (out == into) continue;
      final to = line + 1 + out;
      if (to >= _known.length) {
        _cut(line + 1);
        break;
      }
      _known.replaceRange(line + 1, to, List.filled(into, -1));
    }
    for (final (line, _, into) in edits) {
      for (var n = line; n + 1 < _known.length; n++) {
        if (n - line > _follow) {
          _cut(n + 1);
          return;
        }
        final next = language.parts(lineOf(n), _known[n]).$2;
        if (n >= line + into && _known[n + 1] == next) break;
        _known[n + 1] = next;
      }
    }
  }

  void _cut(int length) {
    if (_known.length > length) _known.length = length;
  }

  /// What line [n] starts inside of; null when that is not found yet after
  /// [most] of time. Ask again later.
  int? at(int n, String Function(int) lineOf, {Duration? most}) {
    if (n < _known.length) return _known[n];
    if (most != null && most <= Duration.zero) return null;
    final t = Stopwatch()..start();
    while (_known.length <= n) {
      final last = _known.length - 1;
      _known.add(language.parts(lineOf(last), _known[last]).$2);
      if (most != null && _known.length % 64 == 0 && t.elapsed > most) {
        return n < _known.length ? _known[n] : null;
      }
    }
    return _known[n];
  }
}
