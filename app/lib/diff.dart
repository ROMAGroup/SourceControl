// A unified diff as rows to show, and text made safe to show. Pure: no
// widgets, so tests and agents can use it alone.

enum LineKind { same, added, removed, gap }

/// One row of a diff.
class DiffLine {
  DiffLine(this.kind, this.text, {this.before, this.after});
  final LineKind kind;

  /// The line, safe to show; for a gap, empty.
  final String text;

  /// Its number in the old and the new file.
  final int? before, after;

  /// The part that differs from the line it replaced, when there is one.
  (int, int)? changed;

  String get mark => switch (kind) {
    LineKind.added => '+',
    LineKind.removed => '-',
    _ => ' ',
  };

  /// What a screen reader says.
  String get spoken => switch (kind) {
    LineKind.added => 'added, line $after: $text',
    LineKind.removed => 'removed, line $before: $text',
    LineKind.same => 'line $after: $text',
    LineKind.gap => 'lines left out',
  };
}

/// Longer lines (a packed script, data) are cut: laying one out can stall
/// the screen for seconds.
const longestLine = 2000;

final _hunk = RegExp(r'^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@');

/// The rows of a unified diff of one file.
List<DiffLine> parseDiff(String patch) {
  final out = <DiffLine>[];
  var before = 0, after = 0, inside = false;
  final rows = patch.split('\n');
  if (rows.last.isEmpty) rows.removeLast();
  for (final row in rows) {
    final at = _hunk.firstMatch(row);
    if (at != null) {
      before = int.parse(at[1]!);
      after = int.parse(at[2]!);
      // Lines above the first hunk are left out too.
      if (inside || before > 1) out.add(DiffLine(LineKind.gap, ''));
      inside = true;
      continue;
    }
    if (!inside || row.isEmpty) continue;
    final text = row.substring(1);
    switch (row[0]) {
      case '+':
        out.add(
          DiffLine(LineKind.added, shownLine(text, ends: true), after: after++),
        );
      case '-':
        out.add(
          DiffLine(
            LineKind.removed,
            shownLine(text, ends: true),
            before: before++,
          ),
        );
      case ' ':
        out.add(
          DiffLine(
            LineKind.same,
            shownLine(text),
            before: before++,
            after: after++,
          ),
        );
      case r'\':
        // "No newline at end of file" is about the line above it.
        if (out.isNotEmpty) {
          final l = out.removeLast();
          out.add(
            DiffLine(
              l.kind,
              '${l.text} (no line end)',
              before: l.before,
              after: l.after,
            ),
          );
        }
    }
  }
  _pair(out);
  return out;
}

/// Finds what changed inside lines that replace as many others.
void _pair(List<DiffLine> rows) {
  var i = 0;
  while (i < rows.length) {
    if (rows[i].kind != LineKind.removed) {
      i++;
      continue;
    }
    var gone = i, came = i;
    while (came < rows.length && rows[came].kind == LineKind.removed) {
      came++;
    }
    var end = came;
    while (end < rows.length && rows[end].kind == LineKind.added) {
      end++;
    }
    final n = came - gone;
    if (end - came == n) {
      for (var k = 0; k < n; k++) {
        _mark(rows[gone + k], rows[came + k]);
      }
    }
    i = end;
  }
}

void _mark(DiffLine a, DiffLine b) {
  final x = a.text, y = b.text;
  final most = x.length < y.length ? x.length : y.length;
  var head = 0;
  while (head < most && x.codeUnitAt(head) == y.codeUnitAt(head)) {
    head++;
  }
  // Never between the two halves of one character.
  if (head > 0 && _high(x.codeUnitAt(head - 1))) head--;
  var tail = 0;
  while (tail < most - head &&
      x.codeUnitAt(x.length - 1 - tail) == y.codeUnitAt(y.length - 1 - tail)) {
    tail++;
  }
  if (tail > 0 && _low(x.codeUnitAt(x.length - tail))) tail--;
  // Two lines with little in common are easier to read unmarked.
  if (head + tail < most * 0.3) return;
  if (x.length - tail > head) a.changed = (head, x.length - tail);
  if (y.length - tail > head) b.changed = (head, y.length - tail);
}

bool _high(int c) => c >= 0xD800 && c < 0xDC00;
bool _low(int c) => c >= 0xDC00 && c < 0xE000;

/// Characters that change how the text around them looks, or cannot be
/// seen: a file could use them to look like something it is not.
bool _hidden(int c) =>
    (c < 0x20 && c != 0x09) ||
    (c >= 0x7F && c < 0xA0) ||
    c == 0xAD ||
    c == 0x034F ||
    (c >= 0x0600 && c <= 0x0605) ||
    c == 0x061C ||
    c == 0x06DD ||
    c == 0x070F ||
    c == 0x0890 ||
    c == 0x0891 ||
    c == 0x08E2 ||
    c == 0x115F ||
    c == 0x1160 ||
    c == 0x17B4 ||
    c == 0x17B5 ||
    (c >= 0x180B && c <= 0x180F) ||
    (c >= 0x200B && c <= 0x200F && !_joins(c)) ||
    (c >= 0x2028 && c <= 0x202E) ||
    (c >= 0x2060 && c <= 0x206F) ||
    c == 0x2800 ||
    c == 0x3164 ||
    c == 0xFEFF ||
    c == 0xFFA0 ||
    (c >= 0xFFF0 && c <= 0xFFFB) ||
    c == 0x110BD ||
    c == 0x110CD ||
    (c >= 0x13430 && c <= 0x1343F) ||
    (c >= 0x1BCA0 && c <= 0x1BCA3) ||
    (c >= 0x1D173 && c <= 0x1D17A) ||
    // Copies of the ordinary letters that nothing draws.
    (c >= 0xE0000 && c <= 0xE0FFF);

/// Emoji and many scripts are written with these; next to a plain letter
/// they only hide.
bool _joins(int c) => c == 0x200D || (c >= 0xFE00 && c <= 0xFE0F);

/// The name of [c], when nobody could see it after [before].
String? unseen(int c, int before) =>
    _hidden(c) || (_joins(c) && before < 0x0600)
    ? '<U+${c.toRadixString(16).toUpperCase().padLeft(4, '0')}>'
    : null;

/// [text] on one line, with what cannot be seen named: `<U+202E>`.
String plain(String text) {
  if (!text.runes.any((c) => _hidden(c) || _joins(c))) return text;
  final out = StringBuffer();
  var before = 0;
  for (final c in text.runes) {
    if (unseen(c, before) case final name?) {
      out.write(name);
    } else {
      out.writeCharCode(c);
    }
    before = c;
  }
  return out.toString();
}

/// [text], which may have lines and tabs of its own, on one line.
String oneLine(String text) => plain(text.replaceAll(_spaces, ' '));
final _spaces = RegExp(r'[\t\r\n]+');

/// [text] with its line ends, as [plain].
String paragraphs(String text) => text
    .replaceAll('\r\n', '\n')
    .split('\n')
    .map((l) => plain(l.replaceAll('\t', '  ')))
    .join('\n');

/// A line of a file: tabs as spaces, what is hidden named, and cut when too
/// long. A Windows line end shows only on lines that changed ([ends]).
String shownLine(String line, {bool ends = false}) {
  var s = line;
  var tail = '';
  if (s.endsWith('\r')) {
    s = s.substring(0, s.length - 1);
    if (ends) tail = ' <CR>';
  }
  if (s.length > longestLine) {
    var cut = longestLine;
    if (_high(s.codeUnitAt(cut - 1))) cut--;
    tail = ' … ${s.length - cut} more characters$tail';
    s = s.substring(0, cut);
  }
  if (s.contains('\t')) {
    final out = StringBuffer();
    var col = 0;
    for (final c in s.runes) {
      if (c == 0x09) {
        final n = 4 - col % 4;
        out.write(' ' * n);
        col += n;
      } else {
        out.writeCharCode(c);
        col++;
      }
    }
    s = out.toString();
  }
  return '${plain(s)}$tail';
}
