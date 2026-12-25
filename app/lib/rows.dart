// A piece of a line of code as it is drawn: tabs filled up, and what cannot
// be seen named.
import 'dart:math' as math;

import 'package:flutter/widgets.dart';

import 'colours.dart';
import 'diff.dart';
import 'theme.dart';

/// A line that is longer than two of these is drawn in pieces of this many
/// letters, and only those in sight are laid out.
const rowPiece = 1000;

/// What is as wide as any other letter, or a tab.
final _odd = RegExp(r'[^\x20-\x7E\t]');

class CodeRow {
  CodeRow(
    this.text,
    List<Part> parts,
    TextStyle style,
    StrutStyle strut,
    Tokens t,
  ) {
    if (text.contains('\t') || text.contains(_odd)) {
      _show();
    } else {
      _shown = text;
    }
    final spans = <TextSpan>[];
    var at = 0;
    for (final (a, b, what) in parts) {
      final x = math.max(_out(a), at), y = _out(b);
      if (y <= x) continue;
      if (x > at) spans.add(TextSpan(text: _shown.substring(at, x)));
      spans.add(
        TextSpan(
          text: _shown.substring(x, y),
          style: TextStyle(
            color: switch (what) {
              'remark' => t.muted,
              'text' => t.codeText,
              'number' => t.codeNumber,
              _ => t.codeWord,
            },
          ),
        ),
      );
      at = y;
    }
    if (at < _shown.length) spans.add(TextSpan(text: _shown.substring(at)));
    _painter = TextPainter(
      text: TextSpan(style: style, children: spans),
      strutStyle: strut,
      textDirection: TextDirection.ltr,
      maxLines: 1,
    )..layout();
  }
  final String text;
  late final String _shown;
  late final TextPainter _painter;

  /// Where each letter of [text] is in [_shown]; null: at the same place.
  List<int>? _at;

  void _show() {
    final out = StringBuffer();
    final at = List<int>.filled(text.length + 1, 0);
    var i = 0, column = 0, before = 0;
    for (final c in text.runes) {
      final from = out.length;
      at[i] = from;
      if (c > 0xFFFF) at[i + 1] = from;
      if (c == 0x09) {
        out.write(' ' * (4 - column % 4));
      } else if (unseen(c, before) case final name?) {
        out.write(name);
      } else {
        out.writeCharCode(c);
      }
      column += c > 0xFFFF ? 1 : out.length - from;
      before = c;
      i += c > 0xFFFF ? 2 : 1;
    }
    at[i] = out.length;
    _shown = out.toString();
    _at = at;
  }

  int _out(int i) => _at?[i] ?? i;

  int _in(int shown) {
    final at = _at;
    if (at == null) return shown;
    var a = 0, b = at.length;
    while (b - a > 1) {
      final m = (a + b) >> 1;
      at[m] <= shown ? a = m : b = m;
    }
    // Not the second half of a letter, which is at the same place.
    if (a > 0 && at[a - 1] == at[a]) a--;
    // A tab or a name counts by its nearer end.
    var next = a + 1;
    if (next < at.length && at[next] == at[a]) next++;
    if (next < at.length && shown - at[a] > at[next] - shown) return next;
    return a;
  }

  /// Where the letter at [offset] starts.
  double xOf(int offset) => _painter
      .getOffsetForCaret(
        TextPosition(offset: _out(offset.clamp(0, text.length))),
        Rect.zero,
      )
      .dx;

  /// Where the letters from [a] to [b] are, from the left. Text that is
  /// written from right to left can make that several places.
  List<(double, double)> spans(int a, int b) {
    if (!_shown.contains(_turns)) return [(xOf(a), xOf(b))];
    final boxes = [
      for (final r in _painter.getBoxesForSelection(
        TextSelection(baseOffset: _out(a), extentOffset: _out(b)),
      ))
        (r.left, r.right),
    ]..sort((r, s) => r.$1.compareTo(s.$1));
    final out = <(double, double)>[];
    for (final (x, y) in boxes) {
      if (out.isNotEmpty && x - out.last.$2 < 0.5) {
        out.last = (out.last.$1, math.max(out.last.$2, y));
      } else {
        out.add((x, y));
      }
    }
    return out;
  }

  /// Letters that are written from right to left.
  static final _turns = RegExp(
    r'[\u0590-\u08FF\uFB1D-\uFDFF\uFE70-\uFEFF\uD802\uD803\uD83A\uD83B]',
  );

  /// The place nearest to [x].
  int offsetAt(double x) =>
      x <= 0 ? 0 : _in(_painter.getPositionForOffset(Offset(x, 1)).offset);

  double get width => _painter.width;
  void paint(Canvas canvas, Offset at) => _painter.paint(canvas, at);
  void dispose() => _painter.dispose();
}

/// Letters that look the same whatever stands beside them.
bool _alone(int c) =>
    c >= 0xA1 && c <= 0x2FF && c != 0xAD ||
    c >= 0x370 && c <= 0x482 ||
    c >= 0x48A && c <= 0x52F ||
    c >= 0x2010 && c <= 0x2027 ||
    c >= 0x2190 && c <= 0x25FF ||
    c >= 0x3001 && c <= 0x3029 ||
    c >= 0x3041 && c <= 0x3096 ||
    c >= 0x309B && c <= 0x312F ||
    c >= 0x3190 && c <= 0x9FFF ||
    c >= 0xAC00 && c <= 0xD7A3 ||
    c >= 0xFF01 && c <= 0xFF9F;

/// Where the pieces of a very long line start.
class LongLine {
  LongLine._(this.from, this.left);

  /// The line of [text] from [start] to [end]. [letter] is how wide each of
  /// the usual letters is, null when they differ. Of others that stand
  /// alone [ofLetter] says it; a piece with letters that join is asked for
  /// with [widthOf].
  factory LongLine.of(
    String text,
    int start,
    int end, {
    required double? letter,
    required double Function(int letter) ofLetter,
    required double Function(int from, int to) widthOf,
  }) {
    final from = <int>[0];
    final left = <double>[0];
    for (var a = start; a < end;) {
      var b = math.min(end, a + rowPiece);
      // Not between the two halves of one letter.
      if (b < end && text.codeUnitAt(b) & 0xFC00 == 0xDC00) b--;
      double? wide;
      if (letter != null) {
        var c = 0;
        var more = 0.0;
        for (var i = a; i < b; i++) {
          final u = text.codeUnitAt(i);
          if (u == 0x09) {
            c += 4 - c % 4;
          } else if (u >= 0x20 && u < 0x7F) {
            c++;
          } else if (_alone(u)) {
            c++;
            more += ofLetter(u) - letter;
          } else {
            c = -1;
            break;
          }
        }
        if (c >= 0) wide = c * letter + more;
      }
      wide ??= widthOf(a, b);
      from.add(b - start);
      left.add(left.last + wide);
      a = b;
    }
    return LongLine._(from, left);
  }

  /// Offsets in the line, and where they are in pixels; the last are its
  /// end.
  final List<int> from;
  final List<double> left;
  int get pieces => from.length - 1;
  double get width => left.last;

  int pieceOf(int offset) => _last(from, offset);
  int pieceAt(double x) => _last(left, x);

  int _last<T extends num>(List<T> of, T at) {
    var a = 0, b = pieces;
    while (b - a > 1) {
      final m = (a + b) >> 1;
      of[m] <= at ? a = m : b = m;
    }
    return a;
  }
}
