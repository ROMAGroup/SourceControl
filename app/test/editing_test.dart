// The text that is being written, without widgets: lines, cursors, and the
// way back.
import 'dart:math' as math;

import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/colours.dart';
import 'package:sc_app/editing.dart';

/// A text with `|` where cursors are, and `[`..`]` around what is chosen
/// with the cursor at its end, `{`..`}` with the cursor at its start.
Buffer of(String s, {Duration Function()? clock}) {
  final out = StringBuffer();
  final cursors = <Cursor>[];
  var from = 0;
  for (final c in s.split('')) {
    final at = out.length;
    switch (c) {
      case '|':
        cursors.add(Cursor.on(at));
      case '[' || '{':
        from = at;
      case ']':
        cursors.add(Cursor(from, at));
      case '}':
        cursors.add(Cursor(at, from));
      default:
        out.write(c);
    }
  }
  final b = Buffer('a.rs', out.toString(), clock: clock);
  if (cursors.isNotEmpty) b.place(cursors);
  return b;
}

String said(Buffer b) {
  final marks = <(int, String)>[];
  for (final c in b.cursors) {
    if (c.isEmpty) {
      marks.add((c.at, '|'));
    } else {
      marks
        ..add((c.start, c.at < c.base ? '{' : '['))
        ..add((c.end, c.at < c.base ? '}' : ']'));
    }
  }
  var s = b.text;
  for (final (at, m) in marks.reversed) {
    s = s.replaceRange(at, at, m);
  }
  return s;
}

/// What [b] knows of its lines is what its text says.
void sound(Buffer b) {
  final lines = b.text.split('\n');
  expect(b.lines, lines.length);
  var from = 0;
  for (final (n, l) in lines.indexed) {
    expect((b.startOf(n), b.endOf(n), b.line(n)), (from, from + l.length, l));
    from += l.length + 1;
  }
  expect(b.longest, lines.map((l) => l.length).reduce(math.max));
  var last = -1;
  for (final c in b.cursors) {
    expect(c.start, greaterThanOrEqualTo(last));
    expect(c.end, lessThanOrEqualTo(b.text.length));
    last = c.end;
  }
  expect(b.cursors, contains(b.main));
}

void main() {
  test('writes at every cursor and takes it back as one', () {
    final b = of('a|b\n[cd]e\n{f}');
    b.write('xy');
    expect(said(b), 'axy|b\nxy|e\nxy|');
    b.write('z');
    expect(said(b), 'axyz|b\nxyz|e\nxyz|');
    b.undo();
    expect(said(b), 'a|b\n[cd]e\n{f}');
    expect(b.canUndo, false);
    b.redo();
    expect(said(b), 'axyz|b\nxyz|e\nxyz|');
    b.redo();
    expect(b.canRedo, false);
  });

  test('a pause, or going elsewhere, starts another step', () {
    var now = Duration.zero;
    final b = of('|', clock: () => now);
    b.write('a');
    now += const Duration(milliseconds: 900);
    b.write('b');
    now += const Duration(milliseconds: 1100);
    b.write('c');
    b.move(By.letter, false);
    b.move(By.letter, true);
    b.write('d');
    expect(b.text, 'abcd');
    b.undo();
    expect(b.text, 'abc');
    b.undo();
    expect(b.text, 'ab');
    b.undo();
    expect(b.text, '');
  });

  test('taking out joins with what was written', () {
    final b = of('one|');
    b
      ..write('x')
      ..remove(By.letter, false)
      ..remove(By.letter, false);
    expect(said(b), 'on|');
    b.write('y');
    b.undo();
    expect(said(b), 'one|');
  });

  test('a cursor where nothing can be taken out stays', () {
    final b = of('|ab\nc|d');
    b.remove(By.letter, false);
    expect(said(b), '|ab\n|d');
    b.remove(By.letter, true);
    expect(said(b), '|b\n|');
  });

  test('two that want the same letters take them once', () {
    final b = of('foo ba|r|');
    b.remove(By.word, false);
    expect(said(b), 'foo |');
    b.undo();
    expect(said(b), 'foo ba|r|');
  });

  test('moves by letters, words, lines and to the ends', () {
    void goes(String from, void Function(Buffer) how, String to) {
      final b = of(from);
      how(b);
      expect(said(b), to, reason: from);
    }

    goes('a|b', (b) => b.move(By.letter, true), 'ab|');
    goes('a\n|b', (b) => b.move(By.letter, false), 'a|\nb');
    goes('[ab]c', (b) => b.move(By.letter, false), '|abc');
    goes('[ab]c', (b) => b.move(By.letter, true), 'ab|c');
    goes('a|b', (b) => b.move(By.letter, true, extend: true), 'a[b]');
    goes('a|bc', (b) => b.move(By.letter, false, extend: true), '{a}bc');
    goes('|foo.bar(x)', (b) => b.move(By.word, true), 'foo|.bar(x)');
    goes('foo  bar|', (b) => b.move(By.word, false), 'foo  |bar');
    goes('foo |\n  bar', (b) => b.move(By.word, true), 'foo \n|  bar');
    goes('  fo|o', (b) => b.move(By.lineEnd, false), '  |foo');
    goes('  |foo', (b) => b.move(By.lineEnd, false), '|  foo');
    goes('f|oo\nx', (b) => b.move(By.lineEnd, true), 'foo|\nx');
    goes('a\nb|c\nd', (b) => b.move(By.all, true), 'a\nbc\nd|');
    goes('a|\nb', (b) => b.move(By.line, false), '|a\nb');
    goes('a\n|b', (b) => b.move(By.line, true), 'a\nb|');
    goes('a|\nb\nc\nd', (b) => b.move(By.page, true, page: 2), 'a\nb\nc|\nd');
  });

  test('keeps its column over short lines, and counts a tab as it looks', () {
    final b = of('abcdef|\nx\nabcdefg\n\tab');
    b.move(By.line, true);
    expect(said(b), 'abcdef\nx|\nabcdefg\n\tab');
    b.move(By.line, true);
    expect(said(b), 'abcdef\nx\nabcdef|g\n\tab');
    b.move(By.line, true);
    expect(said(b), 'abcdef\nx\nabcdefg\n\tab|');
  });

  test('never stands inside a letter of several parts', () {
    const family = '👩‍👩‍👧', e = 'e\u0301';
    final b = Buffer('a.txt', 'x${family}y$e');
    b.move(By.letter, true);
    b.move(By.letter, true);
    expect(b.main.at, 1 + family.length);
    b.move(By.letter, false);
    expect(b.main.at, 1);
    b.placeAt(3);
    expect(b.main.at, 1);
    b.placeAt(b.text.length - 1);
    expect(b.main.at, 2 + family.length);
    b.move(By.all, true);
    b.remove(By.letter, false);
    expect(b.text, 'x${family}y');
    b.move(By.letter, false);
    b.remove(By.letter, false);
    expect(b.text, 'xy');
  });

  test('more cursors: next place, all places, lines above and below', () {
    final b = of('foo bar fo|o\nfoo food');
    b.addNext();
    expect(said(b), 'foo bar [foo]\nfoo food');
    b.addNext();
    expect(said(b), 'foo bar [foo]\n[foo] food');
    b.addNext();
    expect(said(b), 'foo bar [foo]\n[foo] [foo]d');
    // From the top again; then there is none left.
    b
      ..addNext()
      ..addNext();
    expect(said(b), '[foo] bar [foo]\n[foo] [foo]d');
    expect(b.alone(), true);
    expect(b.cursors, hasLength(1));
    b.addAll();
    expect(said(b), '[foo] bar [foo]\n[foo] [foo]d');
    b.write('x');
    expect(b.text, 'x bar x\nx xd');

    final c = of('ab|c\nx\nabc');
    c
      ..addLine(below: true)
      ..addLine(below: true)
      ..addLine(below: true);
    expect(said(c), 'ab|c\nx|\nab|c');
    c.toggleAt(1);
    expect(said(c), 'ab|c\nx|\nab|c'.replaceFirst('ab|c', 'a|b|c'));
    c.toggleAt(1);
    expect(said(c), 'ab|c\nx|\nab|c');
  });

  test('cursors that meet are one', () {
    final b = of('a|b|c');
    b.move(By.letter, true);
    expect(said(b), 'ab|c|');
    b.move(By.letter, true);
    expect(said(b), 'abc|');
    final c = of('[ab]cd|');
    c.move(By.word, false, extend: true);
    expect(said(c), '{abcd}');
  });

  test('a new line goes on where the one before began', () {
    final b = of('  a|b\n\tc|');
    b.newLine();
    expect(said(b), '  a\n  |b\n\tc\n\t|');
    // Not further in than the cursor was.
    final c = of(' |  x');
    c.newLine();
    expect(said(c), ' \n |  x');
  });

  test('Tab writes, and over several lines moves them', () {
    final b = of('  a\nb|');
    b.tab();
    expect(said(b), '  a\nb  |');
    final c = of('  a\n[b\n\nc\n]d');
    c.tab();
    expect(said(c), '  a\n  [b\n\n  c\n]d');
    c.undo();
    expect(said(c), '  a\n[b\n\nc\n]d');
  });

  test('pastes a line for each cursor, else all at each', () {
    final b = of('|a\n|b')..paste('1\r\n2\r\n');
    expect(said(b), '1|a\n2|b');
    final c = of('|a\n|b')..paste('1');
    expect(said(c), '1|a\n1|b');
    final d = of('[ab] [c]');
    expect(d.chosen, 'ab\nc');
    expect(of('a|b').chosen, isNull);
  });

  test('a text from elsewhere changes only what differs', () {
    final b = of('one two| three');
    b.setText('one 2 two three!');
    expect(said(b), 'one 2 t|wo three!');
    b.undo();
    expect(b.text, 'one two three');
    b.setText(b.text);
    expect(b.canUndo, false);
    // While the screen is drawn nobody is told.
    var told = 0;
    b.addListener(() => told++);
    b.follow('x');
    expect((b.text, told), ('x', 0));
  });

  test('whatever is done, its lines are right and all of it goes back', () {
    final r = math.Random(7);
    const some = [
      'a',
      'b ',
      '\n',
      '\n\n  x',
      'é',
      '👩‍👧',
      '\t',
      '',
      'word\nword',
    ];
    for (var round = 0; round < 150; round++) {
      final start = [for (var i = 0; i < r.nextInt(9); i++) some[r.nextInt(8)]];
      final b = Buffer('a.rs', start.join());
      final seen = <String>[b.text];
      for (var i = 0; i < 40; i++) {
        final was = b.text;
        int any() => b.whole(r.nextInt(b.text.length + 1));
        switch (r.nextInt(13)) {
          case 0:
            b.place([
              for (var n = 0; n < 1 + r.nextInt(4); n++) Cursor(any(), any()),
            ]);
          case 1 || 2:
            b.write(some[r.nextInt(some.length)]);
          case 3:
            b.newLine();
          case 4:
            b.tab();
          case 5:
            b.remove(By.values[r.nextInt(4)], r.nextBool());
          case 6:
            b.paste(some[r.nextInt(some.length)] * 2);
          case 7:
            b.addNext();
          case 8:
            b.addLine(below: r.nextBool());
          case 9:
            b.undo();
          case 10:
            b.redo();
          case 11:
            b.setText(was.replaceAll('a', 'bb'));
          default:
            b.move(
              By.values[r.nextInt(By.values.length)],
              r.nextBool(),
              extend: r.nextBool(),
              page: 3,
            );
        }
        sound(b);
        if (b.text != was) seen.add(b.text);
      }
      final end = b.text;
      while (b.canUndo) {
        b.undo();
        sound(b);
      }
      expect(b.text, seen.first);
      while (b.canRedo) {
        b.redo();
        sound(b);
      }
      expect(seen, contains(b.text));
      expect(end, isNotNull);
    }
  });

  test('colours of a line follow from the lines above, however written', () {
    final r = math.Random(3);
    const some = ['/*', '*/', '"', r'\"', '//', '\n', 'fn ', '1 ', "'a'", 'x'];
    for (var round = 0; round < 200; round++) {
      final b = Buffer(
        'a.rs',
        [for (var i = 0; i < 12; i++) some[r.nextInt(some.length)]].join(),
      );
      for (var i = 0; i < 6; i++) {
        b
          ..partsOf(r.nextInt(b.lines))
          ..placeAt(r.nextInt(b.text.length + 1))
          ..write(some[r.nextInt(some.length)]);
        final all = <Part>[
          for (var n = 0; n < b.lines; n++)
            for (final (a, e, w) in b.partsOf(n)!)
              (b.startOf(n) + a, b.startOf(n) + e, w),
        ];
        expect(all, codeParts('a.rs', b.text), reason: b.text);
      }
    }
  });

  test('colours over several lines', () {
    String parts(String path, String text) => [
      for (final (a, b, w) in codeParts(path, text))
        '$w:${text.substring(a, b)}',
    ].join(' ');
    expect(
      parts('a.rs', 'a /* b\nfn */ fn'),
      'remark:/* b remark:fn */ word:fn',
    );
    expect(
      parts('a.rs', 'let s = "a\n// b"; 1'),
      'word:let text:"a text:// b" number:1',
    );
    expect(parts('a.py', '"""a\nif"""\nif'), 'text:"""a text:if""" word:if');
    // Elsewhere an open quote is a mistake in its own line.
    expect(parts('a.dart', 'x = "a\nfor'), 'word:for');
    expect(parts('a.js', '`a\nb` 1'), 'text:`a text:b` number:1');
  });

  test('the way back does not grow without end', () {
    final b = Buffer('a.txt', '');
    final big = 'x' * (6 << 20);
    for (var i = 0; i < 5; i++) {
      b
        ..setText('')
        ..setText('$i$big');
    }
    var n = 0;
    while (b.canUndo) {
      b.undo();
      n++;
    }
    expect(n, inInclusiveRange(1, 4));
  });

  test('the way back counts cursors too', () {
    final b = Buffer('a.txt', 'a\n' * cursorsMax)..addAll();
    expect(b.cursors, hasLength(cursorsMax));
    for (var i = 0; i < 60; i++) {
      b
        ..write('$i')
        ..place(b.cursors);
    }
    var n = 0;
    while (b.canUndo) {
      b.undo();
      n++;
    }
    expect(n, inInclusiveRange(1, 59));
  });

  test('never more cursors than can be written at', () {
    final b = Buffer('a.txt', 'a\n' * (cursorsMax + 50))
      ..place([for (var i = 0; i < cursorsMax + 50; i++) Cursor.on(i * 2)]);
    expect(b.cursors, hasLength(cursorsMax));
    expect(b.cursors, contains(b.main));
  });

  test('line ends of both kinds: one step over each, and none is halved', () {
    final b = Buffer('a.txt', 'ab\r\ncd\nef');
    b.placeAt(0);
    b.move(By.lineEnd, true);
    expect(b.main.at, 2);
    b.move(By.letter, true);
    expect(b.main.at, 4);
    b.move(By.letter, false);
    expect(b.main.at, 2);
    b.placeAt(3);
    expect(b.main.at, 2);
    b.move(By.word, true);
    expect(b.main.at, 4);
    b.move(By.word, false);
    expect(b.main.at, 2);
    // Down to a place past the end of a line is its end.
    b
      ..placeAt(7)
      ..move(By.letter, true)
      ..move(By.line, false)
      ..move(By.line, false);
    expect(b.main.at, lessThanOrEqualTo(2));
    b
      ..placeAt(4)
      ..remove(By.letter, false);
    expect(b.text, 'abcd\nef');
  });

  test('what is taken out at one cursor is not taken again at the next', () {
    final b = of('foo ba|r b|az');
    b.remove(By.lineEnd, false);
    expect(said(b), '|az');
    b.undo();
    b.remove(By.lineEnd, true);
    expect(said(b), 'foo ba|');
    // An input method takes back more than there is.
    final c = of('a|b|');
    c.write('x', back: 5);
    expect(said(c), 'x|x|');
  });

  test('a text from elsewhere leaves no cursor inside a letter', () {
    final b = Buffer('a.txt', 'abcd')..placeAt(2);
    b.setText('a👍👍d');
    expect(b.main.at, b.whole(b.main.at));
  });

  test('a remark opened far up colours all below it, and closed again', () {
    final b = Buffer('a.rs', '${'fn a() {}\n' * 3000}end');
    expect(b.partsOf(2999), hasLength(1));
    b
      ..placeAt(0)
      ..write('/*');
    expect(b.partsOf(2999), [(0, 9, 'remark')]);
    b.undo();
    expect(b.partsOf(2999), [(0, 2, 'word')]);
    // Out of time it says so, and knows more the next time.
    final c = Buffer('a.rs', 'fn a() {}\n' * 300000);
    expect(c.partsOf(299000, most: Duration.zero), isNull);
    var asked = 0;
    while (c.partsOf(299000, most: const Duration(microseconds: 1)) == null) {
      asked++;
    }
    expect(asked, greaterThan(0));
  });

  test('no key leaves a cursor between the two letters of a line end', () {
    final r = math.Random(7);
    const some = ['\r\n', '\r\n', '\n', 'ab', ' ', '\t', '.'];
    void sees(Buffer b, Object why) {
      for (final c in b.cursors) {
        for (final at in [c.base, c.at]) {
          expect(
            at > 0 &&
                at < b.text.length &&
                b.text[at] == '\n' &&
                b.text[at - 1] == '\r',
            false,
            reason: '$why: ${b.cursors} in ${b.text.codeUnits}',
          );
        }
      }
    }

    for (var round = 0; round < 300; round++) {
      final b = Buffer(
        'a.txt',
        [for (var i = 0; i < 9; i++) some[r.nextInt(some.length)]].join(),
      )..placeAt(0);
      for (var i = 0; i < 25; i++) {
        final by = By.values[r.nextInt(By.values.length)];
        final forward = r.nextBool();
        final pairs = '\r\n'.allMatches(b.text).length;
        final ends = '\n'.allMatches(b.text).length;
        switch (r.nextInt(6)) {
          case 0:
            b.goto((line: r.nextInt(b.lines) + 1, n: i, whole: r.nextBool()));
          case 1:
            final (x, y) = b.wordAt(r.nextInt(b.text.length + 1));
            b.place([Cursor(x, y)]);
          case 2:
            b
              ..place([Cursor.on(b.main.at)])
              ..write('x');
            // No line end lost its half.
            expect('\r\n'.allMatches(b.text).length, pairs);
          case 3:
            b.remove(by, forward);
            expect(
              ends - '\n'.allMatches(b.text).length,
              greaterThanOrEqualTo(pairs - '\r\n'.allMatches(b.text).length),
              reason: '$by $forward left half a line end',
            );
          default:
            b.move(by, forward, extend: r.nextBool(), page: 2);
        }
        sees(b, '$by $forward');
      }
    }
  });

  test('taking back and again follows the cursor that was followed', () {
    final b = Buffer('a.txt', 'a b c')
      ..place([
        const Cursor(0, 1),
        const Cursor(2, 3),
        const Cursor(4, 5),
      ], main: 1)
      ..write('xx');
    expect(b.main.at, 5);
    b.undo();
    expect(b.main, const Cursor(2, 3));
    b.redo();
    expect(b.main.at, 5);
  });

  test('a cursor past the end of the text is at its end', () {
    final b = Buffer('a.txt', 'ab')..place([const Cursor(23, 1)]);
    expect(b.main, const Cursor(2, 1));
    b.write('x');
    expect(b.text, 'ax');
  });
}
