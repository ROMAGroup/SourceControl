// The rows of a diff, without a screen.
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/diff.dart';
import 'package:sc_app/model.dart';
import 'package:sc_app/parts.dart';
import 'package:sc_app/sc_source.dart';
import 'package:sc_app/theme.dart';

String patch(String hunks) => '--- a/f\n+++ b/f\n$hunks';

List<String> rows(String hunks) => [
  for (final l in parseDiff(patch(hunks)))
    '${l.before ?? '.'} ${l.after ?? '.'} ${l.mark}${l.text}',
];

void main() {
  test('lines are numbered in both files, and gaps between parts show', () {
    expect(rows('@@ -3,2 +3,2 @@\n a\n-b\n+B\n@@ -9,1 +9,2 @@\n c\n+d\n'), [
      '. .  ',
      '3 3  a',
      '4 . -b',
      '. 4 +B',
      '. .  ',
      '9 9  c',
      '. 10 +d',
    ]);
    // A part that starts at the top has nothing above it.
    expect(rows('@@ -1,0 +1,1 @@\n+new\n'), ['. 1 +new']);
    expect(parseDiff(''), isEmpty);
  });

  test('lines that look like a header are lines', () {
    expect(rows('@@ -1,2 +1,1 @@\n--- a/x\n-@@ -1 +1 @@\n+++ b/x\n'), [
      '1 . --- a/x',
      '2 . -@@ -1 +1 @@',
      '. 1 +++ b/x',
    ]);
  });

  test('a missing line end is said on its line', () {
    expect(rows('@@ -1,1 +1,1 @@\n-a\n\\ No newline at end of file\n+a\n'), [
      '1 . -a (no line end)',
      '. 1 +a',
    ]);
  });

  test('the part that differs is found, whole characters only', () {
    (int, int)? part(String a, String b, {bool added = true}) {
      final l = parseDiff(patch('@@ -1,1 +1,1 @@\n-$a\n+$b\n'));
      return l[added ? 1 : 0].changed;
    }

    expect(part('x = 1.5;', 'x = 1.8;'), (6, 7));
    expect(part('call(a)', 'call(a, b)'), (6, 9));
    expect(part('call(a)', 'call(a, b)', added: false), isNull);
    // Two emoji that share their first half.
    expect(part('ok 😀 ok', 'ok 😁 ok'), (3, 5));
    expect(part('nothing alike', '123'), isNull);
    // Two gone and one come: which replaced which is a guess, so none.
    final l = parseDiff(patch('@@ -1,2 +1,1 @@\n-aa\n-ab\n+ac\n'));
    expect(l.map((l) => l.changed), everyElement(isNull));
  });

  test('what cannot be seen is named', () {
    // The trick of CVE-2021-42574: text that shows in another order.
    expect(plain('if admin\u202E'), 'if admin<U+202E>');
    expect(plain('a\u200Bb\u0007'), 'a<U+200B>b<U+0007>');
    expect(plain('naïve 日本語 👩‍🚀'), 'naïve 日本語 👩‍🚀');
    // Letters nobody sees, and joiners where there is nothing to join.
    for (final c in [0xE0061, 0x3164, 0x180E, 0x2800, 0x200D, 0xFE0F]) {
      final name = '<U+${c.toRadixString(16).toUpperCase()}>';
      expect(plain('a${String.fromCharCode(c)}b'), 'a${name}b');
    }
    expect(plain('❤️ क्‍ष'), '❤️ क्‍ष');
    expect(shownLine('\tx\ty'), '    x   y');
    expect(shownLine('a\r'), 'a');
    // Only the line end changed: without a word both lines look the same.
    expect(rows('@@ -1,1 +1,1 @@\n-a\r\n+a\n'), ['1 . -a <CR>', '. 1 +a']);
  });

  test('a very long line is cut and says so', () {
    final s = shownLine('x' * 5000);
    expect(s, endsWith('x … 3000 more characters'));
    expect(s.length, lessThan(2100));
    expect(shownLine('${'x' * 1999}😀😀'), contains('… 4 more'));
  });

  test('times are said the short way', () {
    final now = DateTime(2026, 12, 23, 12);
    int back(Duration d) => now.subtract(d).millisecondsSinceEpoch ~/ 1000;
    expect(ago(back(const Duration(seconds: 20)), now), 'just now');
    expect(ago(back(const Duration(minutes: 59)), now), '59 min ago');
    expect(ago(back(const Duration(hours: 23)), now), '23 h ago');
    expect(ago(back(const Duration(days: 1)), now), '1 day ago');
    expect(ago(back(const Duration(days: 6)), now), '6 days ago');
    expect(ago(back(const Duration(days: 7)), now), '2026-12-16');
    // A clock that is behind is no reason for "-3 h ago".
    expect(ago(back(const Duration(hours: -3)), now), 'just now');
    expect(when(back(const Duration(hours: 3))), '2026-12-23 09:00');
  });

  test('a folder as Windows says it becomes one that programs can use', () {
    expect(plainFolder(r'\\?\C:\games\one'), r'C:\games\one');
    expect(plainFolder(r'\\?\UNC\nas\games'), r'\\nas\games');
    expect(plainFolder('/home/sam/one'), '/home/sam/one');
    expect(plainFolder(null), isNull);
    expect(nameOf(r'C:\games\one'), 'one');
    expect(nameOf('/home/sam/one/'), 'one');
    expect(nameOf('/'), '/');
  });

  test('code is in a font each system really has', () {
    addTearDown(() => debugDefaultTargetPlatformOverride = null);
    String on(TargetPlatform p) {
      debugDefaultTargetPlatformOverride = p;
      return mono;
    }

    expect(on(TargetPlatform.linux), 'monospace');
    expect(on(TargetPlatform.windows), 'Consolas');
    expect(on(TargetPlatform.macOS), 'Menlo');
  });
}
