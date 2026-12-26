// Finding and replacing in the open file, without widgets.
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/finder.dart';

(Buffer, Search) of(String text, Wanted w, {String to = ''}) {
  final b = Buffer('a.txt', text);
  final f = Search(pause: Duration.zero)
    ..follow(b)
    ..isOpen = true
    ..to = to
    ..want(w);
  addTearDown(f.dispose);
  return (b, f);
}

List<String> all(Buffer b, Search f) => [
  for (final (x, y) in f.found) b.text.substring(x, y),
];

void main() {
  test('finds text: any case, the same case, whole words', () {
    const text = 'Foo foo food _foo foo.';
    expect(of(text, const Wanted('foo')).$2.found, hasLength(5));
    expect(of(text, const Wanted('foo', sameCase: true)).$2.found, [
      (4, 7),
      (8, 11),
      (14, 17),
      (18, 21),
    ]);
    expect(of(text, const Wanted('foo', words: true)).$2.found, [
      (0, 3),
      (4, 7),
      (18, 21),
    ]);
    // Letters of a pattern mean themselves here.
    expect(of('a.b axb', const Wanted('a.b')).$2.found, [(0, 3)]);
    expect(of('a-b', const Wanted('a-b', words: true)).$2.found, [(0, 3)]);
    expect(of('x', const Wanted('')).$2.words, '');
    expect(of('x', const Wanted('y')).$2.words, 'Not in this file');
  });

  test('goes round, both ways, and says where it is', () async {
    final (b, f) = of('a b a b a', const Wanted('a'));
    expect(f.words, '3 found');
    await f.go();
    expect((f.current, f.words, b.chosen), (1, '1 of 3', 'a'));
    await f.go();
    await f.go();
    expect(f.current, 3);
    await f.go();
    expect(f.current, 1);
    await f.go(back: true);
    expect(f.current, 3);
    await f.go(back: true);
    expect(f.current, 2);
    // From where the cursor is.
    b.placeAt(7);
    expect(f.current, 0);
    await f.go();
    expect(b.main.start, 8);
  });

  test('follows what is typed, and another file', () {
    final (b, f) = of('a', const Wanted('a'));
    b
      ..placeAt(0)
      ..write('ba');
    expect(f.found, [(1, 2), (2, 3)]);
    f.follow(Buffer('c', 'xxa'));
    expect(f.found, [(2, 3)]);
    b.write('a');
    expect(f.found, [(2, 3)]);
    f.close();
    expect(f.found, isEmpty);
  });

  test('replaces one after the other, never what was not shown', () async {
    final (b, f) = of('a a a', const Wanted('a'), to: 'bb');
    await f.replace();
    expect((b.text, f.current), ('a a a', 1));
    await f.replace();
    expect((b.text, b.main), ('bb a a', const Cursor(3, 4)));
    await f.replace();
    await f.replace();
    expect(b.text, 'bb bb bb');
    b.undo();
    expect(b.text, 'bb bb a');
  });

  test('replaces all in one step, also with what it looks for in it', () async {
    final (b, f) = of('a b a', const Wanted('a'), to: 'aa');
    await f.replaceAll();
    expect(
      (b.text, f.words),
      ('aa b aa', 'Replaced 2. Ctrl+Z brings them back.'),
    );
    b.undo();
    expect((b.text, b.canUndo), ('a b a', false));
  });

  test('patterns: groups, line ends, and what is wrong with one', () async {
    final (b, f) = of(
      'fn a()\nfn b()',
      const Wanted(r'^fn (\w)', pattern: true),
      to: r'pub\t$1$$$&$9',
    );
    await f.ready;
    expect(all(b, f), ['fn a', 'fn b']);
    await f.go();
    await f.replace();
    expect(b.text, 'pub\ta\$fn a\$9()\nfn b()');
    b.undo();
    await f.replaceAll();
    expect(b.text, 'pub\ta\$fn a\$9()\npub\tb\$fn b\$9()');

    final (_, g) = of('x', const Wanted('(', pattern: true));
    expect(g.words, startsWith('That pattern does not work'));
    await g.go();
    await g.replaceAll();
    // An empty find is none: it could not be shown.
    final (_, h) = of('abc', const Wanted('x*', pattern: true));
    await h.ready;
    expect(h.found, isEmpty);
  });

  test('a pattern that never ends is given up', () async {
    final (_, f) = of('${'a' * 60}!', const Wanted(r'(a+)+$', pattern: true));
    expect(f.words, 'Looking…');
    final t = Stopwatch()..start();
    await f.ready;
    expect(f.words, 'Looking for that pattern takes too long.');
    expect(t.elapsed, lessThan(const Duration(seconds: 8)));
  });

  test('of very many the first are marked, and all are replaced', () async {
    final (b, f) = of('a ' * (foundMax + 5), const Wanted('a'), to: 'b');
    expect((f.found.length, f.more), (foundMax, true));
    expect(f.words, 'more than $foundMax found');
    await f.chooseAll();
    expect(b.cursors, hasLength(cursorsMax));
    await f.replaceAll();
    expect(b.text, 'b ' * (foundMax + 5));
  });

  test('a long file is looked through after a pause in typing', () async {
    final (b, f) = of('${'x ' * 200000}end', const Wanted('end'));
    expect((f.looking, f.found.length), (true, 0));
    b
      ..placeAt(0)
      ..write('end ');
    await f.ready;
    expect(f.found, hasLength(2));
    b.write('end ');
    // Asked for while it is not known yet.
    await f.go();
    expect(f.found, hasLength(3));
    expect(b.chosen, 'end');
  });

  test('a cursor at each', () async {
    final (b, f) = of('a b a', const Wanted('a'));
    await f.chooseAll();
    b.write('c');
    expect(b.text, 'c b c');
  });

  test('finds whole letters and words of any language, and nothing empty', () {
    expect(of('größe größ', const Wanted('größ', words: true)).$2.found, [
      (6, 10),
    ]);
    // Half of a letter is not one: 👍 and 👎 begin alike.
    final half = '👍'.substring(0, 1);
    expect(of('👍 👎', Wanted(half)).$2.found, isEmpty);
  });

  test('a pattern may hold a backslash too many', () async {
    final (_, f) = of('a-b', const Wanted(r'a\-b', pattern: true));
    await f.ready;
    expect(f.wrong, isNull);
    expect(f.found, [(0, 3)]);
    final (b, g) = of('axb', const Wanted('x*', pattern: true), to: '-');
    await g.ready;
    await g.replaceAll();
    expect(b.text, 'a-b');
  });

  test('an answer about what is no longer looked for is not taken', () async {
    final (b, f) = of('a b', const Wanted('a+', pattern: true));
    final first = f.ready;
    f.want(const Wanted('b+', pattern: true));
    await first;
    expect(all(b, f), ['b']);
    // Nor one about a text that is another by now.
    f.want(const Wanted('c+', pattern: true));
    b
      ..placeAt(3)
      ..write('ccc');
    await f.ready;
    expect(f.found, [(3, 6)]);
    f.want(const Wanted('b', pattern: true));
    f.close();
    await f.ready;
    expect(f.found, isEmpty);
    expect(f.looking, false);
  });

  test('nothing is replaced in a text that changed meanwhile', () async {
    final (b, f) = of('a a', const Wanted('a', pattern: true), to: 'b');
    await f.ready;
    final going = f.replaceAll();
    await Future<void>.delayed(Duration.zero);
    b
      ..placeAt(0)
      ..write('x');
    await going;
    expect((b.text, f.done), ('xa a', null));
  });

  test('says that it looks again when the text is another one', () {
    final (b, f) = of('a a', const Wanted('a'));
    b.follow('a');
    f.follow(b);
    expect(f.found, [(0, 1)]);
  });

  test('what was taken stays taken while it is only written on', () {
    final (b, f) = of('pass.word', const Wanted(''));
    b.place([const Cursor(0, 9)]);
    f.open();
    expect((f.taken, f.wanted.what), (true, 'pass.word'));
    f.want(const Wanted('pass.wordx'));
    expect(f.taken, true);
    f.want(const Wanted('s.wordx'));
    expect(f.taken, true);
    f.want(const Wanted('mine'));
    expect(f.taken, false);
  });

  test('what was taken means itself, as a pattern too', () async {
    final (b, f) = of('a.b axb', const Wanted(''));
    b.place([const Cursor(0, 3)]);
    f
      ..open()
      ..turn();
    await f.ready;
    expect(f.wanted.what, r'a\.b');
    expect(f.found, [(0, 3)]);
    f.turn();
    expect(f.wanted.what, 'a.b');
    // What someone wrote stays as they wrote it.
    f
      ..want(const Wanted('q.'))
      ..turn();
    expect((f.wanted.what, f.wanted.pattern), ('q.', true));
  });
}
