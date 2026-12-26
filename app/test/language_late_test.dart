// Language help when things do not wait for each other: answers that come
// late, a file or text that changed meanwhile, a list nobody sees any more.
import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/language_model.dart';
import 'package:sc_app/language_source.dart';
import 'package:sc_app/language_view.dart';

import 'common.dart';
import 'language_test.dart'
    show at, errors, item, of, problem, settle, spot, state, toys;

Json list(List<Json> items, {int word = 1}) => {
  'server': 'toy',
  'word': word,
  'all': true,
  'items': items,
};

/// One completion for the word at [word].
Json forest([int word = 1]) =>
    list([item(0, 'forest', from: word)], word: word);

Json also(List<int> from, List<int> to, String text) => {
  'also': [
    {'from': from, 'to': to, 'text': text},
  ],
};

String textOf(AppModel m) => m.code.doc!.text;

Future<void> enter(WidgetTester t) => press(t, LogicalKeyboardKey.enter);
Future<void> complete(WidgetTester t) =>
    press(t, LogicalKeyboardKey.space, control: true);
Future<void> inText(WidgetTester t) async {
  t.state<CodeEditorState>(find.byType(CodeEditor)).focus.requestFocus();
  await t.pumpAndSettle();
}

/// Holds back the answers to [what] until the function it gives is called.
Future<void> Function() holdBack(
  WidgetTester t,
  FakeLanguageLink link,
  String what,
) {
  final wait = link.late[what] = Completer<void>();
  return () async {
    link.late.clear();
    wait.complete();
    await settle(t);
  };
}

void main() {
  testWidgets('a list goes with its file and with the screen', (t) async {
    final (m, _) = await toys(
      t,
      'fo\nx\n',
      answers: {'complete': (_) => forest()},
    );
    await m.code.open('b.toy');
    await settle(t);
    at(t, 3);
    m.code.show('a.toy');
    await settle(t);
    at(t, 2);
    await complete(t);
    expect(m.code.language.popup, isA<Choices>());
    await tap(t, 'open:b.toy');
    await settle(t);
    expect(m.code.language.popup, isNull);
    await inText(t);
    await enter(t);
    expect(textOf(m), 'one\n\ntwo\n');

    m.code.show('a.toy');
    await settle(t);
    await inText(t);
    await complete(t);
    expect(m.code.language.popup, isA<Choices>());
    await m.show(Screen.changes);
    await settle(t);
    await m.show(Screen.code);
    await settle(t);
    sameAsDump(t, m);
    await inText(t);
    await enter(t);
    expect(textOf(m), 'fo\n\nx\n');
    await settle(t);
  });

  testWidgets('a list goes when another text comes in from the disk', (
    t,
  ) async {
    final (m, _) = await toys(
      t,
      'foo.ba\nx\n',
      answers: {
        'complete': (_) => list([item(0, 'bar', from: 5)], word: 5),
      },
    );
    at(t, 6);
    await complete(t);
    expect(m.code.language.popup, isA<Choices>());
    (m.code.source as FakeCodeSource).texts['a.toy'] = 'wfoo.ba\nx\n';
    await m.code.refresh();
    await settle(t);
    expect(m.code.language.popup, isNull);
    await enter(t);
    expect(textOf(m), 'wfoo.ba\n\nx\n');
    await settle(t);
  });

  testWidgets('what is written before a file is known is told', (t) async {
    final (m, link) = await toys(t, 'one\n');
    final go = holdBack(t, link, 'open');
    await m.code.open('b.toy');
    await t.pump(const Duration(milliseconds: 300));
    await inText(t);
    await write(t, 'abc');
    await t.pump(const Duration(milliseconds: 500));
    await go();
    await t.pump(const Duration(seconds: 2));
    final told = of(link, 'change').last! as Json;
    expect((told['path'], told['text']), ('b.toy', textOf(m)));
  });

  testWidgets('a late answer moves nobody', (t) async {
    final (m, link) = await toys(
      t,
      'one two\n\n',
      answers: {
        'definition': (_) => {
          'places': [
            {
              'path': 'b.toy',
              'from': [2, 1],
              'to': [2, 4],
              'outside': false,
            },
          ],
        },
        'hover': (_) => {
          'parts': [
            {'code': true, 'text': 'about a'},
          ],
        },
        'complete': (_) => forest(),
      },
    );
    await m.code.open('c.txt');
    m.code.show('a.toy');
    await settle(t);
    await inText(t);
    for (final (what, k) in [
      ('definition', LogicalKeyboardKey.f12),
      ('hover', LogicalKeyboardKey.keyI),
    ]) {
      final go = holdBack(t, link, what);
      await press(t, k, control: what == 'hover');
      m.code.show('c.txt');
      await settle(t);
      await go();
      expect((m.code.current, m.code.language.popup), ('c.txt', null));
      m.code.show('a.toy');
      await settle(t);
      await inText(t);
    }
    // Escape, or going elsewhere, while a list is asked for.
    at(t, 8);
    var go = holdBack(t, link, 'complete');
    await write(t, 'f');
    await press(t, LogicalKeyboardKey.escape);
    await go();
    expect(m.code.language.popup, isNull);
    go = holdBack(t, link, 'complete');
    await write(t, 'o');
    at(t, 10);
    await go();
    expect(m.code.language.popup, isNull);
  });

  testWidgets('a slow answer about one word is no answer to the next', (
    t,
  ) async {
    final (m, link) = await toys(
      t,
      '\n',
      answers: {'complete': (_) => forest(4)},
    );
    final go = holdBack(t, link, 'complete');
    await write(t, 'if fo');
    await go();
    expect(of(link, 'complete'), hasLength(2));
    expect(m.code.language.popup, isA<Choices>());
  });

  testWidgets('what is out of sight comes into sight, or takes no key', (
    t,
  ) async {
    final (m, link) = await toys(
      t,
      '${'one two\n' * 400}fo',
      answers: {'complete': (_) => forest()},
    );
    link.say(errors('a.toy', [problem(300, 1, 4, 'far away')]));
    await settle(t);
    await press(t, LogicalKeyboardKey.f8);
    await settle(t);
    expect(find.textContaining('far away'), findsOneWidget);
    sameAsDump(t, m);
    final b = written(t);
    b.place([const Cursor.on(0)]);
    await settle(t);
    b.place([Cursor.on(b.text.length)], show: false);
    await settle(t);
    await complete(t);
    await settle(t);
    expect(find.text('forest'), findsOneWidget);
    await enter(t);
    expect(textOf(m), endsWith('\nforest'));
  });

  group('what a completion needs elsewhere', () {
    Future<(AppModel, FakeLanguageLink)> with_(
      WidgetTester t,
      String text, {
      int word = 1,
      Json? needs,
    }) => toys(
      t,
      text,
      answers: {
        'complete': (_) => forest(word),
        'pick': (_) => needs ?? also([1, 1], [1, 1], 'use forest;\n'),
      },
    );

    testWidgets('is not written once it is taken back', (t) async {
      final (m, link) = await with_(t, 'fo\nx\n');
      at(t, 2);
      await complete(t);
      final go = holdBack(t, link, 'pick');
      await enter(t);
      await press(t, LogicalKeyboardKey.keyZ, control: true);
      await go();
      expect(textOf(m), 'fo\nx\n');
      expect(written(t).canRedo, isTrue);
    });

    testWidgets('is written when someone writes on meanwhile', (t) async {
      final (m, link) = await with_(t, 'x\nfo\n');
      at(t, 4);
      await complete(t);
      final go = holdBack(t, link, 'pick');
      await enter(t);
      await write(t, '();');
      await go();
      expect(textOf(m), 'use forest;\nx\nforest();\n');
    });

    testWidgets('is written with several cursors', (t) async {
      final (m, _) = await with_(t, 'fo\nfo\n');
      written(t).place([const Cursor.on(2), const Cursor.on(5)]);
      await complete(t);
      await enter(t);
      await settle(t);
      expect(textOf(m), 'use forest;\nforest\nforest\n');
    });

    testWidgets('can be in the same line', (t) async {
      final (m, _) = await with_(
        t,
        'x\np.fo\n',
        word: 3,
        needs: also([2, 2], [2, 3], '->'),
      );
      at(t, 6);
      await complete(t);
      await enter(t);
      await settle(t);
      expect(textOf(m), 'x\np->forest\n');
    });

    testWidgets('is said to be missing when it cannot be', (t) async {
      final (m, _) = await with_(
        t,
        'FO\nx\n',
        needs: also([1, 1], [1, 2], 'F'),
      );
      at(t, 2);
      await complete(t);
      await enter(t);
      await settle(t);
      expect(textOf(m), 'forest\nx\n');
      expect(m.code.language.said, contains('is not'));
    });
  });

  testWidgets('a completion takes the place of what is chosen in the word', (
    t,
  ) async {
    final (m, _) = await toys(
      t,
      'foob\n',
      answers: {
        'complete': (_) => list([item(0, 'foobar')]),
      },
    );
    written(t).place([const Cursor(2, 4)]);
    await complete(t);
    await enter(t);
    await settle(t);
    expect(textOf(m), 'foobar\n');
  });

  testWidgets('the mouse goes on saying what a name is', (t) async {
    final (_, link) = await toys(
      t,
      'fo two\n${'\n' * 12}last\n',
      answers: {
        'complete': (_) => forest(),
        'hover': (q) => {
          'parts': [
            {'code': true, 'text': 'at ${q['column']}'},
          ],
        },
      },
    );
    at(t, 2);
    await complete(t);
    final mouse = await t.createGesture(kind: PointerDeviceKind.mouse);
    addTearDown(mouse.removePointer);
    await mouse.addPointer(location: const Offset(5, 5));
    await mouse.moveTo(t.getCenter(find.text('forest')));
    await t.pumpAndSettle();
    await mouse.down(t.getCenter(find.text('forest')));
    await mouse.up();
    await settle(t);
    Future<void> rest(int offset) async {
      await mouse.moveTo(spot(t, offset));
      await t.pump(const Duration(seconds: 1));
      await settle(t);
    }

    await rest(8);
    expect(find.text('at 9'), findsOneWidget);
    await mouse.moveTo(t.getCenter(find.text('at 9')));
    await t.pump(const Duration(seconds: 1));
    await press(t, LogicalKeyboardKey.escape);
    expect(find.text('at 9'), findsNothing);
    await rest(1);
    expect(of(link, 'hover'), hasLength(2));
  });

  testWidgets('a list is scrolled by touch, and not by the other button', (
    t,
  ) async {
    final (m, _) = await toys(
      t,
      'f\n',
      answers: {
        'complete': (_) => list([for (var i = 0; i < 60; i++) item(i, 'f$i')]),
      },
    );
    at(t, 1);
    await complete(t);
    final g = await t.startGesture(t.getCenter(id('completion:3')));
    for (var i = 0; i < 6; i++) {
      await g.moveBy(const Offset(0, -15));
      await t.pump(const Duration(milliseconds: 16));
    }
    await g.up();
    await t.tap(
      id('completion:5'),
      buttons: kSecondaryButton,
      kind: PointerDeviceKind.mouse,
    );
    await settle(t);
    expect(textOf(m), 'f\n');
    expect(m.code.language.popup, isA<Choices>());
  });

  testWidgets('a list belongs to the text and stays by its word', (t) async {
    final (m, _) = await toys(
      t,
      'one\nfo\n',
      size: const Size(500, 600),
      answers: {'complete': (_) => forest()},
    );
    final help = m.code.language;
    void close() {
      final word = t
          .state<CodeEditorState>(find.byType(CodeEditor))
          .placeOf(help.popup!.at)!;
      final box = t.getRect(id('completion:0'));
      final gap = box.top > word.top
          ? box.top - word.bottom
          : word.top - box.bottom;
      expect(gap, inInclusiveRange(0, 12));
    }

    at(t, 6);
    await complete(t);
    close();
    final page = find
        .ancestor(
          of: find.byType(CodeEditor),
          matching: find.byType(Scrollable),
        )
        .first;
    t.state<ScrollableState>(page).position.jumpTo(40);
    await settle(t);
    if (help.popup != null) close();
    await press(t, LogicalKeyboardKey.keyF, control: true);
    expect(help.popup, isNull);
    await complete(t);
    expect(help.popup, isNull);
    await press(t, LogicalKeyboardKey.escape);
    await settle(t);
  });

  testWidgets('Alt+Left in a text box is of that box', (t) async {
    final (m, _) = await toys(
      t,
      'one\nfo\n',
      answers: {
        'definition': (_) => {
          'places': [
            {
              'path': 'b.toy',
              'from': [2, 1],
              'to': [2, 4],
              'outside': false,
            },
          ],
        },
      },
    );
    await press(t, LogicalKeyboardKey.f12);
    await settle(t);
    expect(m.code.current, 'b.toy');
    final command = find.descendant(
      of: id('command'),
      matching: find.byType(EditableText),
    );
    await t.ensureVisible(command);
    await t.tap(command);
    await t.pumpAndSettle();
    await press(t, LogicalKeyboardKey.arrowLeft, alt: true);
    expect(m.code.current, 'b.toy');
  });

  testWidgets('errors are counted and found where they are now', (t) async {
    final (m, link) = await toys(t, 'one\ntwo\nthree\nfour\n');
    link.say(errors('a.toy', [problem(3, 1, 6, 'bad three')]));
    await settle(t);
    at(t, 0);
    await write(t, '\n\n\n');
    await settle(t);
    await tap(t, 'problems');
    await tap(t, 'problem:0');
    final b = written(t);
    expect(b.line(b.lineAt(b.main.at)), 'three');
    final dump = (m.dumpState()['language']! as Json)['problems']! as List;
    expect((dump.single as Json)['line'], 6);
    b.change([Edit(b.text.indexOf('three'), 'three', '')]);
    await settle(t);
    expect(m.code.language.counted, isEmpty);
  });

  testWidgets('a list ends with its server, a question with its file', (
    t,
  ) async {
    final (m, link) = await toys(
      t,
      'f\n',
      answers: {'complete': (_) => forest()},
    );
    at(t, 1);
    await complete(t);
    link.say(state('ended', 'it fell'));
    await settle(t);
    expect(m.code.language.popup, isNull);
    link.say(state('off'));
    await settle(t);
    await tap(t, 'language-ask');
    await m.code.open('c.txt');
    await settle(t);
    expect(id('language-later'), findsNothing);
    sameAsDump(t, m);
  });

  test('a completion at cursors that are close together', () {
    final b = Buffer('a', 'abab')
      ..place([const Cursor.on(2), const Cursor.on(3), const Cursor.on(4)]);
    b.put('X', back: 2, on: 2);
    expect(b.text, isNotEmpty);
    b.undo();
    expect(b.text, 'abab');
  });

  testWidgets('the popup is nowhere when its place is not', (t) async {
    final (m, _) = await toys(
      t,
      'fo\n',
      answers: {'complete': (_) => forest()},
    );
    at(t, 2);
    await complete(t);
    expect(find.byType(LanguagePopup), findsOneWidget);
    m.code.language.close();
    await settle(t);
    expect(find.byType(LanguagePopup), findsNothing);
  });
}
