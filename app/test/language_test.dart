// What language servers say, in the editor: the question before one starts,
// errors, names, definitions and what could come next.
import 'dart:async';

import 'package:flutter/gestures.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart' show SizedBox;
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/language_model.dart';
import 'package:sc_app/language_source.dart';
import 'package:sc_app/language_view.dart';

import 'common.dart';

const question = [
  'Start toy for this project? It is the program /bin/toy.',
  'It can run parts of this project.',
];

Json server({bool on = true, String? path = '/bin/toy', bool sandbox = true}) =>
    {
      'name': 'toy',
      'about': 'Toys',
      'path': path,
      'on': on,
      'sandbox': sandbox,
      'question': path == null ? null : question,
      'outside': path == null ? null : ['Without the sandbox: all of it.'],
      'get': 'https://toy.example',
    };

Json state(String s, [String? why]) => {
  'event': 'server',
  'server': 'toy',
  'state': s,
  'why': why,
  'triggers': ['.'],
};

Json problem(
  int line,
  int from,
  int to,
  String text, [
  String kind = 'error',
]) => {
  'from': [line, from],
  'to': [line, to],
  'kind': kind,
  'text': text,
  'source': 'toy',
  'code': '7',
};

Json errors(String path, List<Json> all) => {
  'event': 'errors',
  'path': path,
  'errors': all,
};

Json item(int n, String label, {int from = 1, int after = 0, String? text}) => {
  'item': n,
  'label': label,
  'detail': 'fn',
  'kind': 'function',
  'text': text ?? label,
  'from': from,
  'after': after,
};

/// The Code screen with `a.toy` open and its server ready.
Future<(AppModel, FakeLanguageLink)> toys(
  WidgetTester tester,
  String text, {
  Map<String, Json Function(Json)> answers = const {},
  bool ready = true,
  Json? offer,
  Size size = const Size(1200, 1000),
  void Function(String)? onEvent,
}) async {
  big(tester, size: size);
  Json known(Json q) => {
    'server': '${q['path']}'.endsWith('.toy') ? 'toy' : null,
  };
  final link = FakeLanguageLink({
    'open': known,
    'change': known,
    'list': (_) => {
      'servers': [offer ?? server()],
    },
    ...answers,
  });
  final source = FakeCodeSource(
    files: {'a.toy': text, 'b.toy': 'one\ntwo\n', 'c.txt': 'words\n'},
  )..link = link;
  final m = appOf(code: source, screen: Screen.code, onEvent: onEvent);
  await open(tester, m);
  await m.code.open('a.toy');
  await settle(tester);
  if (ready) {
    link.say(state('ready'));
    await settle(tester);
    tester.state<CodeEditorState>(find.byType(CodeEditor)).focus.requestFocus();
    await settle(tester);
  }
  return (m, link);
}

/// What is told waits for a moment without a key.
Future<void> settle(WidgetTester tester) async {
  await tester.pumpAndSettle();
  await tester.pump(const Duration(milliseconds: 200));
  await tester.pumpAndSettle();
}

List<Object?> of(FakeLanguageLink l, String what) => [
  for (final (w, q) in l.asked)
    if (w == what) q,
];

void at(WidgetTester tester, int offset) =>
    written(tester).place([Cursor.on(offset)]);

Offset spot(WidgetTester tester, int offset) {
  final e = tester.state<CodeEditorState>(find.byType(CodeEditor));
  return e.placeOf(offset)!.center + const Offset(2, 0);
}

void main() {
  testWidgets('T440: a server is asked about before it starts', (tester) async {
    final (m, link) = await toys(
      tester,
      'one\n',
      ready: false,
      offer: server(on: false),
    );
    link.say(state('off', 'toy is not on for this project.'));
    await settle(tester);
    expect(find.textContaining('It is not on for this project'), findsOne);
    sameAsDump(tester, m);
    // Nothing is turned on by the first press.
    await tap(tester, 'language-ask');
    expect(of(link, 'on'), isEmpty);
    for (final q in question) {
      expect(find.text(q), findsOne);
    }
    sameAsDump(tester, m);
    await tap(tester, 'language-on');
    expect(of(link, 'on'), [
      {'name': 'toy', 'seen': '/bin/toy', 'outside': false},
    ]);
  });

  testWidgets('"not now" is for the rest of the day', (tester) async {
    final (m, link) = await toys(
      tester,
      'one\n',
      ready: false,
      offer: server(on: false, path: null),
    );
    link.say(state('off', 'toy is not installed.'));
    await settle(tester);
    expect(find.textContaining('https://toy.example'), findsOne);
    expect(id('language-ask'), findsNothing);
    await tap(tester, 'language-later');
    expect(find.byType(LanguageBar), findsOne);
    expect(m.code.language.words, '');
    link.say(state('off', 'toy is not installed.'));
    await settle(tester);
    expect(id('language-later'), findsNothing);
    sameAsDump(tester, m);
  });

  testWidgets('T441: without the sandbox is a question of its own', (
    tester,
  ) async {
    final (m, link) = await toys(tester, 'one\n', ready: false);
    link.say(state('ended', 'toy does not work: it stopped.'));
    await settle(tester);
    expect(find.textContaining('does not work'), findsOne);
    sameAsDump(tester, m);
    await tap(tester, 'language-again');
    expect(of(link, 'again'), [
      {'name': 'toy'},
    ]);
    await tap(tester, 'language-ask');
    expect(find.text('Without the sandbox: all of it.'), findsOne);
    expect(find.text('Turn on without the sandbox'), findsOne);
    await tap(tester, 'language-on');
    expect((of(link, 'on').single! as Map)['outside'], true);
  });

  testWidgets('what is written is told once it rests', (tester) async {
    final (m, link) = await toys(tester, 'one\n');
    expect(of(link, 'open'), [
      {'path': 'a.toy', 'text': 'one\n', 'tag': 1},
    ]);
    await write(tester, '12 ');
    expect(of(link, 'change'), isEmpty);
    await settle(tester);
    expect(of(link, 'change'), [
      {'path': 'a.toy', 'text': '12 one\n', 'tag': 2},
    ]);
    await m.code.save();
    await settle(tester);
    expect(of(link, 'saved'), [
      {'path': 'a.toy'},
    ]);
    m.code.close();
    await settle(tester);
    expect(of(link, 'close'), [
      {'path': 'a.toy'},
    ]);
    // A file that no server is for is told once.
    await m.code.open('c.txt');
    await settle(tester);
    m.code.type('other words');
    await settle(tester);
    expect(of(link, 'change'), hasLength(1));
    expect(id('about'), findsNothing);
  });

  testWidgets('errors are under the text, and move with it', (tester) async {
    final (m, link) = await toys(tester, 'let one = two\nlast\n');
    link.say(
      errors('a.toy', [
        problem(1, 11, 14, 'no two'),
        problem(1, 5, 8, 'not used', 'warning'),
        problem(2, 5, 5, 'more was expected', 'hint'),
      ]),
    );
    link.say(errors('b.toy', [problem(2, 1, 4, 'also two')]));
    await settle(tester);
    final l = m.code.language;
    List<(int, int)> marks() => [
      for (final k in l.marksOf(written(tester))) (k.from, k.to),
    ];
    expect(marks(), [(4, 7), (10, 13), (17, 18)]);
    expect(l.counted, '2 errors, 1 warning');
    at(tester, 0);
    await write(tester, 'x\n');
    expect(marks(), [(6, 9), (12, 15), (19, 20)]);
    // Written in one: it grows, until the server says otherwise.
    at(tester, 13);
    await write(tester, 'o');
    expect(marks(), [(6, 9), (12, 16), (20, 21)]);

    await tap(tester, 'problems');
    sameAsDump(tester, m);
    expect(find.textContaining('also two'), findsOne);
    await tap(tester, 'problem:3');
    expect(m.code.current, 'b.toy');
    expect(written(tester).main, const Cursor.on(4));
    expect(editorHasFocus(tester), isTrue);
    await tap(tester, 'go-back');
    expect(m.code.current, 'a.toy');
    expect(written(tester).main, const Cursor.on(14));
    link.say(errors('a.toy', []));
    link.say(errors('b.toy', []));
    await settle(tester);
    expect(find.text('No errors'), findsOne);
  });

  testWidgets('errors that are late are of the text they were found in', (
    tester,
  ) async {
    final (m, link) = await toys(tester, 'one two\n');
    at(tester, 0);
    await write(tester, '1 ');
    await settle(tester);
    link.say({
      ...errors('a.toy', [problem(1, 5, 8, 'no two')]),
      'tag': 1,
    });
    await settle(tester);
    final k = m.code.language.marksOf(written(tester)).single;
    expect((k.from, k.to), (6, 9));
  });

  testWidgets('F8 goes from one to the next and says what it is', (
    tester,
  ) async {
    final (m, link) = await toys(tester, 'one two\nthree\n');
    link.say(
      errors('a.toy', [
        problem(1, 5, 8, 'no two'),
        problem(2, 1, 6, 'no three'),
        problem(1, 1, 4, 'a hint', 'hint'),
      ]),
    );
    await settle(tester);
    for (final (to, text) in [(4, 'no two'), (8, 'no three'), (4, 'no two')]) {
      await press(tester, LogicalKeyboardKey.f8);
      expect(written(tester).main.at, to);
      expect(find.textContaining(text), findsOne);
      sameAsDump(tester, m);
    }
    await press(tester, LogicalKeyboardKey.f8, shift: true);
    expect(written(tester).main.at, 8);
    await press(tester, LogicalKeyboardKey.escape);
    expect(id('about-text'), findsNothing);
  });

  testWidgets('what could come is a list that keys and the mouse use', (
    tester,
  ) async {
    final (m, link) = await toys(
      tester,
      'fn main() {\n    \n}\n',
      answers: {
        'complete': (q) => {
          'server': 'toy',
          'word': 5,
          'all': true,
          'items': [
            item(0, 'forest', from: 5, text: 'forest()'),
            item(1, 'fox', from: 5),
            item(2, 'of', from: 5),
          ],
        },
        'pick': (q) => {
          'also': [
            {
              'from': [1, 1],
              'to': [1, 1],
              'text': 'use forest;\n',
            },
          ],
        },
      },
    );
    at(tester, 16);
    await write(tester, 'f');
    await tester.pumpAndSettle();
    expect(of(link, 'complete').single, {
      'path': 'a.toy',
      'line': 2,
      'column': 6,
    });
    expect(find.text('forest'), findsOne);
    sameAsDump(tester, m);
    // Its text was told before it was asked about.
    expect(
      link.asked.map((x) => x.$1),
      containsAllInOrder(['change', 'complete']),
    );
    await write(tester, 'o');
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isA<Choices>());
    expect(of(link, 'complete'), hasLength(1), reason: 'it has them all');
    expect(id('completion:2'), findsNothing);
    await press(tester, LogicalKeyboardKey.arrowDown);
    expect((m.code.language.popup! as Choices).on, 1);
    await press(tester, LogicalKeyboardKey.arrowUp);
    await press(tester, LogicalKeyboardKey.enter);
    expect(m.code.doc!.text, 'use forest;\nfn main() {\n    forest()\n}\n');
    expect(written(tester).main.at, 12 + 24);
    expect(m.code.language.popup, isNull);
    // Each is a step of its own.
    await press(tester, LogicalKeyboardKey.keyZ, control: true);
    expect(m.code.doc!.text, 'fn main() {\n    forest()\n}\n');
    await press(tester, LogicalKeyboardKey.keyZ, control: true);
    expect(m.code.doc!.text, 'fn main() {\n    fo\n}\n');

    await press(tester, LogicalKeyboardKey.space, control: true);
    await tap(tester, 'completion:1');
    expect(m.code.doc!.text, contains('    fox\n'));
    expect(editorHasFocus(tester), isTrue);
    // What is there already is only a new line.
    await press(tester, LogicalKeyboardKey.space, control: true);
    await press(tester, LogicalKeyboardKey.enter);
    expect(m.code.doc!.text, contains('    fox\n    \n'));
    await settle(tester);
  });

  testWidgets('the list opens after a dot, and goes with the word', (
    tester,
  ) async {
    var n = 0;
    final (m, link) = await toys(
      tester,
      '',
      answers: {
        'complete': (q) => {
          'server': 'toy',
          'word': n++ == 0 ? 1 : 3,
          'all': false,
          'items': [item(0, 'len', from: 3), item(1, 'le', from: 3)],
        },
      },
    );
    await write(tester, '1');
    await tester.pumpAndSettle();
    expect(of(link, 'complete'), isEmpty, reason: 'a number');
    await write(tester, '.');
    await tester.pumpAndSettle();
    expect(of(link, 'complete'), hasLength(1));
    // It was about another word: nothing is shown.
    expect(m.code.language.popup, isNull);
    await write(tester, 'l');
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isA<Choices>());
    await write(tester, 'e');
    await tester.pumpAndSettle();
    expect(of(link, 'complete'), hasLength(3), reason: 'it had not all');
    await write(tester, 'x');
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isNull);
    await press(tester, LogicalKeyboardKey.backspace);
    expect(m.code.language.popup, isA<Choices>());
    await write(tester, ' ');
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isNull);
    await press(tester, LogicalKeyboardKey.backspace);
    await tester.tapAt(spot(tester, 0));
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isNull);
  });

  testWidgets('an answer that is late is for nobody', (tester) async {
    final (m, link) = await toys(
      tester,
      'one two\n',
      answers: {
        'hover': (q) => {
          'parts': [
            {'code': true, 'text': 'column ${q['column']}'},
          ],
        },
      },
    );
    final wait = link.late['hover'] = Completer<void>();
    at(tester, 1);
    await press(tester, LogicalKeyboardKey.keyI, control: true);
    await write(tester, 'x');
    link.late.clear();
    wait.complete();
    await settle(tester);
    expect(find.textContaining('column'), findsNothing);
    await tap(tester, 'about');
    expect(find.text('column 3'), findsOne);
    sameAsDump(tester, m);
    await write(tester, ' ');
    await tester.pumpAndSettle();
    expect(find.textContaining('column'), findsNothing);
  });

  testWidgets('the mouse on a name says what it is, and goes', (tester) async {
    final (m, link) = await toys(
      tester,
      'one two\n',
      answers: {
        'hover': (q) => {
          'parts': [
            {'code': true, 'text': 'fn at ${q['column']}'},
            {'code': false, 'text': 'It says\nmore.'},
          ],
        },
      },
    );
    link.say(errors('a.toy', [problem(1, 5, 8, 'no two')]));
    await settle(tester);
    final mouse = await tester.createGesture(kind: PointerDeviceKind.mouse);
    addTearDown(mouse.removePointer);
    await mouse.addPointer(location: spot(tester, 5));
    await mouse.moveTo(spot(tester, 5));
    await tester.pump(const Duration(milliseconds: 200));
    expect(of(link, 'hover'), isEmpty, reason: 'it only passes');
    await tester.pump(const Duration(milliseconds: 300));
    await tester.pumpAndSettle();
    expect(find.text('fn at 6'), findsOne);
    expect(find.textContaining('no two'), findsOne);
    // On to what is shown: it stays.
    await mouse.moveTo(tester.getCenter(find.text('fn at 6')));
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(find.text('fn at 6'), findsOne);
    await mouse.moveTo(spot(tester, 0) + const Offset(300, 0));
    await tester.pump(const Duration(seconds: 1));
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isNull);
    expect(editorHasFocus(tester), isTrue);
  });

  testWidgets('to a definition and back, also outside the project', (
    tester,
  ) async {
    var places = <Json>[
      {
        'path': 'b.toy',
        'from': [2, 1],
        'to': [2, 4],
        'outside': false,
      },
    ];
    final (m, link) = await toys(
      tester,
      'one two\n',
      answers: {
        'definition': (_) => {'places': places},
        'read': (q) => {
          'path': q['path'],
          'text': '${'the\r\n' * 200}library\r\n',
        },
      },
    );
    at(tester, 5);
    await press(tester, LogicalKeyboardKey.f12);
    expect(m.code.current, 'b.toy');
    expect(written(tester).main, const Cursor(4, 7));
    expect(editorHasFocus(tester), isTrue);
    await press(tester, LogicalKeyboardKey.arrowLeft, alt: true);
    expect((m.code.current, written(tester).main.at), ('a.toy', 5));

    places = [
      {
        'path': '/lib/x.toy',
        'from': [201, 1],
        'to': [201, 8],
        'outside': true,
      },
    ];
    await tester.sendKeyDownEvent(LogicalKeyboardKey.control);
    await tester.tapAt(spot(tester, 1), kind: PointerDeviceKind.mouse);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.control);
    await settle(tester);
    expect(m.code.current, '/lib/x.toy');
    final text = '${'the\n' * 200}library\n';
    // It is in sight, in a file that was not on the screen before.
    expect(spot(tester, 800).dy, greaterThan(0));
    expect(id('save'), findsNothing);
    expect(written(tester).text, text);
    // It is only read.
    await write(tester, 'x');
    await press(tester, LogicalKeyboardKey.enter);
    await typeIn(tester, 'editor', 'all');
    expect(written(tester).text, text);
    expect(m.code.doc!.dirty, isFalse);
    await m.code.refresh();
    await settle(tester);
    expect(m.code.docs.keys, contains('/lib/x.toy'));
    expect(
      of(link, 'open').map((q) => (q! as Map)['path']),
      isNot(contains('/lib/x.toy')),
    );
    sameAsDump(tester, m);
    await tap(tester, 'go-back');

    places = [
      {
        'path': 'b.toy',
        'from': [1, 1],
        'to': [1, 4],
        'outside': false,
      },
      {
        'path': 'a.toy',
        'from': [1, 5],
        'to': [1, 8],
        'outside': false,
      },
    ];
    await tap(tester, 'definition');
    expect(find.text('b.toy:1'), findsOne);
    sameAsDump(tester, m);
    await press(tester, LogicalKeyboardKey.arrowDown);
    await press(tester, LogicalKeyboardKey.enter);
    expect(
      (m.code.current, written(tester).main),
      ('a.toy', const Cursor(4, 7)),
    );
    places = [];
    await tap(tester, 'definition');
    expect(find.textContaining('Nothing is known'), findsOne);
  });

  testWidgets('when it stops by itself it starts once more', (tester) async {
    final (m, link) = await toys(tester, 'one\n');
    final source = m.code.source as FakeCodeSource;
    FakeLanguageLink fresh() => source.link = FakeLanguageLink(link.answers);
    final second = fresh();
    link.say({'event': 'gone', 'why': 'It fell over.'});
    await settle(tester);
    expect(of(second, 'open'), hasLength(1));
    // Not for ever: then a person is told.
    final third = fresh();
    second.say({'event': 'gone', 'why': 'It fell over.'});
    await settle(tester);
    expect(third.asked, isEmpty);
    expect(find.text('It fell over.'), findsOne);
    sameAsDump(tester, m);
    await tap(tester, 'language-again');
    await settle(tester);
    expect(of(third, 'open'), hasLength(1));
    await tester.pumpWidget(const SizedBox());
    m.dispose();
    expect(third.closed, isTrue);
  });

  testWidgets('T449: neither the log nor the dump holds code or its errors', (
    tester,
  ) async {
    final log = StringBuffer();
    final (m, link) = await toys(
      tester,
      'one\n',
      onEvent: log.writeln,
      answers: {
        'hover': (_) => {
          'parts': [
            {'code': true, 'text': 'a-private-type'},
          ],
        },
        'complete': (_) => {
          'server': 'toy',
          'word': 1,
          'all': true,
          'items': [item(0, 'a_private_name')],
        },
      },
    );
    link.say(errors('a.toy', [problem(1, 1, 4, 'a-private-word')]));
    link.say({'event': 'said', 'server': 'toy', 'text': 'a-private-path'});
    await settle(tester);
    await tap(tester, 'about');
    await tap(tester, 'problems');
    expect('${m.dumpState()}', isNot(contains('private')));
    tester.state<CodeEditorState>(find.byType(CodeEditor)).focus.requestFocus();
    await tester.pumpAndSettle();
    await write(tester, 'a');
    await tester.pumpAndSettle();
    expect(m.code.language.popup, isA<Choices>());
    expect('${m.dumpState()}', isNot(contains('private')));
    await press(tester, LogicalKeyboardKey.enter);
    await settle(tester);
    expect('${m.dumpState()['language']}$log', isNot(contains('private')));
  });

  testWidgets('in a small window the text keeps its place', (tester) async {
    final (m, link) = await toys(
      tester,
      'one\n' * 40,
      size: const Size(420, 700),
    );
    link.say(
      errors('a.toy', [for (var i = 1; i < 30; i++) problem(i, 1, 4, 'no $i')]),
    );
    await settle(tester);
    m.code.language.list();
    await settle(tester);
    expect(tester.takeException(), isNull);
    expect(tester.getSize(find.byType(CodeEditor)).height, greaterThan(80));
  });

  test('what fits is found as people type it', () {
    expect(fits('forest', 'fo'), 0);
    expect(fits('Forest', 'fo'), 1);
    expect(fits('a_forest', 'FO'), 2);
    expect(fits('find_other', 'fo'), 3);
    expect(fits('of', 'fo'), isNull);
  });
}
