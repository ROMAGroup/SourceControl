// A program under a debugger, on the Code screen: nothing starts by itself,
// where it stops, what variables hold, and what an agent reads of it.
import 'dart:async';
import 'dart:math';

import 'package:flutter/rendering.dart' show RenderBox;
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/debug_model.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/language_source.dart';
import 'package:sc_app/sc_source.dart';

import 'common.dart';

const program = 'one\ntwo\nthree\nfour\n';

Json frame(int id, String name, String? path, int line, {bool out = false}) => {
  'id': id,
  'name': name,
  'path': path,
  'line': line,
  'file': path ?? 'lib.c',
  'outside': out,
};

Json halt(int stop, int line, {String reason = 'breakpoint', String? text}) => {
  'event': 'state',
  'state': 'stopped',
  'stop': stop,
  'reason': reason,
  'text': ?text,
  'thread': 1,
  'threads': [
    {'id': 1, 'name': 'main'},
    {'id': 2, 'name': 'helper'},
  ],
  'frame': 0,
  'frames': [
    frame(10, 'inner', 'a.toy', line),
    frame(11, 'main', 'a.toy', 4),
    frame(12, 'start', '/lib/start.c', 2, out: true),
  ],
};

Json value(String name, String v, [int ref = 0]) => {
  'name': name,
  'value': v,
  'type': 'T',
  'ref': ref,
};

Json said(String state, [Json more = const {}]) => {
  'event': 'state',
  'state': state,
  ...more,
};

const good = <String, Object?>{};

/// The Code screen with `a.toy` open and a debugger that answers.
Future<(AppModel, FakeLanguageLink, Debugging)> debugged(
  WidgetTester tester, {
  Map<String, Json Function(Json)> answers = const {},
  Size size = const Size(1200, 1400),
  void Function(String)? onEvent,
}) async {
  big(tester, size: size);
  final link = FakeLanguageLink({
    'list': (_) => {
      'commands': ['toy run'],
    },
    'scopes': (q) => {
      'scopes': [
        {'name': 'Locals', 'ref': 100, 'slow': false},
        {'name': 'Registers', 'ref': 200, 'slow': true},
      ],
    },
    'variables': (q) => switch (q['ref']) {
      100 => {
        'variables': [value('count', '7'), value('items', '[3]', 101)],
        'more': false,
      },
      101 when q['from'] == null => {
        'variables': [value('0', 'a'), value('1', 'b')],
        'more': true,
      },
      101 => {
        'variables': [value('2', 'c')],
        'more': false,
      },
      _ => {
        'variables': [value('rax', '0x1')],
        'more': false,
      },
    },
    'evaluate': (q) => '${q['text']}' == 'bad'
        ? throw const ScError('debug', 1, 'no such name')
        : value('', 'worked out'),
    'stack': (q) => {
      'frames': [frame(20, 'waits', 'b.toy', 1)],
      'more': false,
    },
    'read': (q) => {'text': 'int main\nreturn 0;\n'},
    ...answers,
  });
  final source = FakeCodeSource(files: {'a.toy': program, 'b.toy': 'other\n'})
    ..debugLink = link;
  final m = appOf(code: source, screen: Screen.code, onEvent: onEvent);
  await open(tester, m);
  await m.code.open('a.toy');
  await tester.pumpAndSettle();
  return (m, link, m.code.debug);
}

List<String> asked(FakeLanguageLink l) => [for (final a in l.asked) a.$1];

void main() {
  testWidgets('t470 nothing starts but on a press', (tester) async {
    final (m, link, d) = await debugged(tester);
    // Not at an open folder, not with a line to stop at.
    expect(link.asked, isEmpty);
    await tap(tester, 'editor');
    written(tester).placeAt(0);
    await press(tester, LogicalKeyboardKey.f9);
    expect(d.all.single.$2.line, 1);
    await press(tester, LogicalKeyboardKey.f5);
    await press(tester, LogicalKeyboardKey.f10);
    expect(link.asked, isEmpty);
    // Its page only looks what there is.
    await tap(tester, 'debugger');
    expect(asked(link), ['list']);
    sameAsDump(tester, m);
    await tap(tester, 'debug-this:0');
    expect(link.asked.last.$1, 'start');
    expect(link.asked.last.$2, {'command': 'toy run'});
    expect(link.asked[1].$2, {
      'path': 'a.toy',
      'lines': [
        {'line': 1},
      ],
    });
  });

  testWidgets('it stops, steps, and shows what is held', (tester) async {
    final (m, link, d) = await debugged(tester);
    await typeIn(tester, 'command', 'toy run');
    await tap(tester, 'debug');
    link
      ..say(said('building'))
      ..say(said('starting', {'debugger': 'toy-dbg'}))
      ..say(said('running'))
      ..say({'event': 'output', 'kind': 'out', 'text': 'hello\n'})
      ..say({'event': 'output', 'kind': 'debugger', 'text': 'noise\n'});
    await tester.pumpAndSettle();
    expect(find.text('Running.'), findsOneWidget);
    expect(find.text('hello'), findsOneWidget);
    expect(d.output, 'hello\n');
    sameAsDump(tester, m);
    await tap(tester, 'debug-pause');
    expect(asked(link).last, 'pause');

    link.say(halt(1, 2));
    await tester.pumpAndSettle();
    expect(find.text('Stopped at a.toy:2.'), findsOneWidget);
    final beside = tester.widget<CodeEditor>(find.byType(CodeEditor)).beside!;
    expect((beside.at, beside.top), (2, true));
    expect(
      [for (final v in d.values) v.$3.name],
      ['Locals', 'count', 'items', 'Registers'],
    );
    sameAsDump(tester, m);
    // What is slow to read waits for a press.
    expect(link.asked.where((a) => a.$2['ref'] == 200), isEmpty);
    await tap(tester, 'value:1');
    expect(link.asked.last.$2['ref'], 200);

    // A list, and more of it.
    await tap(tester, 'value:0.1');
    await tap(tester, 'value:0.1.+');
    expect(link.asked.last.$2, {'stop': 1, 'ref': 101, 'from': 2});
    expect(
      [
        for (final v in d.values)
          if (v.$2 == 2) v.$3.value,
      ],
      ['a', 'b', 'c'],
    );
    await tap(tester, 'value:0.1');
    expect(d.values, hasLength(5));

    // Another call, and one outside of the project.
    await tap(tester, 'frame:1');
    expect(m.code.current, 'a.toy');
    expect((d.lineIn('a.toy'), d.atTop), (4, false));
    await tap(tester, 'frame:2');
    expect(m.code.current, '/lib/start.c');
    expect(m.code.docs['/lib/start.c']!.outside, isTrue);
    expect(written(tester).locked, isTrue);
    // Another thread.
    await tap(tester, 'thread:2');
    expect(m.code.current, 'b.toy');
    sameAsDump(tester, m);

    await tap(tester, 'debug-over');
    expect(asked(link).last, 'over');
    expect(link.asked.last.$2, {'stop': 1, 'thread': 2});
    link.say(said('running'));
    await tester.pumpAndSettle();
    expect(d.values, isEmpty);
    link.say(halt(2, 3, reason: 'step'));
    await tester.pumpAndSettle();
    await tap(tester, 'editor');
    for (final (key, shift, what) in const [
      (LogicalKeyboardKey.f5, false, 'go'),
      (LogicalKeyboardKey.f10, false, 'over'),
      (LogicalKeyboardKey.f11, false, 'into'),
      (LogicalKeyboardKey.f11, true, 'out'),
      (LogicalKeyboardKey.f5, true, 'stop'),
    ]) {
      await press(tester, key, shift: shift);
      expect(asked(link).last, what);
    }
    link.say(said('ended', {'code': 3}));
    await tester.pumpAndSettle();
    expect(find.text('It ended with 3.'), findsOneWidget);
    expect(d.lineIn('a.toy'), isNull);
    sameAsDump(tester, m);
  });

  testWidgets('a press beside a line, and lines that move', (tester) async {
    final (m, link, d) = await debugged(tester);
    Future<void> beside(int line) async {
      final lines = find.byType(LinesOfCode);
      final e = tester.renderObject<RenderBox>(lines);
      final at = written(tester).startOf(line - 1);
      final y = ((e as dynamic).rectOf(at) as Rect).center.dy;
      await tester.tapAt(tester.getTopLeft(lines) + Offset(12, y));
      await tester.pumpAndSettle();
    }

    await beside(3);
    await beside(2);
    expect([for (final (_, s) in d.all) s.line], [2, 3]);
    await beside(2);
    expect([for (final (_, s) in d.all) s.line], [3]);
    // Lines above push it down, and a line that goes takes it along.
    await typeIn(tester, 'editor', 'zero\n$program');
    expect(d.all.single.$2.line, 4);
    await typeIn(tester, 'editor', 'zero\none\ntwo\nfour\n');
    expect(d.all, isEmpty);
    expect(m.code.docs['a.toy']!.text, 'zero\none\ntwo\nfour\n');
    expect(link.asked, isEmpty);
  });

  test('where a line is after any change', () {
    final r = Random(7);
    String some(int n) =>
        [for (var i = 0; i < n; i++) 'ab\n'[r.nextInt(3)]].join();
    for (var i = 0; i < 20000; i++) {
      final was = some(r.nextInt(12));
      final from = r.nextInt(was.length + 1);
      final to = from + r.nextInt(was.length - from + 1);
      final now = was.replaceRange(from, to, some(r.nextInt(4)));
      final e = Edit.between(was, now);
      if (e == null) continue;
      final b = Buffer('p', was), a = Buffer('p', now);
      for (var n = 0; n < b.lines; n++) {
        // The same, asked of texts taken apart into lines.
        final at =
            e.moves(b.endOf(n)) ??
            (b.startOf(n) < e.from ? e.moves(b.startOf(n)) : null);
        expect(
          Debugging.lineAfter(was, e)(n + 1),
          at == null ? null : a.lineAt(at) + 1,
          reason: '${[was, now, n]}',
        );
      }
    }
  });

  testWidgets('only when, and where it cannot stop', (tester) async {
    final (m, link, d) = await debugged(tester);
    await tap(tester, 'debugger');
    await tap(tester, 'stop-here');
    await typeIn(tester, 'stop-if', 'n > 2');
    sameAsDump(tester, m);
    final dots = tester
        .widget<CodeEditor>(find.byType(CodeEditor))
        .beside!
        .dots;
    expect(dots, {1: Dot.only});
    await tap(tester, 'debug-this:0');
    expect(link.asked[1].$2['lines'], [
      {'line': 1, 'if': 'n > 2'},
    ]);
    link
      ..say(said('running'))
      ..say({
        'event': 'breakpoints',
        'path': 'a.toy',
        'lines': [
          {'line': 1, 'ok': false, 'why': 'no code here'},
        ],
      });
    await tester.pumpAndSettle();
    expect(
      find.text('a.toy:1 if n > 2 (not here: no code here)'),
      findsOneWidget,
    );
    expect(tester.widget<CodeEditor>(find.byType(CodeEditor)).beside!.dots, {
      1: Dot.never,
    });
    // While it runs, a line that goes is told at once.
    await tap(tester, 'drop-stop:a.toy:1');
    expect(link.asked.last.$2, {'path': 'a.toy', 'lines': <Object?>[]});
    expect(d.all, isEmpty);
  });

  testWidgets('what is watched', (tester) async {
    final (m, link, d) = await debugged(tester);
    await tap(tester, 'debugger');
    await typeIn(tester, 'watch', 'bad');
    await tap(tester, 'add-watch');
    await typeIn(tester, 'watch', 'fine');
    await tap(tester, 'add-watch');
    expect(asked(link), ['list']);
    await tap(tester, 'debug-this:0');
    link.say(halt(1, 1));
    await tester.pumpAndSettle();
    expect(d.values[0].$3.error, 'no such name');
    expect(d.values[1].$3.value, 'worked out');
    sameAsDump(tester, m);
    await tap(tester, 'drop-watch:0');
    expect(d.values[0].$3.name, 'fine');
  });

  testWidgets('t475 no value and no command reaches the dump or the log', (
    tester,
  ) async {
    final log = <String>[];
    final (m, link, _) = await debugged(
      tester,
      onEvent: log.add,
      answers: {
        'variables': (_) => {
          'variables': [value('SECRET1', 'SECRET2')],
          'more': false,
        },
        'evaluate': (_) => value('', 'SECRET3'),
      },
    );
    await typeIn(tester, 'command', 'toy SECRET4');
    await tap(tester, 'debugger');
    await typeIn(tester, 'watch', 'SECRET5');
    await tap(tester, 'add-watch');
    await tap(tester, 'stop-here');
    await typeIn(tester, 'stop-if', 'SECRET6');
    await tap(tester, 'debug');
    link
      ..say({'event': 'output', 'kind': 'out', 'text': 'SECRET7\n'})
      ..say(halt(1, 1, reason: 'panic', text: 'SECRET8'));
    await tester.pumpAndSettle();
    expect(find.textContaining('SECRET2'), findsOneWidget);
    expect('${m.dumpState()['data']}', isNot(contains('SECRET')));
    expect(log.join(), isNot(contains('SECRET')));
    expect(log.join(), contains('stopped'));
    // `command` is a control of its own, as it always was.
    final it = m.dumpState()['controls']! as List;
    expect(
      it.where((c) => '$c'.contains('SECRET')).map((c) => (c as Map)['id']),
      isEmpty,
    );
  });

  testWidgets('late answers are of the stop they were asked at', (
    tester,
  ) async {
    final (_, link, d) = await debugged(tester);
    await tap(tester, 'debugger');
    await tap(tester, 'debug-this:0');
    final wait = link.late['scopes'] = Completer<void>();
    link.say(halt(1, 1));
    await tester.pump();
    link.say(said('running'));
    await tester.pump();
    wait.complete();
    await tester.pumpAndSettle();
    expect([d.scopes.length, d.values.length, d.state], [0, 0, 'running']);
  });

  testWidgets('one that cannot start, and one that dies', (tester) async {
    final (m, link, d) = await debugged(
      tester,
      answers: {
        'start': (q) => throw const ScError('debug', 1, 'Get one first.'),
      },
    );
    await typeIn(tester, 'command', 'toy run');
    await tap(tester, 'debug');
    expect(find.text('Get one first.'), findsOneWidget);
    expect((d.state, d.on), (null, false));
    link.answers['start'] = (_) => good;
    await tap(tester, 'debug');
    expect(find.text('Get one first.'), findsNothing);
    link
      ..say(said('running'))
      ..say({'event': 'gone', 'why': 'sc went away'});
    await tester.pumpAndSettle();
    expect(find.text('sc went away'), findsOneWidget);
    expect(d.on, isFalse);
    sameAsDump(tester, m);
  });

  testWidgets('it fits a small window, light and dark', (tester) async {
    for (final size in const [Size(1366, 768), Size(420, 1400)]) {
      final (_, link, _) = await debugged(tester, size: size);
      await tap(tester, 'debugger');
      await tap(tester, 'debug-this:0');
      link.say(halt(1, 1, reason: 'panic', text: 'long ' * 200));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    }
  });
}
