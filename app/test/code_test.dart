// The Code screen, driven the way an agent does: by semantics id, checked in
// the state dump. No pixels.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/env_words.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/sc_source.dart';

import 'common.dart';

const lib = 'pub fn two() -> i32 {\n    2\n}\n';

FakeCodeSource fake() => FakeCodeSource(
  files: {
    'Cargo.toml': '[package]\n',
    'src/lib.rs': lib,
    'src/net/tcp.rs': 'use two;\n',
    'docs/a.md': '# a\r\n\r\ntwo\r\n',
  },
  envValue: const Env(
    setup: ['cargo fetch'],
    tasks: {'build': 'cargo build', 'test': 'cargo test', 'lint': 'clippy'},
  ),
  printed: const {
    'cargo test': [
      'Compiling\n',
      'panicked at src/lib.rs:2:5:\nfail\n',
      'also at /home/x/p/src/net/tcp.rs:1\nnot/here.rs:3\n',
    ],
    'cargo build': ['ok\n'],
  },
);

String shown(WidgetTester tester) => tester
    .widget<EditableText>(
      find.descendant(of: id('editor'), matching: find.byType(EditableText)),
    )
    .controller
    .text;

void main() {
  testWidgets('folders open and close; a file opens, changes and is saved', (
    tester,
  ) async {
    big(tester);
    final events = <String>[];
    final source = fake();
    final m = appOf(code: source, screen: Screen.code, onEvent: events.add);
    await open(tester, m);
    expect(m.dumpState()['files'], 4);
    expect(m.dumpState()['changed'], isEmpty);
    expect(id('file:src/lib.rs'), findsNothing);
    await tap(tester, 'folder:src');
    expect(id('file:src/net/tcp.rs'), findsNothing);
    await tap(tester, 'file:src/lib.rs');
    expect(shown(tester), lib);

    await typeIn(tester, 'editor', '$lib// more\n');
    var o = (m.dumpState()['open']! as List).single as Map;
    expect((o['path'], o['dirty'], o['lines']), ('src/lib.rs', true, 5));
    expect(source.texts['src/lib.rs'], lib, reason: 'nothing is saved yet');
    await tester.sendKeyDownEvent(LogicalKeyboardKey.control);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyS);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.control);
    await tester.pumpAndSettle();
    expect(source.texts['src/lib.rs'], '$lib// more\n');
    o = (m.dumpState()['open']! as List).single as Map;
    expect(o['dirty'], false);

    await tap(tester, 'close');
    expect(id('editor'), findsNothing);
    await tap(tester, 'folder:src');
    expect(id('file:src/lib.rs'), findsNothing);
    // Neither the log nor the dump holds what is in a file.
    expect(events.join() + jsonEncode(m.dumpState()), isNot(contains('more')));
  });

  testWidgets('someone else changes an open file: nothing is run over', (
    tester,
  ) async {
    big(tester);
    final source = fake();
    final m = appOf(code: source, screen: Screen.code);
    await open(tester, m);
    await m.code.open('src/lib.rs');
    await tester.pumpAndSettle();
    // With nothing typed, their version is simply shown.
    source.texts['src/lib.rs'] = 'theirs 1\n';
    await tap(tester, 'refresh');
    expect(shown(tester), 'theirs 1\n');

    await typeIn(tester, 'editor', 'mine\n');
    source.texts['src/lib.rs'] = 'theirs 2\n';
    await tap(tester, 'save');
    expect(source.texts['src/lib.rs'], 'theirs 2\n');
    expect(m.dumpState()['error'], contains('changed by someone else'));
    expect(shown(tester), 'mine\n');
    await tap(tester, 'overwrite');
    expect(source.texts['src/lib.rs'], 'mine\n');
    expect(m.dumpState()['error'], isNull);

    await typeIn(tester, 'editor', 'mine 2\n');
    source.texts['src/lib.rs'] = 'theirs 3\n';
    await tap(tester, 'refresh');
    expect(((m.dumpState()['open']! as List).single as Map)['moved'], true);
    await tap(tester, 'revert');
    expect(shown(tester), 'theirs 3\n');

    // Deleted by them: with something typed it stays, else it closes.
    await typeIn(tester, 'editor', 'mine 3\n');
    source.texts.remove('src/lib.rs');
    await tap(tester, 'refresh');
    await tap(tester, 'overwrite');
    expect(source.texts['src/lib.rs'], 'mine 3\n');
    source.texts.remove('src/lib.rs');
    await tap(tester, 'refresh');
    expect(m.dumpState()['open'], isEmpty);
  });

  testWidgets('nothing runs while a file could not be saved', (tester) async {
    big(tester);
    final source = fake();
    final m = appOf(code: source, screen: Screen.code);
    await open(tester, m);
    await m.code.open('src/lib.rs');
    await tester.pumpAndSettle();
    await typeIn(tester, 'editor', 'mine\n');
    source.texts['src/lib.rs'] = 'theirs\n';
    for (var i = 0; i < 2; i++) {
      await tap(tester, 'task:test');
      expect(m.dumpState()['error'], contains('changed by someone else'));
    }
    expect(source.jobList, isEmpty);
    await tap(tester, 'overwrite');
    await tap(tester, 'task:test');
    expect(source.jobList, hasLength(1));
  });

  testWidgets('finding: names at once, text on request, and where it is', (
    tester,
  ) async {
    big(tester);
    final m = appOf(code: fake(), screen: Screen.code);
    await open(tester, m);
    await typeIn(tester, 'find', 'TCP');
    expect(id('file:src/net/tcp.rs'), findsOneWidget);
    expect(id('file:Cargo.toml'), findsNothing);
    await typeIn(tester, 'find', 'two');
    expect(find.textContaining('No file is called that'), findsOneWidget);
    await tap(tester, 'search');
    await tap(tester, 'hit:docs/a.md:3');
    expect(m.dumpState()['line'], 3);
    final e = tester.widget<EditableText>(
      find.descendant(of: id('editor'), matching: find.byType(EditableText)),
    );
    expect(e.controller.selection.textInside(e.controller.text), 'two');
    await tap(tester, 'clear-find');
    expect(m.dumpState()['find'], '');
    expect(id('folder:docs'), findsOneWidget);
  });

  testWidgets('a new file, and one that is deleted with a second press', (
    tester,
  ) async {
    big(tester);
    final source = fake();
    final m = appOf(code: source, screen: Screen.code);
    await open(tester, m);
    await typeIn(tester, 'find', 'Cargo.toml');
    expect(id('create'), findsNothing, reason: 'there is one');
    await typeIn(tester, 'find', 'src/new.rs');
    await tap(tester, 'create');
    await typeIn(tester, 'editor', 'fn new() {}\n');
    await tap(tester, 'save');
    expect(source.texts['src/new.rs'], 'fn new() {}\n');
    await tap(tester, 'delete');
    expect(source.texts, contains('src/new.rs'));
    expect(find.text('Press again to delete'), findsOneWidget);
    await tap(tester, 'delete');
    expect(source.texts, isNot(contains('src/new.rs')));
    expect(m.dumpState()['open'], isEmpty);
  });

  test('the line ends of a file stay as they are', () async {
    final source = fake();
    final m = appOf(code: source).code;
    await m.open('docs/a.md');
    expect(m.doc!.text, '# a\n\ntwo\n');
    m.type('# b\n\ntwo\n');
    await m.save();
    expect(source.texts['docs/a.md'], '# b\r\n\r\ntwo\r\n');
    // Both kinds in one file: nobody's lines are touched.
    source.texts['src/lib.rs'] = 'a\r\nb\n';
    await m.open('src/lib.rs');
    expect(m.doc!.text, 'a\r\nb\n');
  });

  testWidgets('test: saves, shows the output, and where it failed', (
    tester,
  ) async {
    big(tester);
    final source = fake();
    final m = appOf(code: source, screen: Screen.code);
    await open(tester, m);
    await m.code.open('Cargo.toml');
    await tester.pumpAndSettle();
    await typeIn(tester, 'editor', '[workspace]\n');
    await tap(tester, 'task:test');
    expect(source.asked, ['write Cargo.toml', 'test: cargo test']);
    final d = m.dumpState();
    expect((d['job_state'], d['job']), ('failed', 'test-0'));
    expect(find.text('panicked at src/lib.rs:2:5:'), findsOneWidget);
    // Found also by its full path; what is not in the project is not.
    expect(
      [for (final p in d['places']! as List) (p as Map)['id']],
      ['place:src/lib.rs:2', 'place:src/net/tcp.rs:1'],
    );
    await tap(tester, 'place:src/lib.rs:2');
    expect(
      (m.dumpState()['current'], m.dumpState()['line']),
      ('src/lib.rs', 2),
    );

    // Another command, and back to the first.
    await tap(tester, 'task:build');
    expect(m.dumpState()['job_state'], 'passed');
    await tap(tester, 'job:test-0');
    expect(find.text('panicked at src/lib.rs:2:5:'), findsOneWidget);
  });

  testWidgets('a command of your own can be stopped', (tester) async {
    big(tester);
    final source = fake();
    final events = <String>[];
    final m = appOf(code: source, screen: Screen.code, onEvent: events.add);
    await open(tester, m);
    await tap(tester, 'run');
    expect(source.asked, isEmpty);
    await typeIn(tester, 'command', 'serve --key hush');
    await tester.tap(id('run'));
    await tester.pump();
    expect(m.code.running || m.dumpState()['job_state'] == 'passed', true);
    await tester.pumpAndSettle();
    expect(source.asked, ['run: serve --key hush']);
    expect(events.join(), isNot(contains('hush')));
  });

  testWidgets('what fails is said and the rest stays', (tester) async {
    big(tester);
    final source = fake();
    final m = appOf(code: source, screen: Screen.code);
    await open(tester, m);
    source.errorOn = ('read', const ScError('files', 2, 'sc: not text'));
    await tap(tester, 'file:Cargo.toml');
    expect(m.dumpState()['error'], 'sc: not text');
    expect(id('editor'), findsNothing);
    source.errorOn = ('start', const ScError('build', 2, 'no build command'));
    await tap(tester, 'task:build');
    expect(find.text('Error: no build command'), findsOneWidget);
    expect(m.dumpState()['files'], 4);
  });

  testWidgets('Tab and Enter write as code does; Shift+Tab leaves', (
    tester,
  ) async {
    big(tester);
    final m = appOf(code: fake(), screen: Screen.code);
    await open(tester, m);
    await m.code.open('src/lib.rs', at: 2);
    await tester.pumpAndSettle();
    final state = tester.state<EditableTextState>(
      find.descendant(of: id('editor'), matching: find.byType(EditableText)),
    );
    void at(int n) => state.userUpdateTextEditingValue(
      state.textEditingValue.copyWith(
        selection: TextSelection.collapsed(offset: n),
      ),
      null,
    );
    // After the 2 on the second line.
    final end = lib.indexOf('2\n}') + 1;
    at(end);
    state.updateEditingValue(
      TextEditingValue(
        text: lib.replaceRange(end, end, '\n'),
        selection: TextSelection.collapsed(offset: end + 1),
      ),
    );
    await tester.pumpAndSettle();
    expect(shown(tester), lib.replaceRange(end, end, '\n    '));
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.pumpAndSettle();
    expect(shown(tester), lib.replaceRange(end, end, '\n        '));
    await tester.sendKeyDownEvent(LogicalKeyboardKey.shift);
    await tester.sendKeyEvent(LogicalKeyboardKey.tab);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.shift);
    await tester.pumpAndSettle();
    expect(state.widget.focusNode.hasFocus, false);
  });

  testWidgets('undo goes back to what was opened, even when typing at once', (
    tester,
  ) async {
    big(tester);
    final m = appOf(code: fake(), screen: Screen.code);
    await open(tester, m);
    await tap(tester, 'folder:src');
    await tap(tester, 'file:src/lib.rs');
    await tester.pump(const Duration(milliseconds: 600));
    await tester.tap(id('editor'));
    await tester.pump(const Duration(milliseconds: 50));
    await tester.enterText(
      find.descendant(of: id('editor'), matching: find.byType(EditableText)),
      'gone\n',
    );
    await tester.pump(const Duration(seconds: 1));
    await tester.sendKeyDownEvent(LogicalKeyboardKey.control);
    await tester.sendKeyEvent(LogicalKeyboardKey.keyZ);
    await tester.sendKeyUpEvent(LogicalKeyboardKey.control);
    await tester.pumpAndSettle();
    expect(shown(tester), lib);
  }, variant: TargetPlatformVariant.only(TargetPlatform.linux));

  test('code is coloured by what its parts are', () {
    String parts(String path, String text) => [
      for (final (a, b, w) in codeParts(path, text))
        '$w:${text.substring(a, b)}',
    ].join(' ');
    expect(
      parts('a.rs', "fn f<'a>() { \"x // y\"; 12 } // let"),
      'word:fn text:"x // y" number:12 remark:// let',
    );
    expect(parts('a.toml', 'x = "a#b" # c'), 'text:"a#b" remark:# c');
    expect(parts('a.txt', 'fn "x"'), '');
    // An open quote does not take the rest for a comment.
    expect(parts('a.dart', "'it\nfor"), 'word:for');
    expect(codeParts('a.rs', 'fn ' * 30000), isEmpty);
    expect(indentOf('a\n  b\n'), '  ');
    expect(indentOf('a\n\tb\n'), '\t');
    expect(indentOf('a\n'), '    ');
  });

  test('a long output keeps its end', () async {
    final source = FakeCodeSource(
      printed: {
        'big': [for (var i = 0; i < 9; i++) '$i${'x' * 99999}\n'],
      },
    );
    final m = CodeModel(source, noChanges(), pause: (_) async {});
    m.setCommand('big');
    await m.runCommand();
    while (m.running) {
      await Future<void>.delayed(Duration.zero);
    }
    expect(m.output.length, lessThanOrEqualTo(outputMax));
    // Not the whole texts: a failure would print them.
    expect(m.output.substring(0, 2), '6x');
    expect(m.output.endsWith('x\n'), true);
  });

  // The real sc in a real project; no network.
  test(
    'edits, builds and tests a project through sc',
    () async {
      final real = Platform.environment['SC_BIN']!;
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final repo = Directory('${dir.path}/repo')..createSync();
      File('${repo.path}/a.txt').writeAsStringSync('walk\n');
      File('${repo.path}/.sc-visibility').writeAsStringSync('public **\n');
      final cli = CliScSource(
        sc: real,
        repo: repo.path,
        environment: {'SC_HOME': '${dir.path}/home'},
      );
      final win = Platform.isWindows;
      final find = '${win ? 'findstr' : 'grep'} jump a.txt';
      await cli.say(['init']);
      final app = appOf(code: CliCodeSource(cli), changes: cli);
      final e = app.environment;
      await e.refresh();
      // Every setting that sc has is said in words, with all its choices.
      for (final s in e.env!.settings) {
        expect(settingWords[s.name]?.choices.keys, s.choices, reason: s.name);
      }
      expect(e.env!.settings, isNotEmpty);
      // It takes each kind of line as the boxes write it.
      for (final l in [
        const EnvLine(Part.setup, value: 'echo ready'),
        const EnvLine(Part.build, value: 'echo built'),
        const EnvLine(Part.task, name: 'say', value: 'echo a = b'),
        EnvLine.command('build', 'off'),
        EnvLine.command('say', 'off'),
        const EnvLine(Part.variable, name: 'EMPTY'),
        const EnvLine(Part.variable, name: 'TWO', value: 'a = b c'),
        const EnvLine(Part.secret, name: 'KEY'),
        const EnvLine(Part.path, value: 'bin'),
        const EnvLine(Part.cache, value: 'out'),
      ]) {
        List<String> all() => [for (final x in e.lines) x.text];
        e
          ..choosePart(l.part)
          ..typeLineName(l.name)
          ..typeLineValue(l.value);
        await e.putLine();
        expect(e.error, isNull);
        expect(all(), contains(l.text));
        e.pickLine(e.lines.firstWhere((x) => x.text == l.text));
        await e.dropLine();
        expect(e.error, isNull);
        expect(all(), isNot(contains(l.text)));
      }
      e
        ..choosePart(Part.test)
        ..typeLineValue(find);
      await e.putLine();
      e
        ..typeVarName('MODE')
        ..typeVarValue('a b');
      await e.setVar();
      e
        ..typeSecretName('API_KEY')
        ..typeSecret('hush-hush-123');
      await e.setSecret();
      await e.choose('agent.permissions', 'confined');
      expect(e.error, isNull);
      expect(e.env!.tasks['test'], find);
      expect(e.env!.here, {'MODE': 'a b'});
      expect(e.env!.secrets.single.isSet, true);
      expect(
        e.env!.settings.firstWhere((s) => s.name == 'agent.permissions').value,
        'confined',
      );
      expect(e.changes, hasLength(3));
      await e.undo(e.changes.first.id);
      expect(
        e.env!.settings.firstWhere((s) => s.name == 'agent.permissions').value,
        'full',
      );

      final m = app.code;
      Future<void> ended() async {
        while (m.running) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
        }
      }

      await m.refresh();
      expect(m.error, isNull);
      expect(m.edited['a.txt'], 'added');
      await m.runTask('test');
      await ended();
      expect(m.job!.state, 'failed');
      await m.open('a.txt');
      m.type('jump\n');
      await m.runTask('test');
      await ended();
      String said() => m.output.replaceAll('\r', '');
      expect((m.job!.state, said(), m.error), ('passed', 'jump\n', null));
      m.setCommand(win ? 'echo %MODE% %API_KEY%' : r'echo $MODE $API_KEY');
      await m.runCommand();
      await ended();
      expect(said(), 'a b [secret API_KEY]\n');
      m.setCommand(win ? 'ping -n 60 127.0.0.1' : 'sleep 60');
      await m.runCommand();
      await m.stop();
      await ended();
      expect(m.job!.state, 'stopped');
      expect(m.error, isNull);
      expect(await cli.log(), isEmpty);
      await app.changes.refresh();
      app.changes.typeMessage('-first');
      await app.changes.commit();
      expect(app.changes.error, isNull);
      expect(app.changes.commits.single.message, '-first');
      expect(app.changes.status!.changes, isEmpty);
    },
    skip: Platform.environment['SC_BIN'] == null
        ? 'set SC_BIN to run against a real sc'
        : false,
  );

  // Red team, December 22: answers that are late say how things stood
  // before, and must not undo what was done since.
  group('answers that are late', () {
    Future<(FakeCodeSource, CodeModel)> opened() async {
      final source = fake();
      final m = CodeModel(source, noChanges(), pause: (_) async {});
      await m.refresh();
      await m.open('src/lib.rs');
      return (source, m);
    }

    test('saving twice is no quarrel with someone else', () async {
      final (source, m) = await opened();
      m.type('one\n');
      final wait = source.late['write'] = Completer();
      final a = m.save();
      await pumpEventQueue();
      m.type('two\n');
      final b = m.save();
      final c = m.save();
      await pumpEventQueue();
      source.late.clear();
      wait.complete();
      await Future.wait([a, b, c]);
      expect(source.texts['src/lib.rs'], 'two\n');
      expect((m.doc!.moved, m.doc!.dirty, m.error), (false, false, null));
      expect(source.asked, ['write src/lib.rs', 'write src/lib.rs']);
    });

    test('a refresh does not bring the text from before back', () async {
      final (source, m) = await opened();
      final wait = source.late['read'] = Completer();
      final r = m.refresh();
      await pumpEventQueue();
      m.type('mine\n');
      await m.save();
      expect(m.doc!.dirty, false);
      wait.complete();
      await r;
      expect((m.doc!.text, m.doc!.moved), ('mine\n', false));
      expect(m.doc!.hash, 'mine\n');
    });

    test('a file made during a refresh is not gone', () async {
      final (source, m) = await opened();
      final wait = source.late['files'] = Completer();
      final r = m.refresh();
      await pumpEventQueue();
      source.late.clear();
      m
        ..setFind('new.txt')
        ..create()
        ..type('made\n');
      await m.save();
      m.type('and more\n');
      wait.complete();
      await r;
      expect(m.doc!.moved, false);
      expect(m.files.map((f) => f.path), contains('new.txt'));
      await m.save();
      expect(source.texts['new.txt'], 'and more\n');
    });

    test('a file the list leaves out is asked after itself', () async {
      final (source, m) = await opened();
      source.leftOut = 'src/lib.rs';
      m.type('mine\n');
      await m.refresh();
      expect(m.doc!.moved, false);
      await m.save();
      await m.refresh();
      expect(m.doc!.path, 'src/lib.rs');
    });

    test('what is typed while Undo all works stays', () async {
      final (source, m) = await opened();
      m.type('one\n');
      final wait = source.late['read'] = Completer();
      final r = m.revert();
      await pumpEventQueue();
      m.type('two\n');
      wait.complete();
      await r;
      expect((m.doc!.text, m.doc!.dirty, m.doc!.moved), ('two\n', true, false));
      await m.save();
      expect(source.texts['src/lib.rs'], 'two\n');
    });

    test('what a sandbox did not give is read with the job', () {
      final j = Job.fromJson({
        'id': 'test-1',
        'name': 'test',
        'command': 'curl',
        'state': 'failed',
        'started': 0,
        'missing': ['It asked for example.com'],
      });
      expect(j.missing, ['It asked for example.com']);
    });

    test('choosing the command that is shown does not double it', () async {
      final (source, m) = await opened();
      final wait = source.late['output'] = Completer();
      await m.runTask('test');
      await pumpEventQueue();
      final again = m.showJob(m.job!);
      await pumpEventQueue();
      source.late.clear();
      wait.complete();
      await again;
      await pumpEventQueue();
      expect('Compiling'.allMatches(m.output).length, lessThanOrEqualTo(1));
      expect(m.job!.state, 'failed');
    });
  });
}
