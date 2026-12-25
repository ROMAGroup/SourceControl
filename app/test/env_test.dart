// The Environment screen, driven by semantics id.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/widgets.dart' show Semantics, Size;
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/env_model.dart';
import 'package:sc_app/env_words.dart';
import 'package:sc_app/sc_source.dart';

import 'common.dart';

FakeCodeSource fake() =>
    FakeCodeSource(
        envValue: const Env(
          setup: ['npm ci'],
          tasks: {'build': 'make', 'lint': 'eslint .'},
          guessed: {'build'},
          vars: {'MODE': 'dev'},
          here: {'PORT': '8080'},
          paths: ['bin'],
          cache: ['build'],
          secrets: [
            Secret('API_KEY', isSet: false, needed: true),
            Secret('TOKEN', isSet: true, needed: false),
          ],
          settings: [
            Setting(name: 'jobs', value: 'all', about: 'Cores', changed: false),
            Setting(
              name: 'agent.permissions',
              value: 'full',
              about: 'What an agent may do',
              changed: true,
              choices: ['full', 'confined'],
            ),
          ],
          cores: 8,
        ),
      )
      ..changesValue = const [
        EnvChange(id: 4, kind: 'var', name: 'A', after: '1', undid: 3),
        EnvChange(id: 3, kind: 'var', name: 'A', before: '1', by: 'claude'),
        EnvChange(id: 2, kind: 'secret', name: 'TOKEN', after: '', gone: true),
        EnvChange(
          id: 1,
          kind: 'setting',
          name: 'jobs',
          after: '2',
          by: 'claude',
        ),
      ];

void main() {
  testWidgets('what an agent set waits for the person', (tester) async {
    big(tester, size: const Size(1200, 2600));
    final source = FakeCodeSource(
      envValue: Env.fromJson(
        jsonDecode('''{
          "setup": [], "tasks": {}, "guessed": [], "paths": [], "cache": [],
          "vars": [], "secrets": [], "settings": [], "cores": 1,
          "here": [{"name": "CC", "value": "./cc", "by_agent": true},
                   {"name": "PORT", "value": "1", "by_agent": false}]}''')
            as Map<String, Object?>,
      ),
    );
    final m = appOf(code: source, screen: Screen.environment);
    await open(tester, m);
    expect(id('use-var:PORT'), findsNothing);
    expect(m.environment.dumpState()['by_agents'], ['CC']);
    await tap(tester, 'use-var:CC');
    expect(source.asked, contains('var CC=./cc'));
  });

  testWidgets('a line of .sc-env is chosen, changed and taken out', (
    tester,
  ) async {
    big(tester, size: const Size(1200, 2600));
    final source = fake();
    final m = appOf(code: source, screen: Screen.environment);
    await open(tester, m);
    expect(find.text('Commands use 8 cores.'), findsOneWidget);
    expect(find.text('worked out'), findsOneWidget);
    await tap(tester, 'line:task lint eslint .');
    expect(m.dumpState()['line'], 'task lint eslint .');
    final row = find.byWidgetPredicate(
      (w) =>
          w is Semantics &&
          w.properties.identifier == 'line:task lint eslint .',
    );
    expect(tester.widget<Semantics>(row).properties.selected, isTrue);
    // As it is, there is nothing to save.
    expect(m.environment.canPut, isFalse);
    await typeIn(tester, 'line-value', 'eslint src');
    await tap(tester, 'put-line');
    expect((m.dumpState()['line'], m.dumpState()['picked']), ('', null));
    await tap(tester, 'line:var MODE=dev');
    // What was chosen goes, whatever stands in the boxes; and that stays.
    await typeIn(tester, 'line-value', 'other');
    await tap(tester, 'drop-line');
    expect(source.asked, ['put task lint eslint src', 'drop var MODE=dev']);
    expect(m.dumpState()['line'], 'var MODE=other');
    expect(m.environment.picked, isNull);
    // As it was written, it goes with it.
    await tap(tester, 'line:var MODE=dev');
    await tap(tester, 'drop-line');
    expect(m.dumpState()['line'], '');
    // One that was worked out can be written down, not taken out.
    await tap(tester, 'line:build make');
    expect((m.environment.canPut, m.environment.canDrop), (true, false));
  });

  testWidgets('each kind of line has the boxes it needs', (tester) async {
    big(tester, size: const Size(1200, 2600));
    final source = fake();
    final m = appOf(code: source, screen: Screen.environment);
    await open(tester, m);
    for (final (part, name, value, line) in const [
      ('test', null, 'cargo test', 'test cargo test'),
      ('build', null, 'cargo build', 'build cargo build'),
      ('task', 'fmt', 'cargo fmt', 'task fmt cargo fmt'),
      ('setup', null, 'npm ci --now', 'setup npm ci --now'),
      ('var', 'A', 'b = c', 'var A=b = c'),
      ('var', 'EMPTY', '', 'var EMPTY='),
      ('secret', 'KEY', null, 'secret KEY'),
      ('path', null, 'tools', 'path tools'),
      ('cache', null, 'out', 'cache out'),
    ]) {
      await tap(tester, 'part:$part');
      expect(id('line-name'), name == null ? findsNothing : findsOneWidget);
      expect(id('line-value'), value == null ? findsNothing : findsOneWidget);
      expect(m.environment.canPut, isFalse, reason: line);
      // Several of these stand beside each other.
      final adds = const {'setup', 'path', 'cache'}.contains(part);
      expect(find.text('Add'), adds ? findsOneWidget : findsNothing);
      if (name != null) await typeIn(tester, 'line-name', name);
      if (value != null) await typeIn(tester, 'line-value', value);
      expect(m.dumpState()['line'], line);
      await tap(tester, 'put-line');
      expect(source.asked.last, 'put $line');
      expect((m.environment.lineName, m.environment.lineValue), ('', ''));
    }
    // A name of two words, or with a sign in it, would be read as another.
    await tap(tester, 'part:var');
    await typeIn(tester, 'line-value', ' x ');
    for (final (name, can) in [('A B', false), ('A=B', false), ('A', true)]) {
      await typeIn(tester, 'line-name', name);
      expect(m.environment.canPut, can, reason: name);
    }
    expect(m.dumpState()['line'], 'var A=x');
    // Build and test are not other commands.
    await tap(tester, 'part:task');
    await typeIn(tester, 'line-name', 'build');
    expect(m.dumpState()['line'], 'build x');
    // Another kind keeps what was typed, and is no longer the chosen line.
    await tap(tester, 'line:build make');
    await tap(tester, 'part:test');
    expect(m.environment.picked, isNull);
    expect(m.dumpState()['line'], 'test make');
  });

  testWidgets('settings are said in words, with their own name', (
    tester,
  ) async {
    big(tester, size: const Size(1200, 2600));
    final m = appOf(code: fake(), screen: Screen.environment);
    await open(tester, m);
    const change = EnvChange(
      id: 1,
      kind: 'setting',
      name: 'agent.permissions',
      after: 'confined',
    );
    expect(
      EnvModel.words(change),
      'set “What agents may do” to Edit files only',
    );
    expect(settingWords['agent.merge']!.choices, {'on': 'On', 'off': 'Off'});
    expect(find.text('What agents may do'), findsOneWidget);
    expect(find.text('✓ Everything'), findsOneWidget);
    expect(find.text('Edit files only'), findsOneWidget);
    expect(find.text('agent.permissions'), findsOneWidget);
    expect(
      find.text('set “Processor cores for builds and tests” to 2'),
      findsOneWidget,
    );
    const unknown = Setting(
      name: 'new.one',
      value: 'a',
      about: 'As sc says it',
      changed: false,
    );
    expect(
      (unknown.title, unknown.words, unknown.choice('a')),
      ('new.one', 'As sc says it', 'a'),
    );
  });

  testWidgets('variables, secrets, settings and undo', (tester) async {
    big(tester, size: const Size(1200, 2600));
    final source = fake();
    final events = <String>[];
    final m = appOf(
      code: source,
      screen: Screen.environment,
      onEvent: events.add,
    );
    await open(tester, m);
    await tap(tester, 'remove-var:PORT');
    await typeIn(tester, 'var-name', 'PORT');
    await typeIn(tester, 'var-value', '90 91');
    await tap(tester, 'set-var');
    // The missing one is chosen, so only its value is typed.
    await tap(tester, 'secret:API_KEY');
    await typeIn(tester, 'secret-value', 'hush-hush');
    expect(jsonEncode(m.dumpState()), isNot(contains('hush')));
    await tap(tester, 'set-secret');
    await tap(tester, 'remove-secret:TOKEN');
    await tap(tester, 'setting:agent.permissions:confined');
    await tap(tester, 'reset-setting:agent.permissions');
    await typeIn(tester, 'setting:jobs', '3');
    await tap(tester, 'save-setting:jobs');
    await tap(tester, 'undo:1');
    expect(source.asked, [
      'var PORT=null',
      'var PORT=90 91',
      'secret API_KEY=hush-hush',
      'secret TOKEN=null',
      'setting agent.permissions=confined',
      'setting agent.permissions=null',
      'setting jobs=3',
      'undo 1',
    ]);
    // Only what can be taken back offers it.
    expect(id('undo:2'), findsNothing);
    expect(id('undo:3'), findsNothing);
    expect(id('undo:4'), findsNothing);
    expect(events.join(), isNot(contains('hush')));
    expect(m.environment.secret, '');
  });

  testWidgets('what is refused is said, and what was typed stays', (
    tester,
  ) async {
    big(tester, size: const Size(1200, 2600));
    final source = fake()
      ..errorOn = ('change', const ScError('env', 2, 'sc: not a name'));
    final m = appOf(code: source, screen: Screen.environment);
    await open(tester, m);
    await typeIn(tester, 'line-value', 'nonsense');
    await tap(tester, 'put-line');
    expect(m.dumpState()['error'], 'sc: not a name');
    expect(m.dumpState()['line'], 'test nonsense');
  });

  test('a line typed while another is saved stays', () async {
    final source = fake();
    final m = EnvModel(source);
    await m.refresh();
    m.typeLineValue('make check');
    final wait = source.late['put'] = Completer();
    final done = m.putLine();
    m
      ..choosePart(Part.variable)
      ..typeLineName('A');
    wait.complete();
    await done;
    expect(m.line.text, 'var A=make check');

    // Saved while its text was typed back: that is a change again.
    m.pickLine(m.lines.first);
    m.typeLineValue('npm install');
    final third = source.late['put'] = Completer();
    final put = m.putLine();
    m.typeLineValue('npm ci');
    third.complete();
    await put;
    expect((m.picked!.text, m.canPut), ('setup npm install', true));

    m.pickLine(m.lines.first);
    final again = source.late['drop'] = Completer();
    final gone = m.dropLine();
    m.typeLineValue('npm install');
    again.complete();
    await gone;
    expect((m.picked, m.line.text), (null, 'setup npm install'));
  });

  test('what is switched off is listed, and steps that were guessed', () async {
    final m = EnvModel(
      FakeCodeSource(
        envValue: const Env(
          setup: ['npm install'],
          off: ['test', 'lint'],
          guessed: {'setup'},
        ),
      ),
    );
    await m.refresh();
    expect(
      [for (final l in m.lines) l.text],
      ['setup npm install', 'test off', 'task lint off'],
    );
    expect(m.endsGuess, isFalse);
    m.choosePart(Part.setup);
    expect(m.endsGuess, isTrue);
  });

  testWidgets('a step beside those that were guessed says what it does', (
    tester,
  ) async {
    big(tester, size: const Size(1200, 2600));
    final m = appOf(
      code: FakeCodeSource(
        envValue: const Env(setup: ['npm install'], guessed: {'setup'}),
      ),
      screen: Screen.environment,
    );
    await open(tester, m);
    expect(find.textContaining('takes their place'), findsNothing);
    await tap(tester, 'part:setup');
    expect(find.textContaining('takes their place'), findsOneWidget);
  });

  test('build output that sc worked out is not said to be written', () async {
    final m = EnvModel(
      FakeCodeSource(
        envValue: const Env(
          cache: ['target', 'out'],
          guessed: {'cache target', 'out'},
        ),
      ),
    );
    await m.refresh();
    expect(
      [for (final l in m.lines) (l.text, l.guessed)],
      [('cache target', true), ('cache out', false)],
    );
  });
}
