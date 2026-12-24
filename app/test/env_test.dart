// The Environment screen, driven by semantics id.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/widgets.dart' show Size;
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/env_model.dart';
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
    await typeIn(tester, 'line', 'task lint eslint src');
    await tap(tester, 'put-line');
    await tap(tester, 'line:var MODE=dev');
    await tap(tester, 'drop-line');
    expect(source.asked, ['put task lint eslint src', 'drop var MODE=dev']);
    expect(m.dumpState()['line'], '');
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
    await typeIn(tester, 'line', 'nonsense');
    await tap(tester, 'put-line');
    expect(m.dumpState()['error'], 'sc: not a name');
    expect(m.dumpState()['line'], 'nonsense');
  });

  test('a line typed while another is saved stays', () async {
    final source = fake();
    final m = EnvModel(source);
    await m.refresh();
    m.line = 'test make check';
    final wait = source.late['put'] = Completer();
    final done = m.putLine();
    m.line = 'var A=1';
    wait.complete();
    await done;
    expect(m.line, 'var A=1');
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
    expect(m.lines, [('cache target', true), ('cache out', false)]);
  });
}
