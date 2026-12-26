// An app that an agent watches or drives (`--agent`) is no person: a real
// `sc` refuses each step that is a person's, asked for through the app's own
// wiring, and takes the same step when a person has the app.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/folders_model.dart';
import 'package:sc_app/landing_source.dart';
import 'package:sc_app/language_source.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/private_source.dart';
import 'package:sc_app/sc_source.dart';

final real = Platform.environment['SC_BIN'];

Matcher refused(String why) =>
    throwsA(isA<ScError>().having((e) => e.message, 'message', contains(why)));

void main() {
  test('who the app works for is told to sc in one place', () {
    Map<String, String> told(bool agent, Map<String, String> env) =>
        sourceFor('sc', '.', forAgent: agent, env: env).environment;
    expect(told(false, const {}), isEmpty);
    expect(told(true, const {}), {'SC_AGENT': 'app'});
    // `sc` takes a blank one for none.
    expect(told(true, const {'SC_AGENT': ' '}), {'SC_AGENT': 'app'});
    // It has a name already, and keeps it.
    expect(told(true, const {'SC_AGENT': 'robot'}), isEmpty);
  });

  AppModel made(
    List<String> args, {
    Directory? home,
    Map<String, String> environment = const {},
  }) => appFor(
    Options.parse(args, const {}, windows: Platform.isWindows),
    started: '.',
    disk: const RealDisk(),
    recent: Recent(home == null ? null : File('${home.path}/recent.json')),
    environment: environment,
  );

  test(
    'Landing offers an agent nothing of a person\'s, however it is told',
    () {
      expect(made(const []).landing.agent, isFalse);
      expect(made(const ['--agent']).landing.agent, isTrue);
      const robot = {'SC_AGENT': 'robot'};
      expect(made(const [], environment: robot).landing.agent, isTrue);
    },
  );

  test(
    'a repository started from the folders is started in its name',
    () async {
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final win = Platform.isWindows;
      final sc = File('${dir.path}/${win ? 'sc.bat' : 'sc'}')
        ..writeAsStringSync(
          win
              ? '@echo %SC_AGENT% %*>>asked\r\n'
              : '#!/bin/sh\necho "\$SC_AGENT \$*" >> asked\n',
        );
      if (!win) Process.runSync('chmod', ['755', sc.path]);
      final m = made(['--sc', sc.path, '--agent'], home: dir);
      final folder = Directory('${dir.path}/new')..createSync();
      await m.folders!.make(folder.path);
      expect(
        File('${folder.path}/asked').readAsStringSync().trim(),
        'app init',
      );
    },
  );

  group(
    'with a real sc',
    skip: real == null ? 'set SC_BIN to run against a real sc' : false,
    () {
      late Directory dir, repo;
      late AppModel person, agent;

      Future<String> run(List<String> a) async {
        final r = await Process.run(real!, a, workingDirectory: repo.path);
        expect(r.exitCode, 0, reason: '$a: ${r.stdout}${r.stderr}');
        return r.stdout as String;
      }

      void write(String name, String text) => File('${repo.path}/$name')
        ..parent.createSync(recursive: true)
        ..writeAsStringSync(text);

      AppModel app(List<String> more) => appFor(
        Options.parse(
          ['--sc', real!, ...more],
          const {},
          windows: Platform.isWindows,
        ),
        repo: repo.path,
        started: repo.path,
        disk: const RealDisk(),
        recent: Recent(File('${dir.path}/recent.json')),
      );
      CliScSource scOf(AppModel m) => (m.landing.source as CliLandingSource).sc;

      /// The same with a home of its own: should `sc` ever take one of these
      /// steps, it is not on the computer of whoever runs this test.
      CliScSource apart(AppModel m) => CliScSource(
        sc: real!,
        repo: repo.path,
        environment: {...scOf(m).environment, 'SC_HOME': '${dir.path}/own'},
      );

      setUp(() async {
        dir = Directory.systemTemp.createTempSync('sc-app-');
        repo = Directory('${dir.path}/repo')..createSync();
        await run(['init']);
        write('.sc-visibility', 'public **\n');
        write('.sc-governance', 'branch main\ncheck tests echo fine\n');
        write('tests/it.rs', '#[test]\nfn it() {\n    assert!(true);\n}\n');
        await run(['commit', '-m', 'first', '--person', 'tester']);
        await run(['init', '--bare', '${dir.path}/hub']);
        await run(['remote', '${dir.path}/hub']);
        await run(['push', 'main']);
        await run(['switch', '-c', 'mine']);
        write('new.txt', 'new\n');
        await run(['commit', '-m', 'new', '--person', 'tester']);
        person = app(const []);
        agent = app(const ['--agent']);
      });
      tearDown(() => dir.deleteSync(recursive: true));

      test('every screen goes through that place', () {
        for (final (m, told) in [
          (person, isEmpty),
          (agent, {'SC_AGENT': 'app'}),
        ]) {
          expect(scOf(m).environment, told);
          expect(m.landing.agent, m == agent);
          for (final sc in [
            m.changes.source,
            m.agents.repo,
            m.code.changesOf,
            m.branches.repo,
            (m.code.source as CliCodeSource).sc,
            (m.environment.source as CliCodeSource).sc,
            (m.agents.source as CliAgentsSource).sc,
            (m.imports.source as CliAgentsSource).sc,
            (m.private.source as CliPrivateSource).sc,
          ]) {
            expect(sc, same(scOf(m)));
          }
        }
      });

      test('Landing: first, stop, resume, and what another put in', () async {
        final a = CliLandingSource(apart(agent));
        final p = CliLandingSource(apart(person));
        await p.add('mine');
        final id = (await p.queue()).waiting.single.id;
        await expectLater(a.putFirst(id), refused('only a person'));
        await expectLater(a.pause('demo'), refused('only a person'));
        await expectLater(a.remove(id), refused('takes out only its own'));
        expect((await p.queue()).pausedWhy, isNull);
        await p.pause('demo');
        await expectLater(a.resume(), refused('only a person'));
        expect((await p.queue()).pausedWhy, 'demo');
        await p.resume();
        await p.putFirst(id);
        await p.remove(id);
        // What an agent may do has its name on it.
        await a.add('mine');
        expect((await p.queue()).waiting.single.by, startsWith('app'));
      });

      test('Changes: the rules, and tests made weaker', () async {
        final a = apart(agent), p = apart(person);
        write('.sc-governance', 'branch main\n');
        await expectLater(a.commit('rules'), refused('an agent cannot'));
        await p.commit('rules');
        write('tests/it.rs', '#[test]\n#[ignore]\nfn it() {}\n');
        await expectLater(a.commit('tests'), refused('An agent cannot'));
        await p.commit('tests');
      });

      test('a merge made here is an agent\'s', () async {
        await run(['switch', 'main']);
        await run(['switch', '-c', 'other']);
        write('more.txt', 'more\n');
        await run(['commit', '-m', 'more', '--person', 'tester']);
        await run(['push', 'other']);
        await run(['switch', 'mine']);
        await CliLandingSource(apart(agent)).bring('other', 'mine');
        final made = (await apart(person).log(limit: 1)).single;
        expect(made.message, startsWith('Merge'));
        expect(made.by.split(', '), contains('app'));
      });

      test('Environment: agents are not let do more', () async {
        final a = CliCodeSource(apart(agent)), p = CliCodeSource(apart(person));
        for (final (name, value) in [
          ('agent.merge', 'on'),
          ('inherit', 'all'),
        ]) {
          await expectLater(
            a.setSetting(name, value),
            refused('only a person turns this on'),
          );
          await p.setSetting(name, value);
        }
      });

      test('Agents: an agent starts no other', () async {
        // A harness that is not there, so that nothing could start.
        File('${dir.path}/own/harnesses.json')
          ..parent.createSync(recursive: true)
          ..writeAsStringSync(
            jsonEncode({
              'robot': {
                'program': '${dir.path}/robot',
                'args': <String>[],
                'output': 'text',
              },
            }),
          );
        await expectLater(
          CliAgentsSource(apart(agent)).start('a task', 'robot'),
          refused('an agent does not start other agents'),
        );
      });

      test('Code: a language server is not turned on', () async {
        final link = CliLanguageLink(apart(agent));
        addTearDown(link.close);
        await expectLater(
          link.ask('on', {'name': 'rust-analyzer', 'seen': '/x'}),
          refused('only a person'),
        );
      });

      test('Private files: nobody is let in or out', () async {
        final a = CliPrivateSource(apart(agent));
        final p = CliPrivateSource(apart(person));
        await p.setup();
        final key = (await p.status()).key!;
        for (final act in <Future<Object?> Function()>[
          a.setup,
          () => a.newRecovery('${dir.path}/r.key'),
          () => a.backup('${dir.path}/copy'),
          a.closeKey,
          () => a.recover('${dir.path}/r.key'),
          () => a.share('eve', key, had: null),
          () => a.remove('eve', had: key),
          () => a.accept('eve', key),
        ]) {
          await expectLater(act(), refused('a person decides'));
        }
        expect(agent.private.mayAct, false);
      });
    },
  );
}
