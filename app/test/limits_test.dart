// How long the app waits for an `sc` that does not end.
@TestOn('!windows')
library;

import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/agents_source.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/sc_source.dart';

import 'helpers.dart';

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('sc-limits-'));
  tearDown(() => dir.deleteSync(recursive: true));

  /// An `sc` that writes down its process number and then runs [then].
  CliScSource that(
    String then, {
    Duration limit = const Duration(seconds: 2),
    Duration? long,
  }) {
    final sc = File('${dir.path}/sc')
      ..writeAsStringSync('#!/bin/sh\necho \$\$ >> pids\n$then\n');
    Process.runSync('chmod', ['755', sc.path]);
    return CliScSource(
      sc: sc.path,
      repo: dir.path,
      readLimit: limit,
      workLimit: limit,
      longLimit: long ?? limit,
    );
  }

  bool runs(String pid) => Process.runSync('kill', ['-0', pid]).exitCode == 0;
  List<String> pids() => File('${dir.path}/pids').readAsLinesSync();

  Future<void> ended(String pid) async {
    for (var i = 0; i < 100 && runs(pid); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 20));
    }
  }

  Future<String> why(Future<Object?> asked) async {
    try {
      await asked;
    } on ScError catch (e) {
      return e.message;
    }
    return 'it ended';
  }

  test('one that only reads is ended, and the screen says so', () async {
    final source = that('exec sleep 30');
    expect(await why(source.status()), contains('gave no answer in 2 seconds'));
    await ended(pids().last);
    expect(runs(pids().last), isFalse);
    // The app goes on: it is no longer reading.
    final m = appOf(that('exec sleep 30'));
    await m.refresh();
    expect((m.changes.loading, m.changes.held), (false, false));
    expect(m.error, contains('gave no answer'));
    // `sc` was not asked once more what is wrong.
    final before = pids().length;
    await why(source.status());
    expect(pids(), hasLength(before + 1));
  });

  /// All the app asks `sc` to do, by whether it changes anything.
  (
    Map<String, Future<Object?> Function()>,
    Map<String, Future<Object?> Function()>,
  )
  all(CliScSource sc) {
    final code = CliCodeSource(sc), agents = CliAgentsSource(sc);
    return (
      {
        'status': sc.status,
        'log': sc.log,
        'journal': sc.journal,
        'patch': () => sc.patch('a'),
        'show': () => sc.show('a'),
        'patchIn': () => sc.patchIn('a', 'b'),
        'conflicts': sc.conflicts,
        'branches': sc.branches,
        'forecasts': sc.forecasts,
        'forecast': () => sc.forecast('a'),
        'between': () => sc.between('a', 'b'),
        'patchBetween': () => sc.patchBetween('a', 'b', 'c'),
        'files': code.files,
        'read': () => code.read('a'),
        'search': () => code.search('a'),
        'jobs': code.jobs,
        'output': () => code.output('a', 0),
        'env': code.env,
        'envChanges': code.envChanges,
        'runs': agents.runs,
        'harnesses': agents.harnesses,
        'reached': () => agents.reached('a'),
        'imports': agents.imports,
      },
      {
        'commit': () => sc.commit('m'),
        'undo': sc.undo,
        'resolve': () => sc.resolve('a', 'ours'),
        'abortMerge': sc.abortMerge,
        'merge': () => sc.merge('a'),
        'switchTo': () => sc.switchTo('a'),
        'init': sc.init,
        'write': () => code.write('a', 'b', 'c'),
        'delete': () => code.delete('a'),
        'startTask': () => code.startTask('build'),
        'startTask, own': () => code.startTask('mine'),
        'startCommand': () => code.startCommand('a'),
        'stopJob': () => code.stopJob('a'),
        'putLine': () => code.putLine('a'),
        'dropLine': () => code.dropLine('a'),
        'setVar': () => code.setVar('a', 'b'),
        'setVar, none': () => code.setVar('a', null),
        'setSecret': () => code.setSecret('a', 'b'),
        'setSetting': () => code.setSetting('a', 'b'),
        'setSetting, none': () => code.setSetting('a', null),
        'undo of a setting': () => code.undo(1),
        'stop': () => agents.stop('a'),
        'newer': agents.newer,
        'update': () => agents.update('a'),
      },
    );
  }

  test('only one that changes nothing is ended', () async {
    final sc = that('exec sleep 20', limit: const Duration(seconds: 3));
    final (reads, writes) = all(sc);
    Future<List<String>> askAll(
      Map<String, Future<Object?> Function()> what,
      String said,
    ) async {
      final file = File('${dir.path}/pids');
      if (file.existsSync()) file.deleteSync();
      await Future.wait([
        for (final MapEntry(key: name, value: ask) in what.entries)
          () async {
            expect(await why(ask()), contains(said), reason: name);
          }(),
      ]);
      expect(pids(), hasLength(what.length));
      return pids();
    }

    for (final pid in await askAll(reads, 'so it was ended')) {
      await ended(pid);
      expect(runs(pid), isFalse);
    }
    for (final pid in await askAll(writes, 'may still be running')) {
      expect(runs(pid), isTrue);
      Process.killPid(int.parse(pid));
    }
  });

  test('what has much to read or to test may take longer', () async {
    final sc = that(
      'exec sleep 20',
      limit: const Duration(seconds: 1),
      long: const Duration(seconds: 6),
    );
    final (reads, writes) = all(sc);
    final slow = <String>{};
    await Future.wait([
      for (final MapEntry(key: name, value: ask) in {
        ...reads,
        ...writes,
      }.entries)
        () async {
          final t = Stopwatch()..start();
          await why(ask());
          if (t.elapsed >= const Duration(seconds: 6)) slow.add(name);
        }(),
    ]);
    expect(slow, {
      ...{'status', 'patch', 'conflicts', 'forecasts', 'forecast'},
      ...{'between', 'patchBetween', 'search', 'commit', 'merge'},
    });
  });

  test('an agent works for as long as it wants', () async {
    final agents = CliAgentsSource(
      that('sleep 1; echo {}', limit: const Duration(milliseconds: 100)),
    );
    expect(await why(agents.start('do it', 'robot')), 'it ended');
  });

  test('what is ready in time is not touched', () async {
    final source = that('echo "[]"');
    expect(await source.log(), isEmpty);
  });

  test('that one branch needs the vault is an answer', () async {
    final said = jsonEncode([
      for (final (name, what) in [('a', 'needs-vault'), ('b', 'would-merge')])
        {
          ...{'branch': name, 'tip': 'aaaa', 'by': 'sam', 'base': null},
          ...{'outcome': what, 'conflicts': <String>[]},
        },
    ]);
    final all = await that("echo '$said'; exit 2").forecasts();
    expect(all.map((f) => f.outcome), ['needs-vault', 'would-merge']);
    // Of one branch too: that is what choosing it asks.
    final one = jsonEncode([(jsonDecode(said) as List<Object?>).first]);
    final a = await that("echo '$one'; exit 2").forecast('a');
    expect(a.outcome, 'needs-vault');
    // The same number without one is a failure.
    final failed = that('echo "sc: no such thing" >&2; exit 2').forecasts();
    expect(await why(failed), contains('no such thing'));
  });

  test('without another word it is minutes', () {
    final s = CliScSource(sc: 'sc', repo: '.');
    expect(
      (s.readLimit.inMinutes, s.workLimit.inMinutes, s.longLimit.inMinutes),
      (2, 10, 60),
    );
  });
}
