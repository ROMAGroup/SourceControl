// How long the app waits for an `sc` that does not end.
@TestOn('!windows')
library;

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
  CliScSource that(String then, {Duration limit = const Duration(seconds: 1)}) {
    final sc = File('${dir.path}/sc')
      ..writeAsStringSync('#!/bin/sh\necho \$\$ >> pids\n$then\n');
    Process.runSync('chmod', ['755', sc.path]);
    return CliScSource(
      sc: sc.path,
      repo: dir.path,
      readLimit: limit,
      workLimit: limit,
      checksLimit: limit,
    );
  }

  bool runs(String pid) => Process.runSync('kill', ['-0', pid]).exitCode == 0;
  List<String> pids() => File('${dir.path}/pids').readAsLinesSync();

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
    expect(await why(source.status()), contains('gave no answer in 1 seconds'));
    for (var i = 0; i < 40 && runs(pids().last); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    expect(runs(pids().last), isFalse);
    // The app goes on: it is no longer reading.
    final m = appOf(that('exec sleep 30'));
    await m.refresh();
    expect((m.changes.loading, m.changes.held), (false, false));
    expect(m.error, contains('gave no answer'));
  });

  test('one that changes something is left to end by itself', () async {
    final source = that('exec sleep 3');
    for (final asked in [
      source.commit('m'),
      source.merge('topic'),
      source.abortMerge(),
      source.switchTo('topic'),
      source.init(),
      CliCodeSource(source).delete('a'),
      CliAgentsSource(source).stop('run'),
    ]) {
      expect(await why(asked), contains('may still be running'));
      expect(runs(pids().last), isTrue);
    }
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

  test('without another word it is minutes', () {
    final s = CliScSource(sc: 'sc', repo: '.');
    expect(
      (s.readLimit.inMinutes, s.workLimit.inMinutes, s.checksLimit.inMinutes),
      (2, 10, 60),
    );
  });
}
