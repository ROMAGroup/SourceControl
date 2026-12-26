// An `sc` that does not end, on every system. More in limits_test.dart.
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/landing_source.dart';
import 'package:sc_app/sc_source.dart';

void main() {
  late Directory dir;
  setUp(() => dir = Directory.systemTemp.createTempSync('sc-hangs-'));
  tearDown(() async {
    File([dir.path, 'stop'].join(Platform.pathSeparator)).createSync();
    await Future<void>.delayed(const Duration(milliseconds: 300));
    // (On Windows not before what works in it has ended.)
    for (var i = 0; ; i++) {
      try {
        return dir.deleteSync(recursive: true);
      } on FileSystemException {
        if (i == 100) rethrow;
        await Future<void>.delayed(const Duration(milliseconds: 50));
      }
    }
  });

  Future<String> why(Future<Object?> asked) async {
    try {
      await asked;
    } on ScError catch (e) {
      return e.message;
    }
    return 'it ended';
  }

  test('one that hangs is ended where it only reads', () async {
    // Until `stop` is there it writes on. It starts nothing else.
    final sc = Platform.isWindows
        ? (File('${dir.path}\\sc.bat')..writeAsStringSync(
            '@echo off\r\n:l\r\necho x>>alive\r\n'
            'if not exist stop goto l\r\n',
          ))
        : (File('${dir.path}/sc')..writeAsStringSync(
            '#!/bin/sh\nwhile [ ! -e stop ]; do echo x >> alive; done\n',
          ));
    if (!Platform.isWindows) Process.runSync('chmod', ['755', sc.path]);
    const limit = Duration(seconds: 3);
    final source = CliScSource(
      sc: sc.path,
      repo: dir.path,
      readLimit: limit,
      workLimit: limit,
      longLimit: limit,
    );
    final alive = File([dir.path, 'alive'].join(Platform.pathSeparator));
    Future<bool> writesOn() async {
      await Future<void>.delayed(const Duration(milliseconds: 500));
      final was = alive.lengthSync();
      await Future<void>.delayed(const Duration(seconds: 1));
      return alive.lengthSync() > was;
    }

    expect(await why(source.log()), contains('so it was ended'));
    expect(await writesOn(), isFalse);
    // `queue` alone only reads; with a word after it, it does something.
    final queue = CliLandingSource(source);
    expect(await why(queue.queue()), contains('so it was ended'));
    expect(await writesOn(), isFalse);
    expect(await why(source.abortMerge()), contains('may still be running'));
    expect(await writesOn(), isTrue);
  });

  test('without another word it is minutes', () {
    final s = CliScSource(sc: 'sc', repo: '.');
    expect(
      (s.readLimit.inMinutes, s.workLimit.inMinutes, s.longLimit.inMinutes),
      (2, 10, 60),
    );
  });
}
