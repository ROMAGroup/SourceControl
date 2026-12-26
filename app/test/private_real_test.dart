// The Private files screen's model with a real `sc`, when SC_BIN points at
// one, and with a real host, when `sc-host` was built beside it.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/private_model.dart';
import 'package:sc_app/private_source.dart';
import 'package:sc_app/sc_source.dart';

import 'common.dart';

final sc = Platform.environment['SC_BIN'] ?? '';
final hostBin = sc.endsWith('.exe')
    ? '${sc.substring(0, sc.length - 4)}-host.exe'
    : '$sc-host';

/// A person at a computer of their own, with `game` as the repository.
class Desk {
  Desk(Directory all, this.person) : dir = Directory('${all.path}/$person') {
    Directory('${dir.path}/game').createSync(recursive: true);
    model = PrivateModel(
      CliPrivateSource(
        CliScSource(repo: '${dir.path}/game', sc: sc, environment: env),
        home: dir.path,
      ),
      clock: steps(),
      onEvent: said.add,
    );
  }
  final String person;
  final Directory dir;
  final said = <String>[];
  late final PrivateModel model;
  late final Map<String, String> env = {
    'SC_HOME': '${dir.path}/settings',
    'SC_PERSON': person,
  };

  Future<String> run(List<String> args, {String input = ''}) async {
    final p = await Process.start(
      sc,
      args,
      workingDirectory: '${dir.path}/game',
      environment: env,
    );
    p.stdin.write(input);
    unawaited(p.stdin.close().catchError((Object _) {}));
    final out = p.stdout.transform(utf8.decoder).join();
    final err = p.stderr.transform(utf8.decoder).join();
    expect(await p.exitCode, 0, reason: '$args: ${await err}');
    return out;
  }

  File file(String path) => File('${dir.path}/$path');

  void put(String path, String text) => file(path)
    ..createSync(recursive: true)
    ..writeAsStringSync(text);

  /// Types [boxes], presses what [press] is, and agrees.
  Future<void> does(
    Map<String, String> boxes,
    FutureOr<void> Function() press,
  ) async {
    boxes.forEach(model.type);
    await press();
    expect(model.error, isNull);
    expect(model.asking, isNotNull, reason: model.notice);
    await model.yes();
    expect(model.error, isNull);
  }

  /// Every key file under this desk is in nothing that the app says.
  void nothingSaid() {
    final heard = '${jsonEncode(model.dumpState())}${said.join()}';
    var files = 0;
    for (final f in dir.listSync(recursive: true).whereType<File>()) {
      final s = f.path.endsWith('.key') || f.path.contains('.key.')
          ? f.readAsStringSync().trim()
          : '';
      if (!s.contains('-key-v1:')) continue;
      files++;
      expect(heard, isNot(contains(s.split(':').last)), reason: f.path);
    }
    expect(files, greaterThan(0));
  }
}

void main() {
  late Directory all;
  setUp(() => all = Directory.systemTemp.createTempSync('sc-private-'));
  tearDown(() => all.deleteSync(recursive: true));

  test('a key is made, kept twice, lost and found again', () async {
    final ada = Desk(all, 'ada'), m = ada.model;
    Directory('${ada.dir.path}/usb').createSync();
    await ada.run(['init']);
    await m.refresh();
    expect(m.error, isNull);
    expect(m.status!.vault, VaultState.none);
    // `~` and a folder instead of a file are as a person types them.
    await ada.does({PrivateModel.recoveryFile: '~/usb'}, m.makeVault);
    expect(m.status!.vault, VaultState.ready);
    expect(m.status!.recovery, isTrue);
    final key = m.status!.key;
    expect(personKeyIn(key!), key);
    final recovery = ada.file('usb/sourcecontrol-recovery.key');
    expect(recovery.existsSync(), isTrue);
    m
      ..type(PrivateModel.checkFile, recovery.path)
      ..type(PrivateModel.backupFolder, '~/usb');
    await m.checkRecovery();
    expect(m.error, isNull);
    await m.backup();
    expect(m.error, isNull);
    ada.nothingSaid();

    // Another key does not open it, and what is wrong is said without it.
    final other = Desk(all, 'bob');
    await other.model.refresh();
    await other.does({
      PrivateModel.recoveryFile: '~/r.key',
    }, other.model.makeVault);
    m.type(PrivateModel.checkFile, other.file('r.key').path);
    await m.checkRecovery();
    expect(m.error, isNotNull);

    final copy = Directory('${ada.dir.path}/usb')
        .listSync()
        .firstWhere((e) => e is Directory);
    Directory('${ada.dir.path}/settings').renameSync('${ada.dir.path}/gone');
    await m.refresh();
    expect(m.status!.vault, VaultState.none);
    await ada.does({
      PrivateModel.recoverFile: recovery.path,
      PrivateModel.recoverFrom: copy.path,
    }, m.recover);
    expect(m.status!.key, key);
    ada.nothingSaid();
  }, skip: sc.isEmpty ? 'set SC_BIN' : false);

  test('somebody is let in, reads, and is taken out', () async {
    final free = await ServerSocket.bind('127.0.0.1', 0);
    final at = '127.0.0.1:${free.port}';
    await free.close();
    final env = {
      'SC_HOST_DATA': '${all.path}/host',
      'SC_HOST_LISTEN': at,
      'SC_HOST_FREE_GB': '0',
    };
    Future<String> host(List<String> args) async {
      final r = await Process.run(hostBin, args, environment: env);
      expect(r.exitCode, 0, reason: '$args: ${r.stderr}');
      return r.stdout as String;
    }

    await host(['setup', '--name', 'studio', '--at', at]);
    await host(['repository', 'add', 'game']);
    for (final (who, may) in [('ada', 'admin'), ('bob', 'push')]) {
      await host(['account', 'add', who]);
      await host(['grant', who, 'game', may]);
    }
    final running = await Process.start(hostBin, ['run'], environment: env);
    unawaited(running.stdout.drain<void>());
    final up = Completer<void>();
    running.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen((l) {
          if (l.endsWith(' ready') && !up.isCompleted) up.complete();
        });
    addTearDown(() async {
      running.kill();
      await running.exitCode;
    });
    await up.future;
    Future<void> join(Desk d) async => d.run(
      ['host', 'join', '-'],
      input:
          '${jsonDecode(await host(['--json', 'invite', d.person]))['invite']}\n',
    );

    final ada = Desk(all, 'ada'), bob = Desk(all, 'bob');
    await join(ada);
    await join(bob);
    await ada.model.refresh();
    await ada.does({}, ada.model.makeVault);
    await ada.run(['init']);
    ada
      ..put('game/.sc-visibility', 'public **\nprivate design/**\n')
      ..put('game/design/plan.txt', 'the plan');
    await ada.run(['remote', 'sc://studio/game']);
    await ada.run(['commit', '-m', 'x']);
    await ada.run(['push']);
    await bob.run(['clone', 'sc://studio/game', '.']);
    final a = ada.model, b = bob.model;
    await a.refresh();
    await b.refresh();
    expect(a.status!.host, isTrue);
    expect(b.status!.missing, isTrue);
    await bob.does({}, b.makeVault);

    await ada.does({
      PrivateModel.shareName: 'bob',
      PrivateModel.shareKey: b.status!.key!,
    }, a.share);
    expect(a.status!.readers.map((r) => r.name), ['ada', 'bob']);
    await b.askHost();
    expect(b.error, isNull);
    await bob.does({
      PrivateModel.acceptName: 'ada',
      PrivateModel.acceptKey: a.status!.key!,
    }, b.accept);
    expect(bob.file('game/design/plan.txt').readAsStringSync(), 'the plan');
    expect(b.status!.missing, isFalse);

    final his = a.status!.readers.singleWhere((r) => r.name == 'bob');
    await ada.does({}, () => a.remove(his));
    expect(a.status!.readers.map((r) => r.name), ['ada']);
    expect(a.status!.changes, hasLength(greaterThan(1)));
    ada.nothingSaid();
    bob.nothingSaid();
  }, skip: File(hostBin).existsSync() ? false : 'build sc-host beside SC_BIN');
}
