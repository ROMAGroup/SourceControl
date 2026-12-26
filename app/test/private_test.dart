// The Private files screen, driven by semantics id.
import 'dart:convert';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/private_model.dart';
import 'package:sc_app/private_source.dart';
import 'package:sc_app/sc_source.dart';

import 'common.dart';

String keyOf(String digit) => 'sc-person-v1:${digit * 72}';
final mine = keyOf('a'), bobs = keyOf('b'), zoes = keyOf('c');

/// The letters of a key that nobody has.
final madeUp = '0123456789abcdef' * 4;

PrivateStatus ready({List<Reader>? readers, bool recovery = true}) =>
    PrivateStatus(
      vault: VaultState.ready,
      recovery: recovery,
      key: mine,
      host: true,
      readers:
          readers ??
          [
            Reader('ada', mine, me: true, word: const ['ada']),
            Reader('bob', bobs, word: const ['ada']),
            Reader('zoe', zoes, word: const ['bob']),
          ],
      changes: const [(1766600000, 'ada let bob in')],
      doubts: const [('zoe', 'bob')],
    );

Future<AppModel> show(
  WidgetTester tester,
  FakePrivateSource source, {
  bool forAgent = false,
  void Function(String)? onEvent,
}) async {
  big(tester, size: const Size(1200, 3000));
  final m = appOf(
    private: source,
    screen: Screen.private,
    forAgent: forAgent,
    onEvent: onEvent,
  );
  await open(tester, m);
  return m;
}

void main() {
  test('a secret key is known however it was copied', () {
    final wrapped = '${madeUp.substring(0, 40)}\n  ${madeUp.substring(40)}';
    for (final s in [
      'sc-vault-key-v1:$madeUp',
      ' sc-recovery-key-v1:$madeUp \r\n',
      'sc-approver-key-v1:$madeUp',
      'sc-runner-key-v1:$madeUp',
      'my key is SC-VAULT-KEY-V1: $wrapped',
      'sc-vault-\u200bkey-v1:$madeUp',
      'sc-vault-key-v1:', // the rest comes with the next paste
      madeUp,
      madeUp.toUpperCase(),
      '"$madeUp"\n',
      wrapped,
      '${madeUp.substring(0, 32)}\u00ad${madeUp.substring(32)}',
      '$bobs $madeUp',
      'the key I made $madeUp', // a word that ends in letters of a key
      'sc-person-v1: is not this: $madeUp',
    ]) {
      expect(holdsSecret(s), isTrue, reason: s);
    }
    for (final s in [
      '',
      'bob',
      bobs,
      'sc private accept --name bob $bobs',
      '${bobs.substring(0, 30)}\n${bobs.substring(30)}',
      '/media/usb/recovery.key',
      // While it is being typed.
      for (var n = 1; n < bobs.length; n++) bobs.substring(0, n),
    ]) {
      expect(holdsSecret(s), isFalse, reason: s);
    }
  });

  test('a person\'s key is found among words, whole or not at all', () {
    expect(personKeyIn('sc private accept --name bob $bobs'), bobs);
    expect(
      personKeyIn('${bobs.substring(0, 30)}\n ${bobs.substring(30)}'),
      bobs,
    );
    expect(personKeyIn(bobs.substring(0, 84)), isNull);
    expect(personKeyIn('${bobs}b'), isNull);
    expect(inGroups(bobs), startsWith('sc-person-v1: bbbb bbbb'));
  });

  testWidgets('a secret key gets into no box, dump, event or step', (
    tester,
  ) async {
    final events = <String>[];
    final source = FakePrivateSource(ready());
    final m = await show(tester, source, onEvent: events.add);
    final handle = tester.ensureSemantics();
    final boxes = m.private
        .controls()
        .where((c) => c.role == 'textfield')
        .map((c) => c.id)
        .toList();
    expect(boxes, hasLength(7));
    for (final b in boxes) {
      await typeIn(tester, b, 'sc-recovery-key-v1:\n$madeUp');
      expect(m.private.typed(b), '');
      expect(m.dumpState()['notice'], PrivateModel.secretTyped);
      expect(find.textContaining('0123456789'), findsNothing);
      final box = find.descendant(
        of: id(b),
        matching: find.byType(EditableText),
      );
      expect(tester.widget<EditableText>(box).controller.text, '');
    }
    // What a person types is said to be there, and not what it is.
    await typeIn(tester, PrivateModel.shareKey, bobs);
    await typeIn(tester, PrivateModel.shareName, 'bobby');
    final dump = jsonEncode(m.dumpState());
    expect(dump, isNot(contains('bobby')));
    expect(m.dumpState()['typed'], ['share-name', 'share-key']);
    expect('$dump${events.join()}', isNot(contains('0123456789')));
    expect(source.did, isEmpty);
    handle.dispose();
  });

  testWidgets(
    'a first key and vault are made, with a recovery key or without',
    (tester) async {
      final source = FakePrivateSource()
        ..then = ready()
        ..vaultDid = const VaultDid(sameDisk: true);
      final m = await show(tester, source);
      await tap(tester, 'make-vault');
      expect(find.textContaining('Without a recovery key?'), findsOneWidget);
      await tap(tester, 'no');
      expect(id('yes'), findsNothing);
      await tap(tester, 'make-vault');
      // Another box, another question.
      await typeIn(tester, PrivateModel.recoveryFile, '/media/usb/r.key');
      expect(id('yes'), findsNothing);
      await tap(tester, 'make-vault');
      expect(find.textContaining('goes into /media/usb/r.key'), findsOneWidget);
      expect(source.did, isEmpty);
      await tap(tester, 'yes');
      expect(source.did, ['setup /media/usb/r.key']);
      expect(m.private.notice, contains('It is on the same disk'));
      expect(m.private.look, isTrue);
      expect(find.text(mine), findsOneWidget);
    },
  );

  testWidgets('a second press comes too soon to be a yes', (tester) async {
    big(tester, size: const Size(1200, 3000));
    var now = fixedClock();
    final source = FakePrivateSource();
    final m = PrivateModel(source, clock: () => now);
    await m.refresh();
    m.makeVault();
    now = now.add(const Duration(milliseconds: 300));
    await m.yes();
    expect(source.did, isEmpty);
    expect(m.asking, isNotNull);
    now = now.add(const Duration(seconds: 1));
    await m.yes();
    expect(source.did, ['setup null']);
  });

  testWidgets('somebody is let in after a look and a question', (tester) async {
    final source = FakePrivateSource(ready())..foreseen = Foreseen(had: zoes);
    final m = await show(tester, source);
    await typeIn(tester, PrivateModel.shareName, 'cy');
    await tap(tester, 'let-in');
    expect(source.did, isEmpty, reason: 'there is no key yet');
    final key = keyOf('d');
    await typeIn(
      tester,
      PrivateModel.shareKey,
      'sc private accept --name cy $key',
    );
    await tap(tester, 'let-in');
    expect(source.did, ['look cy $key']);
    expect(find.text(inGroups(key)), findsOneWidget);
    expect(find.textContaining('cy has another key now'), findsOneWidget);
    expect(
      find.textContaining('You cannot take back what somebody has read'),
      findsOneWidget,
    );
    expect(find.text('cy told me this key'), findsOneWidget);
    await tap(tester, 'yes');
    expect(source.did.last, 'share cy $key instead of $zoes');
    expect(m.private.typed(PrivateModel.shareKey), '');
  });

  testWidgets('somebody goes, and who came on their word unless kept', (
    tester,
  ) async {
    final source = FakePrivateSource(ready())
      ..foreseen = Foreseen(
        had: bobs,
        along: [
          Reader('zoe', zoes, word: const ['bob']),
        ],
      )
      ..told = const Told(out: ['bob'], unsure: 1);
    final m = await show(tester, source);
    expect(
      id('remove:ada'),
      findsNothing,
      reason: 'nobody takes themselves out',
    );
    await tap(tester, 'remove:bob');
    expect(find.text('Take out bob, zoe'), findsOneWidget);
    expect(find.textContaining('bob may have kept'), findsOneWidget);
    await tap(tester, 'keep:zoe');
    expect(find.text('Take out bob'), findsOneWidget);
    expect(find.text('zoe stays, on your word'), findsOneWidget);
    await tap(tester, 'yes');
    expect(source.did, [
      'look bob',
      'look bob keeping zoe',
      'remove bob $bobs keeping zoe',
    ]);
    expect(m.private.notice, contains('Out: bob'));
    expect(m.private.look, isTrue);
  });

  testWidgets('a name that has another key by now is not taken out', (
    tester,
  ) async {
    final source = FakePrivateSource(ready())
      ..foreseen = Foreseen(had: keyOf('d'));
    final m = await show(tester, source);
    await tap(tester, 'remove:bob');
    expect(id('yes'), findsNothing);
    expect(m.dumpState()['error'], contains('another list by now'));
    expect(source.did, ['look bob']);
  });

  testWidgets('a list that waits is told without the key that came', (
    tester,
  ) async {
    final source =
        FakePrivateSource(
            PrivateStatus(
              vault: VaultState.ready,
              recovery: true,
              key: mine,
              host: true,
              missing: true,
              othersHaveSome: true,
            ),
          )
          ..told = const Told(
            someoneWaits: true,
            came: 'taken-out',
            takenOutBy: 'bob',
          );
    final m = await show(tester, source);
    expect(find.textContaining('nothing you do here deletes'), findsOneWidget);
    expect(
      id('let-in'),
      findsNothing,
      reason: 'who cannot read lets nobody in',
    );
    await tap(tester, 'ask-host');
    expect(find.textContaining('Ask them for their key'), findsOneWidget);
    await typeIn(tester, PrivateModel.acceptName, 'ada');
    await typeIn(tester, PrivateModel.acceptKey, zoes);
    await tap(tester, 'accept');
    await tap(tester, 'yes');
    // Somebody took ada out: that is a question of its own.
    expect(find.textContaining('bob took ada out'), findsOneWidget);
    await tap(tester, 'yes');
    expect(source.did, ['ask', 'accept ada $zoes', 'accept ada $zoes again']);
    await tap(tester, 'begin-list');
    await tap(tester, 'yes');
    expect(source.did.last, 'accept me $mine');
    expect(m.private.asking, isNull);
  });

  testWidgets('a lost key: the way back first, starting again last', (
    tester,
  ) async {
    final source =
        FakePrivateSource(
            const PrivateStatus(
              vault: VaultState.keyGone,
              keyFile: '/home/ada/.sc/vault.key',
              host: true,
            ),
          )
          ..then = ready()
          ..vaultDid = const VaultDid(othersCanRead: true, kept: ['/old']);
    final m = await show(tester, source);
    expect(find.textContaining('there is no reset'), findsOneWidget);
    expect(id('let-in'), findsNothing);
    final back = tester.getTopLeft(id('recover')).dy;
    expect(back, lessThan(tester.getTopLeft(id('start-again')).dy));
    await tap(tester, 'start-again');
    expect(find.textContaining('Only when both keys are lost'), findsOneWidget);
    await tap(tester, 'no');
    await typeIn(tester, PrivateModel.recoverFile, '/media/usb/r.key');
    await typeIn(tester, PrivateModel.recoverFrom, '/media/usb/copy');
    await tap(tester, 'recover');
    await tap(tester, 'yes');
    // The host is asked at once: a copy has the list of its day.
    expect(source.did, [
      'recover /media/usb/r.key from /media/usb/copy',
      'ask',
    ]);
    expect(m.private.notice, contains('make a new recovery key'));
    expect(m.private.notice, contains('/old'));
  });

  testWidgets('a key that others can read is closed to them, not replaced', (
    tester,
  ) async {
    final source = FakePrivateSource(
      const PrivateStatus(
        vault: VaultState.keyOpen,
        keyFile: '/home/ada/.sc/vault.key',
        why: 'others who use this computer can read or change it',
        host: true,
      ),
    )..then = ready();
    final m = await show(tester, source);
    expect(find.textContaining('are as they were'), findsOneWidget);
    expect(id('recover'), findsNothing);
    expect(id('start-again'), findsNothing);
    await tap(tester, 'close-key');
    expect(source.did, ['close-key']);
    expect(m.private.notice, contains('Only you can read your key now'));
    expect(m.private.isReady, isTrue);
  });

  testWidgets('the host is away after a recovery, and that is said', (
    tester,
  ) async {
    final source =
        FakePrivateSource(
            const PrivateStatus(vault: VaultState.vaultGone, host: true),
          )
          ..then = ready()
          ..errorOn = ('ask', const ScError('private', 2, 'no answer'));
    final m = await show(tester, source);
    await typeIn(tester, PrivateModel.recoverFile, 'r');
    await typeIn(tester, PrivateModel.recoverFrom, 'c');
    await tap(tester, 'recover');
    await tap(tester, 'yes');
    expect(m.private.notice, contains('before you commit here'));
  });

  testWidgets('backups are made and tried', (tester) async {
    final source = FakePrivateSource(ready(recovery: false))..then = ready();
    final m = await show(tester, source);
    expect(find.textContaining('You have no recovery key.'), findsOneWidget);
    expect(id('back-up'), findsNothing, reason: 'nothing would open the copy');
    await typeIn(tester, PrivateModel.recoveryFile, '/r');
    await tap(tester, 'new-recovery');
    await tap(tester, 'yes');
    await typeIn(tester, PrivateModel.backupFolder, '/usb');
    await tap(tester, 'back-up');
    expect(m.private.notice, contains('/usb/sourcecontrol-vault-1'));
    source.othersCanRead = true;
    await typeIn(tester, PrivateModel.checkFile, '/r');
    await tap(tester, 'check-recovery');
    expect(source.did, ['recovery /r', 'backup /usb', 'check /r']);
    expect(m.private.notice, contains('may have read it'));
    source.errorOn = ('check', const ScError('private', 2, 'sc: not that'));
    await typeIn(tester, PrivateModel.checkFile, '/other');
    await tap(tester, 'check-recovery');
    expect(m.dumpState()['error'], 'sc: not that');
    expect(m.private.typed(PrivateModel.checkFile), '/other');
  });

  testWidgets('for an agent every step of a person is off', (tester) async {
    final none = FakePrivateSource();
    final asked = FakePrivateSource(
      PrivateStatus(
        vault: VaultState.ready,
        forAgent: true,
        named: true,
        key: mine,
        host: true,
        readers: ready().readers,
      ),
    );
    for (final (source, watched) in [
      (FakePrivateSource(ready()), true),
      (none, true),
      (asked, false),
      (FakePrivateSource(const PrivateStatus(vault: VaultState.keyGone)), true),
      (FakePrivateSource(const PrivateStatus(vault: VaultState.keyOpen)), true),
    ]) {
      final m = await show(tester, source, forAgent: watched);
      final p = m.private;
      expect(m.dumpState()['person_can_act'], isFalse);
      final steps = p.controls().where((c) => c.personOnly).toList();
      expect(steps, isNotEmpty);
      for (final c in steps) {
        expect(c.enabled, isFalse, reason: c.id);
        expect(c.role, isNot('textfield'), reason: c.id);
        expect(c.toJson()['person_only'], isTrue);
        await tester.tap(id(c.id), warnIfMissed: false);
      }
      // Nor by calling what a button calls.
      for (final b in PrivateModel.labels.keys) {
        p.type(b, b.endsWith('key') ? bobs : 'x');
      }
      p
        ..makeVault()
        ..makeVault(anew: true)
        ..newRecovery()
        ..recover()
        ..accept()
        ..beginList();
      for (final step in [
        p.share,
        p.askHost,
        p.closeKey,
        p.backup,
        p.checkRecovery,
        p.yes,
        () => p.toggleKeep('zoe'),
        () => p.remove(Reader('bob', bobs)),
      ]) {
        await step();
      }
      await tester.pumpAndSettle();
      expect(p.asking, isNull);
      expect(source.did, isEmpty);
    }
  });

  testWidgets('only the key for others is copied, and only when pressed', (
    tester,
  ) async {
    final copied = <Object?>[];
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (call) async {
        if (call.method == 'Clipboard.setData') {
          copied.add((call.arguments as Map)['text']);
        }
        return null;
      },
    );
    final source = FakePrivateSource(ready());
    await show(tester, source);
    await typeIn(tester, PrivateModel.recoveryFile, '/r');
    await tap(tester, 'new-recovery');
    await tap(tester, 'yes');
    expect(copied, isEmpty);
    await tap(tester, 'copy-key');
    expect(copied, [mine]);
  });

  testWidgets('a key file that is only a link is not said to be lost', (
    tester,
  ) async {
    for (final link in [true, false]) {
      final m = await show(
        tester,
        FakePrivateSource(
          PrivateStatus(
            vault: VaultState.closed,
            why: 'Put the key file here instead of the link',
            keyIsLink: link,
          ),
        ),
      );
      expect(find.textContaining('instead of the link.'), findsOneWidget);
      final lost = link ? findsNothing : findsWidgets;
      expect(find.textContaining('recovery key'), lost);
      expect(find.textContaining('start again'), lost);
      expect(id('recover'), lost);
      expect(m.dumpState()['key_is_link'], link);
    }
  });

  for (final (name, status) in [
    ('none', const PrivateStatus(vault: VaultState.none)),
    ('ready', ready()),
    ('not let in', ready(readers: const [])),
    ('no recovery', ready(recovery: false)),
    ('key gone', const PrivateStatus(vault: VaultState.keyGone, host: true)),
    ('closed', const PrivateStatus(vault: VaultState.closed, why: 'wrong')),
    (
      'a link',
      const PrivateStatus(
        vault: VaultState.closed,
        why: 'this is a link',
        keyIsLink: true,
      ),
    ),
    ('key open', const PrivateStatus(vault: VaultState.keyOpen, host: true)),
    (
      'named',
      const PrivateStatus(vault: VaultState.none, named: true, host: true),
    ),
  ]) {
    for (final forAgent in [false, true]) {
      testWidgets('the dump is what is on screen: $name, agent $forAgent', (
        tester,
      ) async {
        final handle = tester.ensureSemantics();
        final m = await show(
          tester,
          FakePrivateSource(status)
            ..foreseen = Foreseen(
              had: bobs,
              along: [
                Reader('zoe', zoes, word: const ['bob']),
              ],
            ),
          forAgent: forAgent,
        );
        sameAsDump(tester, m);
        final first = m.private
            .controls()
            .where((c) => c.personOnly && c.enabled && c.role == 'button')
            .where((c) => c.id != 'ask-host' && c.id != 'close-key')
            .firstOrNull;
        if (first != null) {
          await tap(tester, first.id);
          expect(id('yes'), findsOneWidget);
          sameAsDump(tester, m);
        }
        handle.dispose();
      });
    }
  }
}
