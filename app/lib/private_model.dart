// State and actions of the Private files screen: this person's vault and
// key, and who can read this repository's private files. A secret key never
// comes here (docs/security/research/keys-in-the-app.md): there is no box for one,
// and one that is pasted by mistake does not get into any.
import 'model.dart';
import 'private_source.dart';
import 'sc_source.dart';

/// Whether [typed] holds a secret key, however it was copied: with spaces, line
/// breaks or characters nobody sees in it, or with words around it.
bool holdsSecret(String typed) {
  final s = _tidy(typed).toLowerCase();
  if (RegExp('sc-(vault|recovery|approver|runner)-key-v').hasMatch(s)) {
    return true;
  }
  // What a secret key is without its beginning: 64 of these letters, or more
  // where a word before it ends in some. A person's key has 72 after its own
  // beginning, fewer while it is being typed.
  final rest = s.replaceAll(RegExp('sc-person-v1:[0-9a-f]{0,72}'), ' ');
  return RegExp('[0-9a-f]{64}').hasMatch(rest);
}

/// The person's key in [typed], which may have words around it, as in the line
/// that `sc` tells people to send.
String? personKeyIn(String typed) =>
    RegExp('sc-person-v1:[0-9a-f]{72}(?![0-9a-f])')
        .firstMatch(_tidy(typed))
        ?.group(0);

/// Without white space, and without what no key has and nobody sees.
String _tidy(String s) => s.replaceAll(
  RegExp(
    r'[\s\u00ad\u034f\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]',
  ),
  '',
);

/// A key in groups, to compare on a call.
String inGroups(String key) {
  final cut = key.indexOf(':') + 1;
  final groups = RegExp('.{1,4}').allMatches(key.substring(cut));
  return '${key.substring(0, cut)} ${groups.map((m) => m[0]).join(' ')}';
}

/// What is asked before a step is taken.
class Asking {
  const Asking({
    required this.at,
    required this.words,
    required this.yes,
    required this.act,
    this.key,
    this.along = const [],
    this.kept = const [],
    this.again,
  });

  /// The control that was pressed: the question stands there.
  final String at;
  final List<String> words;

  /// What the button says that does it.
  final String yes;
  final Future<void> Function() act;

  /// The key it is about, to compare.
  final String? key;

  /// Who would go too, and who of those stays on this person's word.
  final List<Reader> along;
  final List<Reader> kept;

  /// Asks once more, with these staying.
  final Future<void> Function(List<Reader> kept)? again;
}

class PrivateModel extends ScreenModel {
  /// [forAgent]: an agent watches or drives this app. Then what is a person's
  /// to do is off.
  PrivateModel(
    this.source, {
    this.forAgent = false,
    super.clock,
    super.onEvent,
  });
  final PrivateSource source;
  final bool forAgent;

  PrivateStatus? status;
  Asking? asking;

  /// What the host said last, while this repository is open.
  Told? host;

  /// What is typed, by box.
  final _typed = <String, String>{};
  String typed(String box) => _typed[box] ?? '';

  static const recoveryFile = 'recovery-file';
  static const checkFile = 'check-file';
  static const backupFolder = 'backup-folder';
  static const recoverFile = 'recover-file';
  static const recoverFrom = 'recover-from';
  static const shareName = 'share-name';
  static const shareKey = 'share-key';
  static const acceptName = 'accept-name';
  static const acceptKey = 'accept-key';
  static String removeId(String name) => 'remove:$name';
  static String readerId(String name) => 'reader:$name';
  static String keepId(String name) => 'keep:$name';

  static const secretTyped =
      'That was a secret key, so it was not taken in. Nobody asks for one: do '
      'not paste it anywhere or send it to anyone. What others get is the line '
      'that begins with sc-person-v1.';

  /// A person can act here: `sc` says so too, and refuses otherwise.
  bool get mayAct => !forAgent && !(status?.forAgent ?? true);

  /// The vault is this person's own and opens.
  bool get isReady => status?.vault == VaultState.ready;
  bool get isOwn => !(status?.named ?? true);
  bool get isLost => switch (status?.vault) {
    VaultState.keyGone || VaultState.vaultGone => true,
    VaultState.closed => !status!.keyIsLink,
    _ => false,
  };

  @override
  Future<void> read() async => status = await source.status();

  /// A person typed or pasted something. A secret key is not kept.
  void type(String box, String text) {
    if (holdsSecret(text)) return refuseSecret(box);
    if (typed(box) == text) return;
    _typed[box] = text;
    // The question was about what stood there.
    asking = null;
    changed();
  }

  /// A secret key was on its way into [box]: it is emptied.
  void refuseSecret(String box) {
    _typed[box] = '';
    asking = null;
    notice = secretTyped;
    look = true;
    emit('secret-refused', {'id': box});
    changed();
  }

  void _clear(List<String> boxes) => boxes.forEach(_typed.remove);

  // ---- asking first ----

  void _ask(Asking a) {
    asking = a;
    // The second press of a double click is no yes.
    moved();
    changed();
  }

  void no() {
    emit('action', {'id': 'no'});
    asking = null;
    moved();
    changed();
  }

  Future<void> yes() async {
    final a = asking;
    if (a == null || !mayAct || busy || tooSoon('yes')) return;
    asking = null;
    await perform('yes', a.act, {'for': a.at});
    moved();
  }

  /// Someone who would go as well stays, or goes after all.
  Future<void> toggleKeep(String name) async {
    final a = asking;
    if (a == null || !mayAct || busy) return;
    final stays = a.kept.any((r) => r.name == name);
    final all = [...a.along, ...a.kept];
    final kept = stays
        ? a.kept.where((r) => r.name != name).toList()
        : [...a.kept, ...all.where((r) => r.name == name)];
    await perform(keepId(name), () => a.again!(kept));
  }

  /// Something that is asked about before it is done.
  void _question(String id, Asking a) {
    if (!mayAct || busy) return;
    emit('action', {'id': id});
    _ask(a);
  }

  // ---- the vault ----

  static String _written(VaultDid d, String file) => [
    'The recovery key is in $file, and was tried: it opens your vault.',
    if (d.sameDisk)
      'It is on the same disk as the vault. If that disk goes, both do: move '
          'it to another one.',
    if (d.othersCanRead) _othersRead,
  ].join(' ');

  static const _othersRead =
      'Others who use this computer or that disk may have read it, as the disk '
      'has no permissions. Best make a new recovery key and store it elsewhere.';

  static String _kept(VaultDid d) => d.kept.isEmpty
      ? ''
      : ' What was there before is kept: ${d.kept.join(', ')}.';

  void _say(String words, {bool lookAt = false}) {
    notice = words.trim();
    look = lookAt;
  }

  static const noRecovery =
      'If this computer or its key is lost, nobody can open your private '
      'files for you. Others who can read them can let you in again. What only '
      'you had is gone.';

  /// Makes the first vault, or another one beside one that nothing opens.
  void makeVault({bool anew = false}) {
    final id = anew ? 'start-again' : 'make-vault';
    final file = typed(recoveryFile).trim();
    _question(
      id,
      Asking(
        at: id,
        words: [
          if (anew) ...[
            'Only when both keys are lost for good. You get a new key, and '
                'somebody who can read the files has to let you in. Files that '
                'only you could open stay locked.',
            'The old vault is kept beside the new one, for the case that a key '
                'turns up.',
          ],
          if (file.isEmpty)
            'Without a recovery key? $noRecovery'
          else
            'The recovery key goes into $file. Keep it apart from this '
                'computer. Whoever has it and a copy of your vault can read '
                'everything in it.',
        ],
        yes: anew
            ? 'Start again'
            : file.isEmpty
            ? 'Make it without'
            : 'Make my key',
        act: () async {
          final d = await source.setup(
            recovery: file.isEmpty ? null : file,
            anew: anew,
          );
          _clear([recoveryFile]);
          _say(
            'Your key and vault are made. '
            '${file.isEmpty ? '' : _written(d, file)}${_kept(d)}',
            lookAt: file.isEmpty || d.sameDisk || d.othersCanRead,
          );
        },
      ),
    );
  }

  void newRecovery() {
    final file = typed(recoveryFile).trim();
    if (file.isEmpty) return;
    _question(
      'new-recovery',
      Asking(
        at: 'new-recovery',
        words: [
          'A new recovery key goes into $file.',
          if (status?.recovery ?? false)
            'The one you have now stops working for your vault. It still opens '
                'copies made before.',
        ],
        yes: 'Make a new one',
        act: () async {
          final d = await source.newRecovery(file);
          _clear([recoveryFile]);
          _say(
            '${_written(d, file)}${_kept(d)} Copies of your vault from before '
            'need the old recovery key: make a new copy.',
            lookAt: d.sameDisk || d.othersCanRead,
          );
        },
      ),
    );
  }

  Future<void> checkRecovery() => _do('check-recovery', checkFile, (f) async {
    final others = await source.checkRecovery(f);
    _say(
      'That recovery key opens your vault. ${others ? _othersRead : ''}',
      lookAt: others,
    );
  });

  Future<void> backup() => _do('back-up', backupFolder, (f) async {
    final c = await source.backup(f);
    _say(
      'A copy of your vault is in ${c.folder}. It is encrypted, and opens '
      'only with the recovery key: keep the two in different places.'
      '${c.damaged == 0 ? '' : ' Some of it is damaged, in your vault as well: sc vault verify says what.'}',
      lookAt: c.damaged > 0,
    );
  });

  /// Nobody loses anything by it, so nothing is asked first.
  Future<void> closeKey() async {
    if (!mayAct || busy) return;
    asking = null;
    await perform('close-key', () async {
      await source.closeKey();
      _say(
        'Only you can read your key now. If somebody may have read it before, '
        'change the passwords among your private files.',
        lookAt: true,
      );
    });
    changed();
  }

  /// Does [act] with what is typed in [box], if a person may and it is there.
  Future<void> _do(
    String id,
    String box,
    Future<void> Function(String typed) act,
  ) async {
    final t = typed(box).trim();
    if (!mayAct || busy || t.isEmpty) return;
    asking = null;
    if (await perform(id, () => act(t))) _clear([box]);
    changed();
  }

  void recover() {
    final file = typed(recoverFile).trim(), from = typed(recoverFrom).trim();
    if (file.isEmpty) return;
    _question(
      'recover',
      Asking(
        at: 'recover',
        words: [
          from.isEmpty
              ? 'Your vault gets a new everyday key. The recovery key stays the '
                    'same.'
              : 'The copy in $from takes the place of your vault. What is there '
                    'now is kept beside it.',
        ],
        yes: 'Open my vault',
        act: () async {
          final d = await source.recover(
            file,
            from: from.isEmpty ? null : from,
          );
          _clear([recoverFile, recoverFrom]);
          var said = 'Your vault is open again.${_kept(d)}';
          if (d.othersCanRead) said += ' $_othersRead';
          // A copy has the list of its day.
          if ((await source.status()).host) {
            try {
              host = await source.ask();
              said += ' Who can read is as the host has it now.';
            } on ScError {
              said +=
                  ' The host did not answer. Press Ask the host before you '
                  'commit here: until then the list below may be old.';
            }
          }
          _say(said, lookAt: d.othersCanRead);
        },
      ),
    );
  }

  // ---- who can read ----

  Future<void> askHost() async {
    if (!mayAct || busy) return;
    asking = null;
    await perform('ask-host', () async {
      host = await source.ask();
      _say(
        host!.notes.isEmpty
            ? 'The host has nothing newer about who can read.'
            : host!.notes.join('\n'),
        lookAt: host!.anotherListBy != null,
      );
    });
  }

  static const cannotTakeBack = 'You cannot take back what somebody has read.';

  bool get canShare =>
      typed(shareName).trim().isNotEmpty &&
      personKeyIn(typed(shareKey)) != null;

  /// Asks before letting somebody in.
  Future<void> share() async {
    final name = typed(shareName).trim(), key = personKeyIn(typed(shareKey));
    if (!mayAct || busy || name.isEmpty || key == null) return;
    await perform('let-in', () => _lookShare(name, key, const []));
    moved();
  }

  Future<void> _lookShare(String name, String key, List<Reader> kept) async {
    final keep = [for (final r in kept) r.name];
    final f = await source.look(name, key: key, keep: keep);
    if (f.same) {
      asking = null;
      return _say('$name can read these files already, with that key.');
    }
    asking = Asking(
      at: 'let-in',
      key: key,
      words: [
        if (f.had case final had?)
          '$name has another key now, ${inGroups(had)}. The new one takes its '
              'place, and the old one opens nothing new.',
        '$name will be able to read all private files of this repository, old '
            'ones too. $cannotTakeBack',
        'Did $name tell you this key, on a call, in person or in a chat you both '
            'use? A key from a page, a file or the host can be somebody else\'s.',
      ],
      yes: '$name told me this key',
      along: f.along,
      kept: kept,
      again: (k) => _lookShare(name, key, k),
      act: () async {
        final t = await source.share(name, key, had: f.had, keep: keep);
        _clear([shareName, shareKey]);
        _say(
          '$name can read the private files once they accept your key. Send '
          'them the line under "Your key" yourself.${_more(t)}',
          lookAt: t.unsure > 0,
        );
      },
    );
  }

  Future<void> remove(Reader r) async {
    if (!mayAct || busy || r.me) return;
    await perform(removeId(r.name), () => _lookRemove(r, const []));
    moved();
  }

  Future<void> _lookRemove(Reader r, List<Reader> kept) async {
    final keep = [for (final k in kept) k.name];
    final f = await source.look(r.name, keep: keep);
    final had = f.had;
    if (had != r.key || had == null) {
      asking = null;
      throw const ScError(
        'private',
        1,
        'Who can read is another list by now. Nothing was changed: look at it '
            'again.',
      );
    }
    asking = Asking(
      at: removeId(r.name),
      words: [
        '${r.name} cannot open what is made private from now on. What '
            '${r.name} could open until now, ${r.name} may have kept: change any '
            'passwords or keys among it.',
        if (f.along.isNotEmpty || kept.isNotEmpty)
          'These are there on the word of somebody who goes, so they go too. '
              'Keep one only when you know from themselves that the key is '
              'theirs.',
      ],
      yes: 'Take out ${[r.name, ...f.along.map((a) => a.name)].join(', ')}',
      along: f.along,
      kept: kept,
      again: (k) => _lookRemove(r, k),
      act: () async {
        final t = await source.remove(r.name, had: had, keep: keep);
        _say(
          'Out: ${t.out.join(', ')}. What they could read before, they may have '
          'kept.${_more(t)}',
          lookAt: true,
        );
      },
    );
  }

  static String _more(Told t) => [
    for (final n in t.notes) '\n$n',
    if (t.unsure > 0) '\nNot sure that everybody goes by this list: see below.',
  ].join();

  bool get canAccept =>
      typed(acceptName).trim().isNotEmpty &&
      personKeyIn(typed(acceptKey)) != null;

  /// Takes what somebody shared, after they told their key.
  void accept() {
    if (!canAccept) return;
    final name = typed(acceptName).trim(), key = personKeyIn(typed(acceptKey))!;
    _question('accept', _accepting(name, key, again: false));
  }

  Asking _accepting(
    String name,
    String key, {
    required bool again,
    String? by,
  }) => Asking(
    at: 'accept',
    key: key,
    words: [
      if (again)
        '$by took $name out of those who can read. Ask them both first. Go on '
            'only if $name is right.',
      '$name decides with you who can read the private files of this '
          'repository and of every copy of it.',
      'Did $name tell you this key, on a call, in person or in a chat you '
          'both use? A key from a page, a file or the host can be somebody '
          'else\'s.',
    ],
    yes: '$name told me this key',
    act: () async {
      final t = await source.accept(name, key, again: again);
      if (t.came == 'taken-out' && !again) {
        asking = _accepting(name, key, again: true, by: t.takenOutBy);
        moved();
        return;
      }
      _clear([acceptName, acceptKey]);
      _say(
        switch (t.came) {
              'nothing-yet' =>
                'Accepted. Nothing from $name waits here yet: ask $name to let you '
                    'in with your key, then press Ask the host.',
              'not-on-the-list' =>
                'Accepted, but nothing from $name waits here that counts.',
              'taken-out' =>
                'Nothing was changed: ${t.takenOutBy} took $name out.',
              _ =>
                'Accepted. The private files that you can read now are in your '
                    'folder.',
            } +
            _more(t),
      );
    },
  );

  /// Begins a list of one's own, beside whatever others put there.
  void beginList() {
    final key = status?.key;
    if (key == null) return;
    _question(
      'begin-list',
      Asking(
        at: 'begin-list',
        words: const [
          'Only when nobody you work with has private files here. You become the '
              'first who can read them, and what others put there stays closed '
              'to you.',
        ],
        yes: 'Start my own list',
        act: () async {
          final t = await source.accept('me', key);
          _say('You are the first on a list of your own.${_more(t)}');
        },
      ),
    );
  }

  /// The one thing this app ever puts on the clipboard, and only when pressed.
  /// It is for others to have.
  String? copyKey() {
    if (status?.key case final k?) {
      emit('action', {'id': 'copy-key'});
      _say(
        'Your key is copied. Send it to somebody who can read the files, in a '
        'way in which they know it is you.',
      );
      changed();
      return k;
    }
    return null;
  }

  @override
  bool get isOpen => asking != null;
  @override
  void back() => no();

  // ---- what is there ----

  /// The parts of the screen that show now.
  bool get showsMake => isOwn && status?.vault == VaultState.none;
  bool get showsRecovery => isOwn && isReady;
  bool get showsLost => isOwn && isLost;
  bool get showsOpenKey => isOwn && status?.vault == VaultState.keyOpen;
  bool get showsPeople => isReady && (status?.host ?? false);
  bool get canBegin =>
      showsPeople && status!.othersHaveSome && status!.readers.isEmpty;

  @override
  List<Control> controls() {
    final s = status;
    final can = mayAct && !held;
    bool has(String box) => typed(box).trim().isNotEmpty;
    Control box(String id, String label) =>
        Control(id, 'textfield', label, personOnly: true);
    Control press(String id, String label, {bool when = true}) =>
        Control(id, 'button', label, enabled: can && when, personOnly: true);
    final a = asking;
    List<Control> asked(String at) => [
      if (a != null && a.at == at) ...[
        for (final r in [...a.along, ...a.kept])
          Control(
            keepId(r.name),
            'checkbox',
            'Keep ${r.name}',
            enabled: can,
            personOnly: true,
          ),
        Control('no', 'button', 'Leave it', enabled: !held),
        press('yes', a.yes),
      ],
    ];
    return [
      ...frameControls(),
      if (s != null) ...[
        if (s.key != null) const Control('copy-key', 'button', 'Copy my key'),
        if (showsMake) ...[
          if (mayAct) box(recoveryFile, labels[recoveryFile]!),
          press('make-vault', 'Make my key'),
          ...asked('make-vault'),
        ],
        if (showsOpenKey) press('close-key', 'Let only me read it'),
        if (showsLost) ...[
          if (mayAct) ...[
            box(recoverFile, labels[recoverFile]!),
            box(recoverFrom, labels[recoverFrom]!),
          ],
          press('recover', 'Open my vault', when: has(recoverFile)),
          ...asked('recover'),
          if (mayAct) box(recoveryFile, labels[recoveryFile]!),
          press('start-again', 'Start again'),
          ...asked('start-again'),
        ],
        if (showsRecovery) ...[
          if (mayAct) box(recoveryFile, labels[recoveryFile]!),
          press('new-recovery', 'Make a new one', when: has(recoveryFile)),
          ...asked('new-recovery'),
          if (s.recovery ?? false) ...[
            if (mayAct) box(checkFile, labels[checkFile]!),
            press('check-recovery', 'Try it', when: has(checkFile)),
            if (mayAct) box(backupFolder, labels[backupFolder]!),
            press('back-up', 'Copy my vault', when: has(backupFolder)),
          ],
        ],
        if (showsPeople) ...[
          press('ask-host', 'Ask the host'),
          for (final r in s.readers) ...[
            Control(readerId(r.name), 'row', '${r.name}, ${r.key}'),
            if (!r.me) ...[
              press(removeId(r.name), 'Take ${r.name} out'),
              ...asked(removeId(r.name)),
            ],
          ],
          if (canBegin) ...[
            press('begin-list', 'Start my own list'),
            ...asked('begin-list'),
          ] else ...[
            if (mayAct) ...[
              box(shareName, labels[shareName]!),
              box(shareKey, labels[shareKey]!),
            ],
            press('let-in', 'Let them in', when: canShare),
            ...asked('let-in'),
          ],
          if (mayAct) ...[
            box(acceptName, labels[acceptName]!),
            box(acceptKey, labels[acceptKey]!),
          ],
          press('accept', 'Accept', when: canAccept),
          ...asked('accept'),
        ],
      ],
    ];
  }

  static const labels = {
    recoveryFile: 'File for the recovery key, best on another disk',
    checkFile: 'The file with your recovery key',
    backupFolder: 'Folder for a copy of your vault, on another disk',
    recoverFile: 'The file with your recovery key',
    recoverFrom: 'Folder of a copy of your vault, if you have one',
    shareName: 'Their name on the host',
    shareKey: 'Their key, as they told you',
    acceptName: 'Who let you in',
    acceptKey: 'Their key, as they told you',
  };

  /// Everything but what is typed, which is only said to be there.
  @override
  Map<String, Object?> dumpState() {
    final s = status;
    final a = asking;
    return {
      ...common('private'),
      'person_can_act': mayAct,
      'vault': s?.vault.name,
      'why': s?.why,
      'key_is_link': s?.keyIsLink,
      'recovery': s?.recovery,
      'named_by_environment': s?.named,
      'key': s?.key,
      'missing': s?.missing,
      'others_have_some': s?.othersHaveSome,
      'typed': [
        for (final e in _typed.entries)
          if (e.value.isNotEmpty) e.key,
      ],
      'readers': [
        for (final r in s?.readers ?? const <Reader>[])
          {'name': r.name, 'key': r.key, 'me': r.me, 'word': r.word},
      ],
      'doubts': [
        for (final (name, by) in s?.doubts ?? const <(String, String)>[])
          {'name': name, 'by': by},
      ],
      'someone_waits': host?.someoneWaits,
      'asking': a == null
          ? null
          : {
              'at': a.at,
              'words': a.words,
              'key': a.key,
              'yes': a.yes,
              'along': [for (final r in a.along) r.name],
              'kept': [for (final r in a.kept) r.name],
            },
    };
  }
}
