// A person's own vault and key, and who can read a repository's private
// files, through `sc private`. No secret key passes here: `sc` makes, reads and
// writes them, and this program only says in which file.
import 'dart:io';

import 'sc_source.dart';

typedef _Json = Map<String, Object?>;

/// How the vault and its key stand.
enum VaultState {
  none,
  ready,
  keyGone,
  vaultGone,

  /// The key is right, and others on this computer can read it.
  keyOpen,
  closed;

  static VaultState of(String s) => switch (s) {
    'none' => none,
    'ready' => ready,
    'key-gone' => keyGone,
    'vault-gone' => vaultGone,
    'key-open' => keyOpen,
    _ => closed,
  };
}

/// Somebody who can read this repository's private files.
class Reader {
  const Reader(this.name, this.key, {this.me = false, this.word = const []});
  factory Reader.fromJson(_Json j) => Reader(
    j['name']! as String,
    j['key']! as String,
    me: j['me'] as bool? ?? false,
    word: (j['word'] as List<Object?>? ?? const []).cast<String>(),
  );

  /// [key] is the one that others may see.
  final String name, key;
  final bool me;

  /// The names of those who let them in.
  final List<String> word;
}

/// `sc private status --json`.
class PrivateStatus {
  const PrivateStatus({
    required this.vault,
    this.forAgent = false,
    this.why,
    this.named = false,
    this.folder,
    this.keyFile,
    this.recovery,
    this.unfinished = false,
    this.key,
    this.host = false,
    this.missing = false,
    this.othersHaveSome = false,
    this.readers = const [],
    this.changes = const [],
    this.doubts = const [],
  });

  factory PrivateStatus.fromJson(_Json j) {
    final v = j['vault']! as _Json;
    final r = j['repository'] as _Json? ?? const {};
    List<T> all<T>(String name, T Function(_Json) one) => [
      for (final e in r[name] as List<Object?>? ?? const []) one(e! as _Json),
    ];
    return PrivateStatus(
      forAgent: j['for_agent']! as bool,
      vault: VaultState.of(v['state']! as String),
      why: v['why'] as String?,
      named: v['named_by_environment'] as bool? ?? false,
      folder: v['folder'] as String?,
      keyFile: v['key_file'] as String?,
      recovery: v['recovery'] as bool?,
      unfinished: v['unfinished'] as bool? ?? false,
      key: j['key'] as String?,
      host: r['host'] as bool? ?? false,
      missing: r['missing'] as bool? ?? false,
      othersHaveSome: r['others_have_some'] as bool? ?? false,
      readers: all('members', Reader.fromJson),
      changes: all('changes', (c) => (c['time']! as int, c['what']! as String)),
      doubts: all('doubts', (d) => (d['name']! as String, d['by']! as String)),
    );
  }

  /// `sc` runs for an agent, and lets nobody in or out for one.
  final bool forAgent;
  final VaultState vault;

  /// Why the vault does not open.
  final String? why;

  /// The environment names a vault of its own, which is not changed here.
  final bool named;
  final String? folder, keyFile;

  /// Whether there is a recovery key; null when the vault does not open.
  final bool? recovery;
  final bool unfinished;

  /// This person's key for others. It is no secret.
  final String? key;

  final bool host, missing, othersHaveSome;
  final List<Reader> readers;
  final List<(int, String)> changes;

  /// Who may go by another list, and who made that one.
  final List<(String, String)> doubts;
}

/// What a step on the vault did.
class VaultDid {
  const VaultDid({
    this.sameDisk = false,
    this.othersCanRead = false,
    this.kept = const [],
  });
  factory VaultDid.fromJson(_Json j) {
    final did = j['did']! as _Json;
    final r = did['recovery'] as _Json? ?? const {};
    return VaultDid(
      sameDisk: r['same_disk'] as bool? ?? false,
      othersCanRead:
          (r['others_can_read'] as bool? ?? false) ||
          (did['others_can_read'] as bool? ?? false),
      kept: (did['kept'] as List<Object?>? ?? const []).cast<String>(),
    );
  }

  /// The recovery key is on the disk of the vault that it opens.
  final bool sameDisk;

  /// Others who use this computer can read the recovery key.
  final bool othersCanRead;

  /// What was there before, under its new name.
  final List<String> kept;
}

/// A copy of the vault.
class VaultCopy {
  const VaultCopy(this.folder, {this.damaged = 0});
  factory VaultCopy.fromJson(_Json j) => VaultCopy(
    j['folder']! as String,
    damaged: (j['damaged']! as List<Object?>).length,
  );
  final String folder;
  final int damaged;
}

/// What letting somebody in or taking them out would do (`--look`).
class Foreseen {
  const Foreseen({this.had, this.same = false, this.along = const []});
  factory Foreseen.fromJson(_Json j) => Foreseen(
    had: j['had'] as String?,
    same: j['same']! as bool,
    along: [
      for (final a in j['along']! as List<Object?>)
        Reader.fromJson(a! as _Json),
    ],
  );

  /// The key that has the name now.
  final String? had;

  /// They can read already.
  final bool same;

  /// Who would go with them, being there on their word.
  final List<Reader> along;
}

/// What the host said, or what a change brought.
class Told {
  const Told({
    this.notes = const [],
    this.someoneWaits = false,
    this.anotherListBy,
    this.unsure = 0,
    this.out = const [],
    this.came,
    this.takenOutBy,
  });
  final List<String> notes;

  /// Somebody not accepted here yet lets this person read.
  final bool someoneWaits;
  final String? anotherListBy;

  /// How many may go by another list.
  final int unsure;

  /// Who went out.
  final List<String> out;

  /// What came of accepting somebody: `accepted`, `nothing-yet`, `taken-out`,
  /// `not-on-the-list` or `sent`.
  final String? came;
  final String? takenOutBy;
}

abstract interface class PrivateSource {
  Future<PrivateStatus> status();

  /// Asks the host who can read now. No branch moves.
  Future<Told> ask();

  /// Makes a vault and key; [recovery] is the file for the recovery key.
  /// [anew]: what is there is put aside.
  Future<VaultDid> setup({String? recovery, bool anew});
  Future<VaultDid> newRecovery(String file);

  /// Fails unless the file opens the vault. True: others can read the file.
  Future<bool> checkRecovery(String file);
  Future<VaultCopy> backup(String folder);

  /// Lets only this person read the everyday key.
  Future<void> closeKey();
  Future<VaultDid> recover(String file, {String? from});

  /// [key] null: what taking [name] out would do.
  Future<Foreseen> look(String name, {String? key, List<String> keep});

  /// Only if [name] has the key [had] now, or nobody has that name.
  Future<Told> share(
    String name,
    String key, {
    required String? had,
    List<String> keep,
  });
  Future<Told> remove(String name, {required String had, List<String> keep});
  Future<Told> accept(String name, String key, {bool again});
}

/// Asks the real `sc`.
class CliPrivateSource implements PrivateSource {
  /// [forAgent]: an agent watches or drives this app, so `sc` is told that it
  /// works for one and refuses what is a person's.
  const CliPrivateSource(this.sc, {this.forAgent = false, this.home});
  final CliScSource sc;
  final bool forAgent;

  /// What `~` stands for in a typed path.
  final String? home;

  Future<_Json> _run(List<String> args, {Set<int> okCodes = const {0}}) =>
      sc.run(
        ['private', if (forAgent) '--agent=app', ...args],
        (j) => j! as _Json,
        okCodes: okCodes,
      );

  String _path(String typed) {
    final p = typed.trim();
    final h = home;
    return h != null && (p == '~' || p.startsWith('~/') || p.startsWith(r'~\'))
        ? h + p.substring(1)
        : p;
  }

  /// The file to write a recovery key to: in a folder, one with a name of its
  /// own.
  Future<String> _file(String typed) async {
    final p = _path(typed);
    if (!await Directory(p).exists()) return p;
    final end = RegExp(r'[/\\]$').hasMatch(p) ? '' : Platform.pathSeparator;
    return '$p${end}sourcecontrol-recovery.key';
  }

  @override
  Future<PrivateStatus> status() async =>
      PrivateStatus.fromJson(await _run(['status']));

  @override
  Future<Told> ask() async {
    final a = (await _run(['status', '--fetch']))['asked']! as _Json;
    return Told(
      notes: (a['notes']! as List<Object?>).cast<String>(),
      someoneWaits: a['someone_waits']! as bool,
      anotherListBy: a['another_list_by'] as String?,
    );
  }

  @override
  Future<VaultDid> setup({String? recovery, bool anew = false}) async =>
      VaultDid.fromJson(
        await _run([
          'setup',
          if (recovery == null)
            '--no-recovery'
          else
            '--recovery-out=${await _file(recovery)}',
          if (anew) '--put-aside',
        ]),
      );

  @override
  Future<VaultDid> newRecovery(String file) async =>
      VaultDid.fromJson(await _run(['recovery', '--out=${await _file(file)}']));

  @override
  Future<bool> checkRecovery(String file) async =>
      (await _run(['recovery', '--check=${_path(file)}']))['others_can_read']!
          as bool;

  @override
  Future<VaultCopy> backup(String folder) async =>
      VaultCopy.fromJson(await _run(['backup', '--to=${_path(folder)}']));

  @override
  Future<void> closeKey() => _run(['close-key']);

  @override
  Future<VaultDid> recover(String file, {String? from}) async =>
      VaultDid.fromJson(
        await _run([
          'recover',
          '--recovery-key=${_path(file)}',
          if (from != null) '--from=${_path(from)}',
        ]),
      );

  static List<String> _keep(List<String> keep) => [
    for (final k in keep) '--keep=$k',
  ];

  // Names and keys go in after `--`: one that starts with a dash would be
  // taken for an option.
  @override
  Future<Foreseen> look(
    String name, {
    String? key,
    List<String> keep = const [],
  }) async => Foreseen.fromJson(
    await _run([
      key == null ? 'remove' : 'share',
      '--look',
      ..._keep(keep),
      '--',
      name,
      ?key,
    ]),
  );

  static Told _told(_Json j) {
    final did = j['did']! as _Json;
    return Told(
      notes: (j['notes']! as List<Object?>).cast<String>(),
      unsure: (j['doubts']! as List<Object?>).length,
      out: (did['out'] as List<Object?>? ?? const []).cast<String>(),
      came: did['came'] as String?,
      takenOutBy: did['taken_out_by'] as String?,
    );
  }

  @override
  Future<Told> share(
    String name,
    String key, {
    required String? had,
    List<String> keep = const [],
  }) async => _told(
    await _run([
      'share',
      '--instead-of=${had ?? 'nobody'}',
      '--with-theirs',
      ..._keep(keep),
      '--',
      name,
      key,
    ]),
  );

  @override
  Future<Told> remove(
    String name, {
    required String had,
    List<String> keep = const [],
  }) async => _told(
    await _run(
      [
        'remove',
        '--instead-of=$had',
        '--with-theirs',
        ..._keep(keep),
        '--',
        name,
      ],
      okCodes: {0, 1},
    ),
  );

  @override
  Future<Told> accept(String name, String key, {bool again = false}) async =>
      _told(
        await _run(
          ['accept', '--name=$name', if (again) '--again', '--', key],
          okCodes: {0, 1},
        ),
      );
}

/// Fixed data for tests. [did] has what was done, in order.
class FakePrivateSource implements PrivateSource {
  FakePrivateSource([this.value = const PrivateStatus(vault: VaultState.none)]);
  PrivateStatus value;

  /// What it is after the next step that changes something.
  PrivateStatus? then;
  Foreseen foreseen = const Foreseen();
  Told told = const Told();
  VaultDid vaultDid = const VaultDid();
  bool othersCanRead = false;

  /// The step with this first word fails, once for each time it is set.
  (String, ScError)? errorOn;
  final did = <String>[];

  Future<T> _do<T>(String what, T answer, {bool changes = true}) async {
    if (errorOn case (final on, final e) when what.split(' ').first == on) {
      throw e;
    }
    did.add(what);
    if (changes) value = then ?? value;
    return answer;
  }

  @override
  Future<PrivateStatus> status() async {
    if (errorOn case ('status', final e)) throw e;
    return value;
  }

  @override
  Future<Told> ask() => _do('ask', told);
  @override
  Future<VaultDid> setup({String? recovery, bool anew = false}) =>
      _do('setup $recovery${anew ? ' anew' : ''}', vaultDid);
  @override
  Future<VaultDid> newRecovery(String file) => _do('recovery $file', vaultDid);
  @override
  Future<bool> checkRecovery(String file) => _do('check $file', othersCanRead);
  @override
  Future<VaultCopy> backup(String folder) =>
      _do('backup $folder', VaultCopy('$folder/sourcecontrol-vault-1'));
  @override
  Future<void> closeKey() => _do('close-key', null);
  @override
  Future<VaultDid> recover(String file, {String? from}) =>
      _do('recover $file${from == null ? '' : ' from $from'}', vaultDid);
  @override
  Future<Foreseen> look(
    String name, {
    String? key,
    List<String> keep = const [],
  }) => _do(
    'look $name${key == null ? '' : ' $key'}${_kept(keep)}',
    Foreseen(
      had: foreseen.had,
      same: foreseen.same,
      along: [
        for (final a in foreseen.along)
          if (!keep.contains(a.name)) a,
      ],
    ),
    changes: false,
  );
  static String _kept(List<String> keep) =>
      keep.isEmpty ? '' : ' keeping ${keep.join(',')}';

  @override
  Future<Told> share(
    String name,
    String key, {
    required String? had,
    List<String> keep = const [],
  }) => _do('share $name $key instead of $had${_kept(keep)}', told);
  @override
  Future<Told> remove(
    String name, {
    required String had,
    List<String> keep = const [],
  }) => _do('remove $name $had${_kept(keep)}', told);
  @override
  Future<Told> accept(String name, String key, {bool again = false}) =>
      _do('accept $name $key${again ? ' again' : ''}', told);
}
