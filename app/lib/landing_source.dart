// The landing queue, read from `sc queue ... --json`. Every action is a
// `sc queue` command: `sc` decides who may do what, never this app.
import 'dart:convert';

import 'sc_source.dart';

/// Who did it, as the other screens say it: "claude for sam".
String _by(Object? j) => switch (j) {
  {'agent': final String agent, 'person': final String person} =>
    '$agent for $person',
  {'agent': final String agent} => agent,
  {'person': final String person} => person,
  _ => 'someone',
};

List<String> _words(Object? j) => [
  for (final s in j as List<Object?>? ?? const []) s! as String,
];

/// One branch in line, or done.
class Entry {
  const Entry({
    required this.id,
    required this.branch,
    required this.commit,
    required this.by,
    required this.added,
    required this.state,
    this.title = '',
    this.note = '',
    this.first = false,
    this.failed = 0,
    this.blockedKind,
    this.blockedWhy,
    this.needs = const [],
    this.flaky = const [],
    this.finished,
    this.landedAs,
    this.whyKind,
    this.why,
    this.check,
    this.output,
    this.files = const [],
    this.clash,
  });

  factory Entry.fromJson(Map<String, Object?> j) {
    final blocked = j['blocked'] as Map<String, Object?>?;
    final why = j['why'] as Map<String, Object?>?;
    final clash = why?['clash'] as Map<String, Object?>?;
    return Entry(
      id: j['id']! as int,
      branch: j['branch']! as String,
      commit: j['commit']! as String,
      by: _by(j['by']),
      added: j['added']! as int,
      state: j['state']! as String,
      title: j['title'] as String? ?? '',
      note: j['note'] as String? ?? '',
      first: j['first'] as bool? ?? false,
      failed: j['failed'] as int? ?? 0,
      blockedKind: blocked?['kind'] as String?,
      blockedWhy: blocked?['why'] as String?,
      needs: _words(j['needs']),
      flaky: _words(j['flaky']),
      finished: j['finished'] as int?,
      landedAs: j['landed_as'] as String?,
      whyKind: why?['kind'] as String?,
      why: why?['summary'] as String?,
      check: why?['check'] as String?,
      output: why?['output'] as String?,
      files: _words(why?['files']),
      clash: clash == null
          ? null
          : [
              for (final i in clash['entries'] as List<Object?>? ?? const [])
                i! as int,
            ],
    );
  }

  final int id;
  final String branch, commit, by, note;

  /// The first line of its message.
  final String title;

  /// Seconds since 1970, UTC.
  final int added;
  final int? finished;

  /// `waiting`, `landed`, `sent-back` or `removed`.
  final String state;
  final bool first;

  /// How often its checks failed so far.
  final int failed;

  /// Why it is not tried: `needs-approval`, `needs-person`, `needs-key` or
  /// `locked`, and in words. [needs] are the paths a person must approve.
  final String? blockedKind, blockedWhy;
  final List<String> needs;

  /// Checks that failed and then passed on the same files.
  final List<String> flaky;
  final String? landedAs;

  /// Why it was sent back; [check] failed and printed [output], unless `sc`
  /// kept that to itself; [files] conflict.
  final String? whyKind, why, check, output;
  final List<String> files;

  /// The entries it does not work together with. Empty: it fails by itself.
  /// Null: not looked for.
  final List<int>? clash;

  /// What to call it: what it does, or its branch.
  String get name => title.isEmpty ? branch : title;

  bool get waiting => state == 'waiting';

  /// Someone has to do something.
  bool get needsYou => (waiting && blockedKind != null) || state == 'sent-back';
}

/// One test under way. No [entries]: the branch by itself.
class Trying {
  const Trying({
    required this.entries,
    required this.check,
    required this.since,
  });

  factory Trying.fromJson(Map<String, Object?> j) => Trying(
    entries: [for (final i in j['entries']! as List<Object?>) i! as int],
    check: j['check']! as String,
    since: j['since']! as int,
  );

  final List<int> entries;
  final String check;
  final int since;
}

/// `sc queue --json`.
class Queue {
  const Queue({
    required this.onto,
    required this.tip,
    required this.health,
    required this.running,
    this.cannot,
    this.brokenCheck,
    this.pausedWhy,
    this.pausedBy,
    this.ended,
    this.trying = const [],
    this.waiting = const [],
    this.recent = const [],
    this.wholeComputer = false,
    this.writesOnly = false,
    this.more = 0,
    this.raw = '',
  });

  factory Queue.fromJson(Map<String, Object?> j) {
    final paused = j['paused'] as Map<String, Object?>?;
    List<T> list<T>(String key, T Function(Map<String, Object?>) one) => [
      for (final e in j[key]! as List<Object?>) one(e! as Map<String, Object?>),
    ];
    return Queue(
      onto: j['onto']! as String,
      tip: j['tip'] as String?,
      health: j['health']! as String,
      running: j['running']! as bool,
      cannot: j['cannot'] as String?,
      brokenCheck: (j['broken'] as Map<String, Object?>?)?['check'] as String?,
      pausedWhy: paused?['why'] as String?,
      pausedBy: paused == null ? null : _by(paused['by']),
      ended: j['stopped'] as String?,
      trying: list('trying', Trying.fromJson),
      waiting: list('waiting', Entry.fromJson),
      recent: list('recent', Entry.fromJson),
      wholeComputer: j['whole_computer'] as bool? ?? false,
      writesOnly: j['writes_only'] as bool? ?? false,
      more: j['more'] as int? ?? 0,
      raw: jsonEncode(j),
    );
  }

  /// The branch things land on, and its commit.
  final String onto;
  final String? tip;

  /// Why nothing can land here at all, and what to do about it.
  final String? cannot;

  /// `works`, `broken` or `not-tested`.
  final String health;
  final String? brokenCheck, pausedWhy, pausedBy;

  /// Why the last lander ended, when its computer was at fault: a full disk.
  final String? ended;

  /// A lander is at work somewhere.
  final bool running;
  final List<Trying> trying;

  /// Next one first; then what is done, latest first.
  final List<Entry> waiting, recent;

  /// The lander at work runs the tests without a sandbox.
  final bool wholeComputer;

  /// Its sandbox stops writes, and neither reads nor the network (Windows).
  final bool writesOnly;

  /// Entries left out of both, because a host's answer has an end.
  final int more;

  /// What was read, to see whether anything changed.
  final String raw;
}

/// The branch worked on here, its commit, the one being merged into it, and
/// how many changed files are not in it.
typedef Here = ({
  String branch,
  String? head,
  String? merging,
  int uncommitted,
});

abstract interface class LandingSource {
  Future<Queue> queue();
  Future<Here> here();
  Future<void> add(String branch);
  Future<void> remove(int id);
  Future<void> putFirst(int id);
  Future<void> pause(String reason);
  Future<void> resume();

  /// Goes to [branch] and merges the newest [onto] into it, to see and mend
  /// there what broke. False: they clash, and someone has to choose.
  Future<bool> bring(String onto, String branch);
}

class CliLandingSource implements LandingSource {
  /// [unnamedAgent]: an agent watches or drives this app, and `SC_AGENT` does
  /// not name it. `sc` is told, so that it refuses what is a person's and the
  /// queue's history does not say that a person did the rest.
  CliLandingSource(this.sc, {this.unnamedAgent = false});
  final CliScSource sc;
  final bool unnamedAgent;

  Future<void> _do(List<String> args) =>
      sc.run(['queue', ...args, if (unnamedAgent) '--agent=app'], (_) {});

  @override
  Future<Queue> queue() =>
      sc.run(['queue'], (j) => Queue.fromJson(j! as Map<String, Object?>));

  @override
  Future<Here> here() async {
    final s = await sc.status();
    return (
      branch: s.branch,
      head: s.head,
      merging: s.merging,
      uncommitted: s.changes.length,
    );
  }

  @override
  Future<void> add(String branch) => _do(['add', branch]);
  @override
  Future<void> remove(int id) => _do(['remove', '$id']);
  @override
  Future<void> putFirst(int id) => _do(['first', '$id']);

  /// With `=`, a reason that starts with a dash is not read as an option.
  @override
  Future<void> pause(String reason) => _do(['pause', '--reason=$reason']);
  @override
  Future<void> resume() => _do(['resume']);

  @override
  Future<bool> bring(String onto, String branch) async {
    final b = await sc.branches();
    if (!b.tips.containsKey(branch)) {
      await sc.run(['pull', branch], (_) {});
    }
    if (b.current != branch) await sc.switchTo(branch);
    await sc.run(['pull', onto], (_) {});
    return sc.merge(onto);
  }
}

/// Fixed data for tests and demos; [done] is what was asked of it.
class FakeLandingSource implements LandingSource {
  FakeLandingSource({
    this.queueValue = const Queue(
      onto: 'main',
      tip: null,
      health: 'not-tested',
      running: false,
    ),
    this.branch = 'main',
    this.head,
    this.uncommitted = 0,
    this.clean = true,
    this.error,
  });
  Queue queueValue;
  String branch;
  String? head;
  String? merging;
  int uncommitted;

  /// Whether [bring] merges without a clash.
  bool clean;

  /// Everything fails, or only what is asked for.
  ScError? error, refuse;
  int reads = 0;

  /// How often the files here were read.
  int looks = 0;
  final done = <String>[];

  Future<void> _did(String what) async {
    if (error ?? refuse case final e?) throw e;
    done.add(what);
  }

  @override
  Future<Queue> queue() async {
    reads++;
    if (error case final e?) throw e;
    return queueValue;
  }

  @override
  Future<Here> here() async {
    looks++;
    return (
      branch: branch,
      head: head,
      merging: merging,
      uncommitted: uncommitted,
    );
  }

  @override
  Future<void> add(String branch) => _did('add $branch');
  @override
  Future<void> remove(int id) => _did('remove $id');
  @override
  Future<void> putFirst(int id) => _did('first $id');
  @override
  Future<void> pause(String reason) => _did('pause $reason');
  @override
  Future<void> resume() => _did('resume');
  @override
  Future<bool> bring(String onto, String branch) async {
    await _did('bring $onto to $branch');
    this.branch = branch;
    return clean;
  }
}
