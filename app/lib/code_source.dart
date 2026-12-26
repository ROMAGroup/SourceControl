// A project's files, its environment and the commands that run in it, read
// and changed through `sc files`, `sc env`, `sc settings` and `sc jobs`.
// Every rule (what a path may be, what a secret is) is `sc`'s.
import 'dart:async';

import 'language_source.dart';
import 'sc_source.dart';

export 'language_source.dart' show Json;

/// A file of the project.
class ProjectFile {
  const ProjectFile(this.path, this.visibility, this.size);
  factory ProjectFile.fromJson(Json j) => ProjectFile(
    j['path']! as String,
    j['class']! as String,
    j['size']! as int,
  );
  final String path, visibility;
  final int size;
}

/// The text of a file, and what tells this state of it from any other.
class FileText {
  const FileText(this.text, this.hash);
  factory FileText.fromJson(Json j) =>
      FileText(j['text']! as String, j['hash']! as String);
  final String text, hash;
}

/// A line that matches a search.
class Hit {
  const Hit(this.path, this.line, this.text);
  factory Hit.fromJson(Json j) =>
      Hit(j['path']! as String, j['line']! as int, j['text']! as String);
  final String path, text;
  final int line;
}

/// A command that runs or ran.
class Job {
  const Job({
    required this.id,
    required this.name,
    required this.command,
    required this.state,
    required this.started,
    this.ended,
    this.exit,
    this.agent,
    this.why,
    this.missing = const [],
  });
  factory Job.fromJson(Json j) => Job(
    id: j['id']! as String,
    name: j['name']! as String,
    command: j['command']! as String,
    state: j['state']! as String,
    started: j['started']! as int,
    ended: j['ended'] as int?,
    exit: j['exit'] as int?,
    agent: j['agent'] as String?,
    why: j['why'] as String?,
    missing: [
      for (final x in j['missing'] as List<Object?>? ?? const []) x! as String,
    ],
  );
  final String id, name, command;

  /// `running`, `passed`, `failed`, `timed-out` or `stopped`.
  final String state;

  /// Milliseconds since 1970, UTC.
  final int started;
  final int? ended;
  final int? exit;
  final String? agent, why;

  /// What an agent's sandbox did not give it, and how to allow that.
  final List<String> missing;

  bool get running => state == 'running';
}

/// A piece of what a command printed; the next starts at [next].
class Output {
  const Output(this.job, this.text, this.next);
  factory Output.fromJson(Json j) {
    final l = j['log']! as Json;
    return Output(
      Job.fromJson(j['job']! as Json),
      l['text']! as String,
      l['next']! as int,
    );
  }
  final Job job;
  final String text;
  final int next;
}

class Secret {
  const Secret(this.name, {required this.isSet, required this.needed});
  factory Secret.fromJson(Json j) => Secret(
    j['name']! as String,
    isSet: j['set']! as bool,
    needed: j['needed']! as bool,
  );
  final String name;
  final bool isSet, needed;
}

class Setting {
  const Setting({
    required this.name,
    required this.value,
    required this.about,
    required this.changed,
    this.choices = const [],
  });
  factory Setting.fromJson(Json j) => Setting(
    name: j['name']! as String,
    value: j['value']! as String,
    about: j['about']! as String,
    changed: j['changed']! as bool,
    choices: [for (final c in j['choices']! as List<Object?>) c! as String],
  );
  final String name, value, about;
  final bool changed;

  /// The values it takes, where those are few.
  final List<String> choices;
}

/// `sc env show --json`.
class Env {
  const Env({
    this.setup = const [],
    this.tasks = const {},
    this.off = const [],
    this.guessed = const {},
    this.paths = const [],
    this.cache = const [],
    this.vars = const {},
    this.here = const {},
    this.byAgents = const {},
    this.secrets = const [],
    this.settings = const [],
    this.cores = 1,
  });
  factory Env.fromJson(Json j) {
    List<String> words(String k) => [
      for (final x in j[k]! as List<Object?>) x! as String,
    ];
    Map<String, String> pairs(String k) => {
      for (final x in j[k]! as List<Object?>)
        (x! as Json)['name']! as String: (x as Json)['value']! as String,
    };
    return Env(
      setup: words('setup'),
      tasks: {
        for (final e in (j['tasks']! as Json).entries)
          e.key: e.value! as String,
      },
      off: j['off'] == null ? const [] : words('off'),
      guessed: words('guessed').toSet(),
      paths: words('paths'),
      cache: words('cache'),
      vars: pairs('vars'),
      here: pairs('here'),
      byAgents: {
        for (final x in j['here']! as List<Object?>)
          if ((x! as Json)['by_agent'] == true) (x as Json)['name']! as String,
      },
      secrets: _list(j['secrets'], Secret.fromJson),
      settings: _list(j['settings'], Setting.fromJson),
      cores: j['cores']! as int,
    );
  }

  final List<String> setup, paths, cache;

  /// `build`, `test` and others, and their commands.
  final Map<String, String> tasks;

  /// Those that `.sc-env` switches off.
  final List<String> off;

  /// Which of them `sc` worked out from the files, not `.sc-env`.
  final Set<String> guessed;

  /// For everyone, and on this computer only.
  final Map<String, String> vars, here;

  /// Those [here] that an agent set: for agents' sandboxes only, until the
  /// person sets them too.
  final Set<String> byAgents;
  final List<Secret> secrets;
  final List<Setting> settings;
  final int cores;
}

/// A change somebody or an agent made on this computer.
class EnvChange {
  const EnvChange({
    required this.id,
    required this.kind,
    required this.name,
    this.before,
    this.after,
    this.by = '',
    this.gone = false,
    this.undid,
  });
  factory EnvChange.fromJson(Json j) => EnvChange(
    id: j['id']! as int,
    kind: j['kind']! as String,
    name: j['name']! as String,
    before: j['before'] as String?,
    after: j['after'] as String?,
    by: (j['agent'] ?? j['person'] ?? '') as String,
    gone: j['gone'] == true,
    undid: j['undid'] as int?,
  );
  final int id;

  /// `var`, `secret` or `setting`.
  final String kind;
  final String name, by;
  final String? before, after;

  /// What was there before is not kept.
  final bool gone;

  /// The change this one took back.
  final int? undid;
}

List<T> _list<T>(Object? j, T Function(Json) one) => [
  for (final e in j! as List<Object?>) one(e! as Json),
];

abstract interface class CodeSource {
  Future<List<ProjectFile>> files();
  Future<FileText> read(String path);

  /// Fails when the file is not in the state [seen] any more (`new`: there
  /// was none). Gives its new state.
  Future<String> write(String path, String text, String seen);
  Future<void> delete(String path);
  Future<List<Hit>> search(String what);

  Future<List<Job>> jobs();
  Future<Output> output(String job, int from);

  /// `setup`, `build`, `test` or another task of the project.
  Future<Job> startTask(String name);
  Future<Job> startCommand(String command);
  Future<void> stopJob(String job);

  Future<Env> env();
  Future<List<EnvChange>> envChanges();

  /// A line of `.sc-env`, in place of the one it changes; or takes it out.
  Future<void> putLine(String line);
  Future<void> dropLine(String line);

  /// On this computer only. `null` takes it away, or back to how it comes.
  Future<void> setVar(String name, String? value);
  Future<void> setSecret(String name, String? value);
  Future<void> setSetting(String name, String? value);
  Future<void> undo(int change);

  /// What knows about the code itself; null: nothing does.
  LanguageLink? language();

  /// What starts and stops programs to look into them; null: nothing does.
  LanguageLink? debugger();
}

class CliCodeSource implements CodeSource {
  CliCodeSource(this.sc);
  final CliScSource sc;

  @override
  Future<List<ProjectFile>> files() => sc.run([
    'files',
    'list',
  ], (j) => _list((j! as Json)['files'], ProjectFile.fromJson));

  @override
  Future<FileText> read(String path) => sc.run([
    'files',
    'read',
    '--',
    path,
  ], (j) => FileText.fromJson(j! as Json));

  @override
  Future<String> write(String path, String text, String seen) => sc.run(
    ['files', 'write', '--seen=$seen', '--', path],
    (j) => (j! as Json)['hash']! as String,
    input: text,
  );

  @override
  Future<void> delete(String path) => sc.say(['files', 'delete', '--', path]);

  @override
  Future<List<Hit>> search(String what) => sc.run([
    'files',
    'search',
    '--exact',
    '--any-case',
    '--',
    what,
  ], (j) => _list((j! as Json)['hits'], Hit.fromJson));

  @override
  Future<List<Job>> jobs() =>
      sc.run(['jobs', 'list', '--limit', '12'], (j) => _list(j, Job.fromJson));

  @override
  Future<Output> output(String job, int from) => sc.run([
    'jobs',
    'show',
    job,
    '--from',
    '$from',
    '--max',
    '${1 << 20}',
  ], (j) => Output.fromJson(j! as Json));

  @override
  Future<Job> startTask(String name) => sc.run([
    if (!const {'setup', 'build', 'test'}.contains(name)) 'task',
    name,
    '--detach',
  ], (j) => Job.fromJson(j! as Json));

  @override
  Future<Job> startCommand(String command) => sc.run([
    'exec',
    '--detach',
    '--',
    command,
  ], (j) => Job.fromJson(j! as Json));

  @override
  Future<void> stopJob(String job) => sc.say(['jobs', 'stop', job]);

  @override
  Future<Env> env() => sc.run(['env', 'show'], (j) => Env.fromJson(j! as Json));

  @override
  Future<List<EnvChange>> envChanges() =>
      sc.run(['env', 'changes'], (j) => _list(j, EnvChange.fromJson));

  @override
  Future<void> putLine(String line) => sc.say(['env', 'put', line]);
  @override
  Future<void> dropLine(String line) => sc.say(['env', 'drop', line]);
  @override
  Future<void> setVar(String name, String? value) => sc.say(
    value == null
        ? ['env', 'unset', '--here', '--', name]
        : ['env', 'set', '--here', '--', '$name=$value'],
  );

  /// The value goes in on standard input: other programs can read arguments.
  @override
  Future<void> setSecret(String name, String? value) => sc.say([
    'env',
    'secret',
    if (value == null) '--remove',
    '--',
    name,
  ], input: value ?? '');

  @override
  Future<void> setSetting(String name, String? value) => sc.say(
    value == null
        ? ['settings', 'reset', '--', name]
        : ['settings', 'set', '--', name, value],
  );

  @override
  Future<void> undo(int change) => sc.say(['env', 'undo', '$change']);
  @override
  LanguageLink? language() => CliLanguageLink(sc);
  @override
  LanguageLink? debugger() =>
      CliLanguageLink(sc, command: 'debug', name: 'The debugger');
}

/// A project in memory, for tests and demos. Set [error] to make every call
/// fail, or [errorOn] for one.
class FakeCodeSource implements CodeSource {
  FakeCodeSource({
    Map<String, String> files = const {},
    this.envValue = const Env(),
    this.printed = const {},
  }) : texts = {...files};

  /// What is in each file. Its hash is its text.
  final Map<String, String> texts;
  Env envValue;
  List<EnvChange> changesValue = const [];

  /// What a command prints, piece by piece; it ends after the last. A
  /// command that prints `fail` fails.
  final Map<String, List<String>> printed;
  final jobList = <Job>[];
  final _given = <String, int>{};

  /// A file that the list does not name: a long one is cut.
  String? leftOut;
  ScError? error;
  (String, ScError)? errorOn;

  /// What it was asked to change, in order.
  final asked = <String>[];

  /// Answers to these are on their way until the completer is completed:
  /// they say how things stood when they were asked for.
  final late = <String, Completer<void>>{};

  Future<T> _give<T>(String what, T Function() f) async {
    if (error case final e?) throw e;
    if (errorOn case (final w, final e) when w == what) throw e;
    final wait = late[what]?.future;
    final v = f();
    if (wait != null) await wait;
    return v;
  }

  @override
  Future<List<ProjectFile>> files() async => _give(
    'files',
    () => [
      for (final e
          in (texts.entries.toList()..sort((a, b) => a.key.compareTo(b.key))))
        if (e.key != leftOut) ProjectFile(e.key, 'public', e.value.length),
    ],
  );

  @override
  Future<FileText> read(String path) async => _give('read', () {
    final t = texts[path];
    if (t == null) throw ScError('files', 2, 'there is no file "$path" here');
    return FileText(t, t);
  });

  @override
  Future<String> write(String path, String text, String seen) async =>
      _give('write', () {
        if ((texts[path] ?? 'new') != seen) {
          throw ScError(
            'files',
            2,
            '$path was changed by someone else since it was read',
          );
        }
        asked.add('write $path');
        return texts[path] = text;
      });

  @override
  Future<void> delete(String path) async =>
      _give('delete', () => texts.remove(path));

  @override
  Future<List<Hit>> search(String what) async => _give(
    'search',
    () => [
      for (final e in texts.entries)
        for (final (i, l) in e.value.split('\n').indexed)
          if (l.contains(what)) Hit(e.key, i + 1, l),
    ],
  );

  @override
  Future<List<Job>> jobs() async => _give('jobs', () => [...jobList.reversed]);

  @override
  Future<Output> output(String job, int from) async => _give('output', () {
    final i = jobList.indexWhere((j) => j.id == job);
    final j = jobList[i];
    final parts = printed[j.command] ?? const [];
    final all = parts.take(_given[job] ?? 0).join();
    if (from < all.length) {
      return Output(jobList[i], all.substring(from), all.length);
    }
    final n = _given[job] ?? 0;
    if (n < parts.length) {
      _given[job] = n + 1;
      return Output(j, parts[n], from + parts[n].length);
    }
    if (j.running) {
      jobList[i] = _with(j, all.contains('fail') ? 'failed' : 'passed');
    }
    return Output(jobList[i], '', from);
  });

  static Job _with(Job j, String state) => Job(
    id: j.id,
    name: j.name,
    command: j.command,
    state: state,
    started: j.started,
    agent: j.agent,
  );

  Job _job(String name, String command) {
    asked.add('$name: $command');
    final j = Job(
      id: '$name-${jobList.length}',
      name: name,
      command: command,
      state: 'running',
      started: 0,
    );
    jobList.add(j);
    return j;
  }

  @override
  Future<Job> startTask(String name) async =>
      _give('start', () => _job(name, envValue.tasks[name] ?? name));
  @override
  Future<Job> startCommand(String command) async =>
      _give('start', () => _job('run', command));
  @override
  Future<void> stopJob(String job) async => _give('stop', () {
    final i = jobList.indexWhere((j) => j.id == job);
    jobList[i] = _with(jobList[i], 'stopped');
  });

  @override
  Future<Env> env() async => _give('env', () => envValue);
  @override
  Future<List<EnvChange>> envChanges() async =>
      _give('changes', () => changesValue);
  Future<void> _ask(String s) async => _give('change', () => asked.add(s));
  @override
  Future<void> putLine(String line) => _ask('put $line');
  @override
  Future<void> dropLine(String line) => _ask('drop $line');
  @override
  Future<void> setVar(String name, String? value) => _ask('var $name=$value');
  @override
  Future<void> setSecret(String name, String? value) =>
      _ask('secret $name=$value');
  @override
  Future<void> setSetting(String name, String? value) =>
      _ask('setting $name=$value');
  @override
  Future<void> undo(int change) => _ask('undo $change');

  LanguageLink? link;
  @override
  LanguageLink? language() => link;
  LanguageLink? debugLink;
  @override
  LanguageLink? debugger() => debugLink;
}
