// Talks to a `sc` that stays: `sc language serve`, which has the language
// servers (docs/language.md), and `sc debug serve`, which has the debugger
// (docs/debug.md).
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'sc_source.dart';

typedef Json = Map<String, Object?>;

/// What knows about the code of one project, or debugs it. It starts nothing
/// of the project before a person says so.
abstract interface class LanguageLink {
  /// What it says by itself. Ends when it is gone.
  Stream<Json> get events;

  /// Throws a [ScError] with words for a person.
  Future<Json> ask(String what, [Json about]);
  void close();
}

class CliLanguageLink implements LanguageLink {
  CliLanguageLink(
    this.sc, {
    this.command = 'language',
    this.name = 'Help with languages',
  }) {
    unawaited(_start());
  }
  final CliScSource sc;

  /// Which of `sc`'s it is, and what people call it.
  final String command, name;
  final _events = StreamController<Json>();
  final _waiting = <int, Completer<Json>>{};
  final _ready = Completer<Process?>();
  int _n = 0;
  bool _closed = false;

  @override
  Stream<Json> get events => _events.stream;

  Future<void> _start() async {
    final Process p;
    try {
      p = await Process.start(
        sc.sc,
        [command, 'serve'],
        workingDirectory: sc.repo,
        environment: sc.environment,
      );
    } on ProcessException catch (e) {
      _ready.complete(null);
      _gone('Could not run ${sc.sc}: ${e.message}');
      return;
    }
    _ready.complete(p);
    // Should it end first, its output says so.
    p.stdin.done.ignore();
    if (_closed) _end(p);
    final said = p.stderr.transform(utf8.decoder).join();
    said.ignore();
    try {
      await for (final l
          in p.stdout.transform(utf8.decoder).transform(const LineSplitter())) {
        final Object? v = jsonDecode(l);
        if (v is! Json) continue;
        if (v['id'] case final int id) {
          _waiting.remove(id)?.complete(v);
        } else {
          _events.add(v);
        }
      }
    } on FormatException {
      _end(p);
    }
    await p.exitCode;
    final why = await said.catchError((Object _) => '');
    _gone(
      why.contains('unrecognized subcommand')
          ? 'This sc (${sc.sc}) has none of this: it is too old.'
          : '$name stopped. ${why.trim()}'.trim(),
    );
  }

  void _gone(String why) {
    final all = [..._waiting.values];
    _waiting.clear();
    for (final c in all) {
      c.completeError(ScError(command, 1, why));
    }
    if (!_closed) _events.add({'event': 'gone', 'why': why});
    _closed = true;
    unawaited(_events.close());
  }

  @override
  Future<Json> ask(String what, [Json about = const {}]) async {
    final p = await _ready.future;
    if (_closed || p == null) {
      throw ScError(command, 1, '$name stopped.');
    }
    final id = ++_n;
    final c = _waiting[id] = Completer<Json>();
    try {
      p.stdin.add(
        utf8.encode('${jsonEncode({...about, 'do': what, 'id': id})}\n'),
      );
    } on StateError {
      // Its input is closed: it is on its way out, and says so.
    }
    final a = await c.future;
    if (a['error'] case final String why) throw ScError(command, 1, why);
    return a;
  }

  void _end(Process p) {
    // At the end of its input it ends every server, and itself.
    p.stdin.close().ignore();
  }

  @override
  void close() {
    if (_closed) return;
    _closed = true;
    unawaited(_ready.future.then((p) => p == null ? null : _end(p)));
  }
}

/// Answers from [answers], for tests and demos.
class FakeLanguageLink implements LanguageLink {
  FakeLanguageLink([Map<String, Json Function(Json)> answers = const {}])
    : answers = {...answers};
  final Map<String, Json Function(Json)> answers;
  final said = StreamController<Json>();

  /// What was asked, in order.
  final asked = <(String, Json)>[];
  bool closed = false;

  /// Answers to these wait until the completer is completed.
  final late = <String, Completer<void>>{};

  void say(Json v) => said.add(v);

  @override
  Stream<Json> get events => said.stream;

  @override
  Future<Json> ask(String what, [Json about = const {}]) async {
    asked.add((what, about));
    final wait = late[what]?.future;
    final a = answers[what]?.call(about) ?? const <String, Object?>{};
    if (wait != null) await wait;
    if (a['error'] case final String why) throw ScError('language', 1, why);
    return a;
  }

  @override
  void close() => closed = true;
}
