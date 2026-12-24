// State and actions of the Environment screen: the project's commands and
// variables, this computer's secrets and settings, and what was changed.
import 'code_source.dart';
import 'model.dart';

class EnvModel extends ScreenModel {
  EnvModel(this.source, {super.clock, super.onEvent});
  final CodeSource source;

  Env? env;
  List<EnvChange> changes = const [];

  /// What is being typed: a line of `.sc-env`; a variable; a secret; and
  /// settings that take any word.
  String line = '', varName = '', varValue = '', secretName = '', secret = '';
  final typed = <String, String>{};

  static String lineId(String l) => 'line:$l';
  static String varId(String n) => 'remove-var:$n';
  static String keepId(String n) => 'use-var:$n';
  static String secretId(String n) => 'secret:$n';
  static String dropSecretId(String n) => 'remove-secret:$n';
  static String choiceId(String s, String v) => 'setting:$s:$v';
  static String settingId(String s) => 'setting:$s';
  static String saveId(String s) => 'save-setting:$s';
  static String resetId(String s) => 'reset-setting:$s';
  static String undoId(int n) => 'undo:$n';

  /// Every line that `.sc-env` has or could have, and whether `sc` worked it
  /// out from the files.
  List<(String, bool)> get lines {
    final e = env;
    if (e == null) return const [];
    return [
      for (final c in e.setup) ('setup $c', e.guessed.contains('setup')),
      for (final t in e.tasks.entries)
        (
          const {'build', 'test'}.contains(t.key)
              ? '${t.key} ${t.value}'
              : 'task ${t.key} ${t.value}',
          e.guessed.contains(t.key),
        ),
      for (final v in e.vars.entries) ('var ${v.key}=${v.value}', false),
      for (final s in e.secrets)
        if (s.needed) ('secret ${s.name}', false),
      for (final p in e.paths) ('path $p', false),
      for (final c in e.cache) ('cache $c', e.guessed.contains('cache $c')),
    ];
  }

  String textOf(Setting s) => typed[s.name] ?? s.value;
  bool get canSetVar => varName.trim().isNotEmpty;
  bool get canSetSecret => secretName.trim().isNotEmpty && secret.isNotEmpty;

  /// The changes that can still be taken back.
  bool canUndo(EnvChange c) =>
      !c.gone && c.undid == null && !changes.any((x) => x.undid == c.id);

  @override
  Future<void> read() async {
    final e = await source.env();
    final c = await source.envChanges();
    env = e;
    changes = c;
  }

  void typeLine(String s) => _type(() => line = s);
  void typeVarName(String s) => _type(() => varName = s);
  void typeVarValue(String s) => _type(() => varValue = s);
  void typeSecretName(String s) => _type(() => secretName = s);
  void typeSecret(String s) => _type(() => secret = s);
  void typeSetting(String name, String s) => _type(() => typed[name] = s);
  void _type(void Function() f) {
    f();
    changed();
  }

  /// Puts a line in the box, to change it or take it out.
  void pickLine(String l) {
    emit('action', {'id': lineId(l)});
    line = l;
    changed();
  }

  void pickSecret(String name) {
    emit('action', {'id': secretId(name)});
    secretName = name;
    changed();
  }

  Future<void> putLine() => _do('put-line', () async {
    if (line.trim().isEmpty) return;
    final l = line;
    await source.putLine(l.trim());
    // What was typed meanwhile stays; so below.
    if (line == l) line = '';
  });

  Future<void> dropLine() => _do('drop-line', () async {
    if (line.trim().isEmpty) return;
    final l = line;
    await source.dropLine(l.trim());
    if (line == l) line = '';
  });

  Future<void> setVar() => _do('set-var', () async {
    if (!canSetVar) return;
    final (n, v) = (varName, varValue);
    await source.setVar(n.trim(), v);
    if ((varName, varValue) == (n, v)) varName = varValue = '';
  });

  Future<void> removeVar(String n) =>
      _do(varId(n), () => source.setVar(n, null));

  /// Sets what an agent set, as the person: only then it counts for them.
  Future<void> keepVar(String n) => _do(keepId(n), () async {
    if (env?.here[n] case final v?) await source.setVar(n, v);
  });

  Future<void> setSecret() => _do('set-secret', () async {
    if (!canSetSecret) return;
    final (n, v) = (secretName, secret);
    await source.setSecret(n.trim(), v);
    if ((secretName, secret) == (n, v)) secretName = secret = '';
  });

  Future<void> removeSecret(String n) =>
      _do(dropSecretId(n), () => source.setSecret(n, null));

  Future<void> choose(String setting, String value) =>
      _do(choiceId(setting, value), () => source.setSetting(setting, value));

  Future<void> saveSetting(String name) => _do(saveId(name), () async {
    final v = typed[name]?.trim();
    if (v == null) return;
    await source.setSetting(name, v.isEmpty ? null : v);
    typed.remove(name);
  });

  Future<void> resetSetting(String name) => _do(resetId(name), () async {
    await source.setSetting(name, null);
    typed.remove(name);
  });

  Future<void> undo(int id) => _do(undoId(id), () => source.undo(id));

  /// Does one thing and reads how things stand after it. What was typed
  /// stays when it is refused.
  Future<void> _do(String id, Future<void> Function() what) async {
    // Pressed twice: once is enough.
    if (busy) return;
    await perform(id, what);
  }

  @override
  List<Control> controls() {
    final e = env;
    return [
      ...frameControls(),
      if (e != null) ...[
        for (final (l, guessed) in lines)
          Control(lineId(l), 'row', guessed ? '$l, worked out' : l),
        const Control('line', 'textfield', 'A line of .sc-env'),
        Control(
          'put-line',
          'button',
          'Save line',
          enabled: line.trim().isNotEmpty,
        ),
        Control(
          'drop-line',
          'button',
          'Take it out',
          enabled: line.trim().isNotEmpty,
        ),
        for (final v in e.here.keys) ...[
          if (e.byAgents.contains(v))
            Control(keepId(v), 'button', 'Use $v for your own commands too'),
          Control(varId(v), 'button', 'Remove $v'),
        ],
        const Control('var-name', 'textfield', 'Name of the variable'),
        const Control('var-value', 'textfield', 'Value of the variable'),
        Control('set-var', 'button', 'Set', enabled: canSetVar),
        for (final s in e.secrets) ...[
          Control(
            secretId(s.name),
            'row',
            '${s.name}, ${s.isSet ? 'set' : 'missing'}',
          ),
          if (s.isSet)
            Control(dropSecretId(s.name), 'button', 'Remove ${s.name}'),
        ],
        const Control('secret-name', 'textfield', 'Name of the secret'),
        const Control('secret-value', 'textfield', 'Value of the secret'),
        Control('set-secret', 'button', 'Keep', enabled: canSetSecret),
        for (final s in e.settings) ...[
          if (s.choices.isEmpty) ...[
            Control(settingId(s.name), 'textfield', s.name),
            Control(
              saveId(s.name),
              'button',
              'Save ${s.name}',
              enabled: textOf(s) != s.value,
            ),
          ] else
            for (final c in s.choices)
              Control(choiceId(s.name, c), 'radio', '${s.name}: $c'),
          if (s.changed) Control(resetId(s.name), 'button', 'Reset ${s.name}'),
        ],
        for (final c in changes)
          if (canUndo(c)) Control(undoId(c.id), 'button', 'Undo: ${words(c)}'),
      ],
    ];
  }

  /// A change in words.
  static String words(EnvChange c) {
    final what = switch (c.kind) {
      'secret' => 'secret ${c.name}',
      _ => c.name,
    };
    final done = c.after == null
        ? 'removed $what'
        : c.kind == 'secret'
        ? 'set $what'
        : 'set $what to ${c.after}';
    return c.undid == null ? done : '$done (took back ${c.undid})';
  }

  /// Which secrets are set, never what they are, nor what is being typed.
  @override
  Map<String, Object?> dumpState() {
    final e = env;
    return {
      ...common('environment'),
      'line': line,
      'cores': e?.cores,
      'lines': [
        for (final (l, guessed) in lines) {'line': l, 'guessed': guessed},
      ],
      'here': e?.here,
      'by_agents': e?.byAgents.toList(),
      'secrets': [
        for (final s in e?.secrets ?? const <Secret>[])
          {'name': s.name, 'set': s.isSet, 'needed': s.needed},
      ],
      'settings': {
        for (final s in e?.settings ?? const <Setting>[]) s.name: s.value,
      },
      'changes': [
        for (final c in changes)
          {
            'id': c.id,
            'kind': c.kind,
            'name': c.name,
            'by': c.by,
            'can_undo': canUndo(c),
          },
      ],
    };
  }
}
