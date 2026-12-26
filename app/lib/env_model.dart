// State and actions of the Environment screen: the project's commands and
// variables, this computer's secrets and settings, and what was changed.
import 'code_source.dart';
import 'env_words.dart';
import 'model.dart';

class EnvModel extends ScreenModel {
  EnvModel(this.source, {super.clock, super.onEvent});
  final CodeSource source;

  Env? env;
  List<EnvChange> changes = const [];

  /// What is being typed: a line of `.sc-env`, by its parts; a variable; a
  /// secret; and settings that take any word.
  Part part = Part.test;
  String lineName = '', lineValue = '';
  String varName = '', varValue = '', secretName = '', secret = '';
  final typed = <String, String>{};

  /// The line that was chosen, to change it or take it out.
  EnvLine? picked;

  /// What the boxes say.
  EnvLine get line {
    final (name, value) = (lineName.trim(), lineValue.trim());
    return part == Part.task
        ? EnvLine.command(name, value)
        : EnvLine(part, name: name, value: value);
  }

  /// One that was worked out can be written down as it is.
  bool get canPut =>
      line.whole && (line.text != picked?.text || picked!.guessed);

  /// What was worked out stands in no file that it could be taken out of.
  bool get canDrop => picked != null && !picked!.guessed;

  /// Some were worked out from the files, and one that is written down takes
  /// the place of all of them.
  bool get endsGuess =>
      part == Part.setup && lines.any((l) => l.part == Part.setup && l.guessed);

  static String lineId(EnvLine l) => 'line:${l.text}';
  static String partId(Part p) => 'part:${p.word}';
  static String varId(String n) => 'remove-var:$n';
  static String keepId(String n) => 'use-var:$n';
  static String secretId(String n) => 'secret:$n';
  static String dropSecretId(String n) => 'remove-secret:$n';
  static String choiceId(String s, String v) => 'setting:$s:$v';
  static String settingId(String s) => 'setting:$s';
  static String saveId(String s) => 'save-setting:$s';
  static String resetId(String s) => 'reset-setting:$s';
  static String undoId(int n) => 'undo:$n';

  /// Every line that `.sc-env` has or could have.
  List<EnvLine> get lines {
    final e = env;
    if (e == null) return const [];
    return [
      for (final c in e.setup)
        EnvLine(Part.setup, value: c, guessed: e.guessed.contains('setup')),
      for (final MapEntry(key: n, value: c) in e.tasks.entries)
        EnvLine.command(n, c, guessed: e.guessed.contains(n)),
      for (final n in e.off) EnvLine.command(n, 'off'),
      for (final MapEntry(key: n, value: v) in e.vars.entries)
        EnvLine(Part.variable, name: n, value: v),
      for (final s in e.secrets)
        if (s.needed) EnvLine(Part.secret, name: s.name),
      for (final p in e.paths) EnvLine(Part.path, value: p),
      for (final c in e.cache)
        EnvLine(Part.cache, value: c, guessed: e.guessed.contains('cache $c')),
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

  void typeLineName(String s) => _type(() => lineName = s);
  void typeLineValue(String s) => _type(() => lineValue = s);
  void typeVarName(String s) => _type(() => varName = s);
  void typeVarValue(String s) => _type(() => varValue = s);
  void typeSecretName(String s) => _type(() => secretName = s);
  void typeSecret(String s) => _type(() => secret = s);
  void typeSetting(String name, String s) => _type(() => typed[name] = s);
  void _type(void Function() f) {
    f();
    changed();
  }

  /// Another kind of line. What was typed stays, for a wrong press.
  void choosePart(Part p) {
    emit('action', {'id': partId(p)});
    if (p != part) picked = null;
    part = p;
    changed();
  }

  /// Puts a line in the boxes, to change it or take it out.
  void pickLine(EnvLine l) {
    emit('action', {'id': lineId(l)});
    picked = l;
    part = l.part;
    lineName = l.name;
    lineValue = l.value;
    changed();
  }

  void pickSecret(String name) {
    emit('action', {'id': secretId(name)});
    secretName = name;
    changed();
  }

  Future<void> putLine() => _do('put-line', () async {
    if (!canPut) return;
    final l = line;
    await source.putLine(l.text);
    if (line.text == l.text) return _emptyLine();
    // What was typed meanwhile stays, and changes the line that is there now.
    if (picked != null) picked = l;
  });

  Future<void> dropLine() => _do('drop-line', () async {
    final gone = picked;
    if (gone == null || !canDrop) return;
    await source.dropLine(gone.text);
    if (picked != gone) return;
    // A new text for it stays, to be saved in its place.
    line.text == gone.text ? _emptyLine() : picked = null;
  });

  void _emptyLine() {
    lineName = lineValue = '';
    picked = null;
  }

  Future<void> setVar() => _do('set-var', () async {
    if (!canSetVar) return;
    final (n, v) = (varName, varValue);
    await source.setVar(n.trim(), v);
    // What was typed meanwhile stays; so below.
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
        for (final l in lines)
          Control(
            lineId(l),
            'row',
            '${l.part.title}: ${l.text}${l.guessed ? ', worked out' : ''}',
          ),
        for (final p in Part.values) Control(partId(p), 'radio', p.title),
        if (part.name case final n?) Control('line-name', 'textfield', n),
        if (part.value case final v?) Control('line-value', 'textfield', v),
        Control('put-line', 'button', putWords, enabled: canPut),
        Control('drop-line', 'button', 'Take it out', enabled: canDrop),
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
            Control(settingId(s.name), 'textfield', s.title),
            Control(
              saveId(s.name),
              'button',
              'Save: ${s.title}',
              enabled: textOf(s) != s.value,
            ),
          ] else
            for (final c in s.choices)
              Control(
                choiceId(s.name, c),
                'radio',
                '${s.title}: ${s.choice(c)}',
              ),
          if (s.changed)
            Control(resetId(s.name), 'button', 'Reset: ${s.title}'),
        ],
        for (final c in changes)
          if (canUndo(c)) Control(undoId(c.id), 'button', 'Undo: ${words(c)}'),
      ],
    ];
  }

  /// One that several can stand beside takes no other's place.
  String get putWords => part.many ? 'Add' : 'Save';

  /// A change in words.
  static String words(EnvChange c) {
    final known = c.kind == 'setting' ? settingWords[c.name] : null;
    final what = switch (c.kind) {
      'secret' => 'secret ${c.name}',
      _ => known == null ? c.name : '\u201c${known.title}\u201d',
    };
    final done = c.after == null
        ? '${known == null ? 'removed' : 'reset'} $what'
        : c.kind == 'secret'
        ? 'set $what'
        : 'set $what to ${known?.choices[c.after] ?? c.after}';
    return c.undid == null ? done : '$done (took back ${c.undid})';
  }

  /// Which secrets are set, never what they are, nor what is being typed.
  @override
  Map<String, Object?> dumpState() {
    final e = env;
    return {
      ...common('environment'),
      'part': part.word,
      'line': lineName.isEmpty && lineValue.isEmpty ? '' : line.text,
      'can_save': canPut,
      'picked': picked?.text,
      'cores': e?.cores,
      'lines': [
        for (final l in lines) {'line': l.text, 'guessed': l.guessed},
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
