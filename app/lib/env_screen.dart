// The Environment screen: how the project is set up, built and tested, its
// variables and secrets, and this computer's settings.
import 'package:flutter/widgets.dart';

import 'code_source.dart';

import 'env_model.dart';
import 'env_words.dart';
import 'fields.dart';
import 'model.dart';
import 'panels.dart';
import 'parts.dart';
import 'theme.dart';

class EnvScreen extends StatelessWidget {
  const EnvScreen({super.key, required this.model});
  final EnvModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final e = model.env;
      return e == null
          ? Empty(readHint(model), t)
          : TwoPanes(
              first: [
                _project(t),
                TwoPanes.gap,
                _secrets(e, t),
                TwoPanes.gap,
                _here(e, t),
              ],
              second: [_settings(e, t), TwoPanes.gap, _changes(t)],
            );
    },
  );

  static const _pad = EdgeInsets.symmetric(horizontal: 16, vertical: 6);

  Widget _form(List<Widget> fields, List<Widget> buttons) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 8, 16, 16),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (final f in fields)
          Padding(padding: const EdgeInsets.only(bottom: 8), child: f),
        Wrap(spacing: 4, runSpacing: 4, children: buttons),
      ],
    ),
  );

  Widget _project(Tokens t) {
    final m = model;
    return Panel(
      title: 'This project',
      tokens: t,
      children: [
        Empty(
          'Kept in .sc-env, a file of the project: commit it, and everyone '
          'and every agent has the same. Choose one to change it.',
          t,
        ),
        for (final l in m.lines)
          Semantics(
            identifier: EnvModel.lineId(l),
            button: true,
            selected: m.picked?.text == l.text,
            child: Pressable(
              radius: 0,
              onPressed: () => m.pickLine(l),
              child: Padding(
                padding: _pad,
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SizedBox(
                      width: 136,
                      child: Text(
                        l.part.title,
                        style: TextStyle(
                          color: t.muted,
                          fontWeight: m.picked?.text == l.text
                              ? FontWeight.w600
                              : null,
                        ),
                      ),
                    ),
                    Expanded(
                      child: Text(switch (l.part) {
                        Part.task => '${l.name}: ${l.value}',
                        Part.variable => '${l.name}=${l.value}',
                        Part.secret => l.name,
                        _ => l.value,
                      }, style: TextStyle(fontFamily: mono, fontSize: 13)),
                    ),
                    if (l.guessed) ...[
                      const SizedBox(width: 12),
                      Text(
                        'worked out',
                        style: TextStyle(color: t.muted, fontSize: 12),
                      ),
                    ],
                  ],
                ),
              ),
            ),
          ),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
          child: Wrap(
            spacing: 4,
            runSpacing: 4,
            children: [
              for (final p in Part.values)
                Btn(
                  p.title,
                  id: EnvModel.partId(p),
                  radio: true,
                  on: m.part == p,
                  onPressed: () => m.choosePart(p),
                ),
            ],
          ),
        ),
        if (m.endsGuess)
          Empty(
            'The steps above were worked out from the files. One that you add '
            'takes their place: add those too that are still needed.',
            t,
          ),
        _form(
          [
            if (m.part.name case final n?)
              Field(
                id: 'line-name',
                label: n,
                text: m.lineName,
                code: true,
                onChanged: m.typeLineName,
                onSubmit: m.putLine,
              ),
            if (m.part.value case final v?)
              Field(
                id: 'line-value',
                label: v,
                text: m.lineValue,
                code: true,
                onChanged: m.typeLineValue,
                onSubmit: m.putLine,
              ),
          ],
          [
            Btn(
              m.putWords,
              id: 'put-line',
              main: true,
              onPressed: m.canPut ? m.putLine : null,
            ),
            Btn(
              'Take it out',
              id: 'drop-line',
              onPressed: m.canDrop ? m.dropLine : null,
            ),
          ],
        ),
      ],
    );
  }

  Widget _secrets(Env e, Tokens t) {
    final m = model;
    return Panel(
      title: 'Secrets',
      tokens: t,
      children: [
        Empty(
          'Kept on this computer, for its owner only. Commands and agents '
          'get them; what they print shows the name instead, and a commit '
          'that holds one is refused.',
          t,
        ),
        for (final s in e.secrets)
          Row(
            children: [
              Expanded(
                child: Semantics(
                  identifier: EnvModel.secretId(s.name),
                  button: true,
                  child: Pressable(
                    radius: 0,
                    onPressed: () => m.pickSecret(s.name),
                    child: Padding(
                      padding: _pad,
                      child: Row(
                        children: [
                          Expanded(
                            child: Text(
                              s.name,
                              style: TextStyle(fontFamily: mono, fontSize: 13),
                            ),
                          ),
                          Badge(
                            s.isSet ? 'set' : 'missing',
                            s.isSet ? t.muted : t.error,
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
              if (s.isSet)
                Btn(
                  'Remove',
                  id: EnvModel.dropSecretId(s.name),
                  label: 'Remove ${s.name}',
                  onPressed: () => m.removeSecret(s.name),
                ),
              const SizedBox(width: 12),
            ],
          ),
        _form(
          [
            Field(
              id: 'secret-name',
              label: 'Name of the secret',
              text: m.secretName,
              code: true,
              onChanged: m.typeSecretName,
            ),
            Field(
              id: 'secret-value',
              label: 'Value of the secret',
              text: m.secret,
              obscure: true,
              onChanged: m.typeSecret,
              onSubmit: m.setSecret,
            ),
          ],
          [
            Btn(
              'Keep',
              id: 'set-secret',
              main: true,
              onPressed: m.canSetSecret ? m.setSecret : null,
            ),
          ],
        ),
      ],
    );
  }

  Widget _here(Env e, Tokens t) {
    final m = model;
    return Panel(
      title: 'Variables on this computer',
      tokens: t,
      children: [
        if (e.here.isEmpty)
          Empty('None. One set here wins over the same one in .sc-env.', t),
        for (final MapEntry(key: n, value: v) in e.here.entries)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 2, 12, 2),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '$n=$v',
                        style: TextStyle(fontFamily: mono, fontSize: 13),
                      ),
                      if (e.byAgents.contains(n))
                        Text(
                          'Set by an agent, for agents only',
                          style: TextStyle(fontSize: 13, color: t.muted),
                        ),
                    ],
                  ),
                ),
                if (e.byAgents.contains(n))
                  Btn(
                    'Use it too',
                    id: EnvModel.keepId(n),
                    label: 'Use $n for your own commands too',
                    onPressed: () => m.keepVar(n),
                  ),
                Btn(
                  'Remove',
                  id: EnvModel.varId(n),
                  label: 'Remove $n',
                  onPressed: () => m.removeVar(n),
                ),
              ],
            ),
          ),
        _form(
          [
            Field(
              id: 'var-name',
              label: 'Name of the variable',
              text: m.varName,
              code: true,
              onChanged: m.typeVarName,
            ),
            Field(
              id: 'var-value',
              label: 'Value of the variable',
              text: m.varValue,
              code: true,
              onChanged: m.typeVarValue,
              onSubmit: m.setVar,
            ),
          ],
          [
            Btn(
              'Set',
              id: 'set-var',
              main: true,
              onPressed: m.canSetVar ? m.setVar : null,
            ),
          ],
        ),
      ],
    );
  }

  Widget _settings(Env e, Tokens t) {
    final m = model;
    return Panel(
      title: 'Settings on this computer',
      tokens: t,
      children: [
        Empty('Commands use ${countOf(e.cores, 'core', 'cores')}.', t),
        for (final s in e.settings)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 6, 16, 10),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  s.title,
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
                Padding(
                  padding: const EdgeInsets.only(top: 2, bottom: 6),
                  child: Text(s.words, style: TextStyle(color: t.muted)),
                ),
                if (s.choices.isEmpty)
                  Field(
                    id: EnvModel.settingId(s.name),
                    label: s.title,
                    showLabel: false,
                    hint: 'Not set',
                    text: m.textOf(s),
                    code: true,
                    onChanged: (v) => m.typeSetting(s.name, v),
                    onSubmit: () => m.saveSetting(s.name),
                  ),
                const SizedBox(height: 4),
                Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  children: [
                    for (final c in s.choices)
                      Btn(
                        s.choice(c),
                        id: EnvModel.choiceId(s.name, c),
                        label: '${s.title}: ${s.choice(c)}',
                        radio: true,
                        on: s.value == c,
                        onPressed: () => m.choose(s.name, c),
                      ),
                    if (s.choices.isEmpty)
                      Btn(
                        'Save',
                        id: EnvModel.saveId(s.name),
                        label: 'Save: ${s.title}',
                        onPressed: m.textOf(s) == s.value
                            ? null
                            : () => m.saveSetting(s.name),
                      ),
                    if (s.changed)
                      Btn(
                        'Reset',
                        id: EnvModel.resetId(s.name),
                        label: 'Reset: ${s.title}',
                        onPressed: () => m.resetSetting(s.name),
                      ),
                  ],
                ),
                if (s.title != s.name)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text(
                      s.name,
                      semanticsLabel: 'sc calls it ${s.name}',
                      style: TextStyle(
                        color: t.muted,
                        fontFamily: mono,
                        fontSize: 12,
                      ),
                    ),
                  ),
              ],
            ),
          ),
        const SizedBox(height: 8),
      ],
    );
  }

  Widget _changes(Tokens t) {
    final m = model;
    return Panel(
      title: 'Changed on this computer',
      tokens: t,
      children: [
        if (m.changes.isEmpty)
          Empty(
            'Nothing yet. What you or an agent changes here is listed, and '
            'can be undone.',
            t,
          ),
        for (final c in m.changes)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 4, 12, 4),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(EnvModel.words(c)),
                      Text(
                        c.by.isEmpty ? 'unknown' : c.by,
                        style: TextStyle(color: t.muted, fontSize: 12),
                      ),
                    ],
                  ),
                ),
                if (m.canUndo(c))
                  Btn(
                    'Undo',
                    id: EnvModel.undoId(c.id),
                    label: 'Undo: ${EnvModel.words(c)}',
                    onPressed: () => m.undo(c.id),
                  ),
              ],
            ),
          ),
        const SizedBox(height: 8),
      ],
    );
  }
}
