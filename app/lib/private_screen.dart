// The Private files screen: this person's key and vault, their backups, and
// who can read this repository's private files.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'fields.dart';
import 'panels.dart';
import 'parts.dart';
import 'private_model.dart';
import 'private_source.dart';
import 'theme.dart';

class PrivateScreen extends StatelessWidget {
  const PrivateScreen({super.key, required this.model});
  final PrivateModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final s = model.status;
      if (s == null) return Empty(readHint(model), t);
      return TwoPanes(
        first: [
          _vault(s, t),
          if (model.showsLost) ...[TwoPanes.gap, _again(t)],
          if (model.showsRecovery) ...[TwoPanes.gap, _backups(s, t)],
        ],
        second: [
          _people(s, t),
          if (model.showsPeople) ...[TwoPanes.gap, _letIn(t)],
          if (s.changes.isNotEmpty) ...[TwoPanes.gap, _changes(s, t)],
        ],
      );
    },
  );

  static const _pad = EdgeInsets.fromLTRB(16, 2, 16, 10);

  Widget _words(String text, {Color? color}) => Padding(
    padding: _pad,
    child: Text(text, style: TextStyle(color: color)),
  );

  /// Boxes, only for a person.
  Widget _boxes(List<String> boxes) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 0, 16, 2),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (model.mayAct)
          for (final b in boxes)
            Padding(
              padding: const EdgeInsets.only(bottom: 8),
              child: Field(
                id: b,
                label: PrivateModel.labels[b]!,
                text: model.typed(b),
                code: true,
                onChanged: (v) => model.type(b, v),
                formatters: [_NoSecret(() => model.refuseSecret(b))],
              ),
            ),
      ],
    ),
  );

  Widget _buttons(List<Widget> buttons) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
    child: Wrap(spacing: 4, runSpacing: 4, children: buttons),
  );

  /// A button of a person's step, off for an agent and while something runs.
  Widget _press(
    String text,
    String id,
    VoidCallback act, {
    bool when = true,
    bool main = false,
    String? label,
  }) => Btn(
    text,
    id: id,
    label: label,
    main: main,
    onPressed: model.mayAct && !model.held && when ? act : null,
  );

  bool _has(String box) => model.typed(box).trim().isNotEmpty;

  /// The question that a press on [at] led to, right under it.
  Widget _question(String at, Tokens t) {
    final a = model.asking;
    if (a == null || a.at != at) return const SizedBox.shrink();
    return Padding(
      padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
      child: Container(
        padding: const EdgeInsets.fromLTRB(12, 0, 0, 0),
        decoration: BoxDecoration(
          border: Border(left: BorderSide(color: t.review, width: 3)),
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Semantics(
              liveRegion: true,
              container: true,
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  for (final w in a.words)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Text(w),
                    ),
                  if (a.key case final k?)
                    Padding(
                      padding: const EdgeInsets.only(bottom: 8),
                      child: Text(
                        inGroups(k),
                        style: TextStyle(fontFamily: mono, fontSize: 13),
                      ),
                    ),
                ],
              ),
            ),
            for (final r in [...a.along, ...a.kept]) _alongRow(r, a, t),
            Wrap(
              spacing: 4,
              runSpacing: 4,
              children: [
                // The harmless answer has the keyboard.
                Focused(
                  builder: (focus) => Btn(
                    'Leave it',
                    id: 'no',
                    focus: focus,
                    onPressed: model.held ? null : model.no,
                  ),
                ),
                _press(a.yes, 'yes', model.yes),
              ],
            ),
          ],
        ),
      ),
    );
  }

  Widget _alongRow(Reader r, Asking a, Tokens t) {
    final stays = a.kept.contains(r);
    return Padding(
      padding: const EdgeInsets.only(bottom: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            stays
                ? '${r.name} stays, on your word'
                : '${r.name} goes too, there on the word of '
                      '${r.word.join(', ')}',
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          Text(
            inGroups(r.key),
            style: TextStyle(fontFamily: mono, fontSize: 12, color: t.muted),
          ),
          Align(
            alignment: Alignment.centerLeft,
            child: Semantics(
              identifier: PrivateModel.keepId(r.name),
              label: 'Keep ${r.name}',
              checked: stays,
              enabled: model.mayAct && !model.held,
              excludeSemantics: true,
              onTap: () => model.toggleKeep(r.name),
              child: Pressable(
                onPressed: model.mayAct && !model.held
                    ? () => model.toggleKeep(r.name)
                    : null,
                child: Container(
                  margin: const EdgeInsets.only(top: 4),
                  padding: const EdgeInsets.symmetric(
                    horizontal: 10,
                    vertical: 4,
                  ),
                  decoration: BoxDecoration(
                    border: Border.all(color: stays ? t.focus : t.edge),
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: Text(
                    '${stays ? '✓ ' : ''}Keep ${r.name}',
                    style: TextStyle(
                      fontWeight: stays ? FontWeight.w600 : null,
                    ),
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }

  Widget _vault(PrivateStatus s, Tokens t) {
    final m = model;
    return Panel(
      title: 'Your key',
      tokens: t,
      children: [
        if (!m.mayAct)
          _words(
            'Keys, and who can read private files, are for a person to change. '
            'This app was started by an agent or with --agent, so that is off '
            'here.',
            color: t.review,
          ),
        if (s.unfinished)
          _words(
            'A step here was cut off. Do it once more: nothing was lost.',
            color: t.review,
          ),
        if (s.named)
          _words(
            'The environment names another vault (SC_VAULT_DIR and the like). It '
            'is used, and not changed here.',
          ),
        ...switch (s.vault) {
          VaultState.none => [
            _words(
              s.named || s.forAgent
                  ? 'There is no vault.'
                  : 'Private files are encrypted with a key that only you have. '
                        'It stays on this computer, in a vault. A second one, the '
                        'recovery key, goes into a file for you to store '
                        'somewhere else.',
            ),
            if (m.showsMake) ...[
              _boxes([PrivateModel.recoveryFile]),
              _buttons([
                _press('Make my key', 'make-vault', m.makeVault, main: true),
              ]),
              _question('make-vault', t),
            ],
          ],
          VaultState.ready => [
            if (s.key case final k?) ...[
              _words(
                'This line is for others, so that they can let you in. It is no '
                'secret.',
              ),
              Padding(
                padding: _pad,
                child: Text(
                  k,
                  style: TextStyle(fontFamily: mono, fontSize: 13),
                ),
              ),
              _buttons([
                Btn(
                  'Copy my key',
                  id: 'copy-key',
                  onPressed: () {
                    if (m.copyKey() case final k?) {
                      Clipboard.setData(ClipboardData(text: k));
                    }
                  },
                ),
              ]),
            ] else
              _words('Your vault opens.'),
          ],
          VaultState.keyGone => [
            _words('Your vault is here, but its key is gone.', color: t.error),
            _words(
              'Your recovery key opens it: look for the file you put away when '
              'you made the vault. A copy of the old key file, from a backup of '
              'this computer, works as well: put it back at ${s.keyFile}. '
              'Without one of the two nobody can open the vault, and there is no '
              'reset.',
            ),
          ],
          VaultState.vaultGone => [
            _words('Your key is here, but your vault is gone.', color: t.error),
            _words(
              'With a copy of the vault and your recovery key you get it back. '
              'Without a copy, somebody who can read the files has to let you '
              'in again, and what only you had is gone.',
            ),
          ],
          VaultState.keyOpen => [
            _words(
              'Others who use this computer can read your key, so it is not '
              'used.',
              color: t.error,
            ),
            _words(
              'Your vault and what is in it are as they were. The key is in '
              '${s.keyFile}.',
            ),
            if (m.showsOpenKey)
              _buttons([
                _press(
                  'Let only me read it',
                  'close-key',
                  m.closeKey,
                  main: true,
                ),
              ]),
          ],
          VaultState.closed => [
            _words(
              'Your vault does not open: ${s.why ?? 'no reason was given'}.',
              color: t.error,
            ),
            if (!s.named && !s.keyIsLink)
              _words(
                'If its key was changed or damaged, your recovery key opens it. '
                'So does a copy of the right key file, put back at '
                '${s.keyFile}. Without one of the two nobody can, and there is '
                'no reset.',
              ),
          ],
        },
        if (m.showsLost) ...[
          _boxes([PrivateModel.recoverFile, PrivateModel.recoverFrom]),
          _buttons([
            _press(
              'Open my vault',
              'recover',
              m.recover,
              main: true,
              when: _has(PrivateModel.recoverFile),
            ),
          ]),
          _question('recover', t),
        ],
      ],
    );
  }

  /// Apart, and never the main thing to do: it helps only when all is lost.
  Widget _again(Tokens t) => Panel(
    title: 'If both keys are lost for good',
    tokens: t,
    children: [
      _words(
        'You can start again with a new key. Look for the recovery key first, '
        'and in backups of this computer: files that only you could open stay '
        'locked without it.',
        color: t.muted,
      ),
      _boxes([PrivateModel.recoveryFile]),
      _buttons([
        _press('Start again', 'start-again', () => model.makeVault(anew: true)),
      ]),
      _question('start-again', t),
    ],
  );

  Widget _backups(PrivateStatus s, Tokens t) {
    final m = model, has = s.recovery ?? false;
    return Panel(
      title: 'If this computer is lost',
      tokens: t,
      children: [
        if (has)
          _words(
            'To get back in you need two things: the recovery key, and a copy of '
            'your vault. Keep them in different places. The copy is encrypted: '
            'who has only that reads nothing.',
          )
        else
          _words(
            'You have no recovery key. ${PrivateModel.noRecovery}',
            color: t.error,
          ),
        if (has) ...[
          _boxes([PrivateModel.backupFolder]),
          _buttons([
            _press(
              'Copy my vault',
              'back-up',
              m.backup,
              when: _has(PrivateModel.backupFolder),
            ),
          ]),
          _boxes([PrivateModel.checkFile]),
          _buttons([
            _press(
              'Try it',
              'check-recovery',
              m.checkRecovery,
              label: 'Try the recovery key',
              when: _has(PrivateModel.checkFile),
            ),
          ]),
        ],
        _boxes([PrivateModel.recoveryFile]),
        _buttons([
          _press(
            has ? 'Make another recovery key' : 'Make a recovery key',
            'new-recovery',
            m.newRecovery,
            main: !has,
            when: _has(PrivateModel.recoveryFile),
          ),
        ]),
        _question('new-recovery', t),
      ],
    );
  }

  Widget _people(PrivateStatus s, Tokens t) {
    final m = model;
    return Panel(
      title: 'Who can read the private files here',
      tokens: t,
      children: [
        if (s.missing)
          _words(
            'This commit has private files that are not in your folder, because '
            'you cannot open them yet. They count as there: nothing you do here '
            'deletes them.',
            color: t.review,
          ),
        if (!s.host)
          _words(
            'Private files are shared through a host, and this repository has '
            'none. To name one: sc remote sc://HOST/REPOSITORY',
          )
        else if (!m.isReady)
          _words('Your vault has to open first.')
        else if (s.readers.isEmpty && s.othersHaveSome) ...[
          _words(
            'Others have private files here, and you cannot read them yet. Send '
            'one of them your key and ask them to let you in.',
          ),
          if (m.host?.someoneWaits ?? false)
            _words(
              'Somebody lets you in already, with a key that you did not accept '
              'yet. Ask them for their key and accept it below.',
              color: t.review,
            ),
        ] else if (s.readers.isEmpty)
          _words(
            'Nobody yet. Whoever pushes the first private file, or lets '
            'somebody in, is the first.',
          ),
        for (final r in s.readers) ...[
          _reader(r, t),
          if (!r.me) _question(PrivateModel.removeId(r.name), t),
        ],
        for (final (name, by) in s.doubts)
          _words(
            'Not sure about $name: $by made a list for $name that you cannot '
            'read. $name can settle it with sc private accept and your key.',
            color: t.review,
          ),
        if (m.showsPeople)
          _buttons([_press('Ask the host', 'ask-host', m.askHost)]),
        if (m.canBegin) ...[
          _buttons([_press('Start my own list', 'begin-list', m.beginList)]),
          _question('begin-list', t),
        ],
      ],
    );
  }

  Widget _reader(Reader r, Tokens t) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 4, 12, 8),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Semantics(
            identifier: PrivateModel.readerId(r.name),
            container: true,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Text(
                  r.me ? '${r.name} (you)' : r.name,
                  style: const TextStyle(fontWeight: FontWeight.w600),
                ),
                Text(
                  inGroups(r.key),
                  style: TextStyle(
                    fontFamily: mono,
                    fontSize: 12,
                    color: t.muted,
                  ),
                ),
                if (r.word.isNotEmpty)
                  Text(
                    r.word.every((w) => w == r.name)
                        ? 'First on the list'
                        : 'Let in by ${r.word.join(', ')}',
                    style: TextStyle(fontSize: 12, color: t.muted),
                  ),
              ],
            ),
          ),
        ),
        if (!r.me) ...[
          const SizedBox(width: 8),
          _press(
            'Take out',
            PrivateModel.removeId(r.name),
            () => model.remove(r),
            label: 'Take ${r.name} out',
          ),
        ],
      ],
    ),
  );

  Widget _letIn(Tokens t) => Panel(
    title: 'Let somebody in',
    tokens: t,
    children: [
      if (!model.canBegin) ...[
        _words(
          'They make a key on their computer and tell you its line. Then they '
          'can read all private files of this repository, old ones too.',
        ),
        _boxes([PrivateModel.shareName, PrivateModel.shareKey]),
        _buttons([
          _press(
            'Let them in',
            'let-in',
            model.share,
            main: true,
            when: model.canShare,
          ),
        ]),
        _question('let-in', t),
      ],
      _words('Did somebody let you in? Accept their key, and the files come.'),
      _boxes([PrivateModel.acceptName, PrivateModel.acceptKey]),
      _buttons([
        _press('Accept', 'accept', model.accept, when: model.canAccept),
      ]),
      _question('accept', t),
    ],
  );

  Widget _changes(PrivateStatus s, Tokens t) => Panel(
    title: 'Last changes',
    tokens: t,
    children: [
      for (final (time, what) in s.changes)
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 2, 16, 6),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(what),
              Text(when(time), style: TextStyle(color: t.muted, fontSize: 12)),
            ],
          ),
        ),
    ],
  );
}

/// Lets no secret key into a box: not for one frame, nor into what the box can
/// take back with Ctrl+Z.
class _NoSecret extends TextInputFormatter {
  _NoSecret(this.refused);
  final VoidCallback refused;

  @override
  TextEditingValue formatEditUpdate(
    TextEditingValue old,
    TextEditingValue next,
  ) {
    if (!holdsSecret(next.text)) return next;
    // Not while the box is being changed.
    WidgetsBinding.instance.addPostFrameCallback((_) => refused());
    WidgetsBinding.instance.scheduleFrame();
    return TextEditingValue.empty;
  }
}
