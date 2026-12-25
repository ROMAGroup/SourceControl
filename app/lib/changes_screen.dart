// The "Changes" screen: what changed here, what was committed, and the
// lines of whichever is chosen. Every control carries a Semantics identifier
// that matches its id in ChangesModel.dumpState().
import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'fields.dart';
import 'file_view.dart';
import 'frame.dart';
import 'model.dart';
import 'parts.dart';
import 'sc_source.dart';
import 'theme.dart';

class ChangesScreen extends StatelessWidget {
  const ChangesScreen({super.key, required this.model});
  final ChangesModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return Panes(
      lists: Stacked(
        first: _Changes(model: model, tokens: t),
        second: _History(model: model, tokens: t),
      ),
      isOpen: model.isOpen,
      what: '${model.openCommit} ${model.shownPath}',
      open: ({required wide, required back}) =>
          _Open(model: model, tokens: t, wide: wide, back: back),
    );
  }
}

/// What a merge in progress waits for, and the way out of it.
class MergeBar extends StatelessWidget {
  const MergeBar({super.key, required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final n = m.waiting;
    final busy = m.held;
    // The words stay while it asks, and the harmless answer stands where the
    // question was pressed: a second click or a held key leaves nothing.
    return Bar(
      'Merging ${plain(m.status!.merging!)} into ${plain(m.status!.branch)}. '
      '${n == 0
          ? 'Every conflict is settled: commit to finish.'
          : n == 1
          ? '1 file needs a decision: open it below.'
          : '$n files need a decision: open each below.'}',
      spoken: m.confirmingAbort
          ? 'Leave the merge? What was edited since it started goes back too.'
          : null,
      id: 'merge',
      tint: tokens.review,
      actions: m.confirmingAbort
          ? [
              Btn(
                'Keep merging',
                id: 'keep-merging',
                onPressed: busy ? null : m.keepMerging,
              ),
              Btn(
                ChangesModel.abortYes,
                id: 'abort-merge-yes',
                onPressed: busy ? null : m.abortMergeYes,
              ),
            ]
          : [
              Btn(
                'Leave the merge',
                id: 'abort-merge',
                onPressed: busy ? null : m.abortMerge,
              ),
            ],
    );
  }
}

class _Changes extends StatelessWidget {
  const _Changes({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final t = tokens;
    final all = m.changes;
    final shown = m.listed;
    final word = widest(context, {
      for (final c in shown) m.isConflict(c.path) ? 'conflict' : c.change,
    });
    return Box(
      tokens: t,
      fill: false,
      title: 'Changes',
      about: m.status == null || all.isEmpty
          ? null
          : shown.length == all.length
          ? '${all.length}'
          : '${shown.length} of ${all.length}',
      children: [
        if (m.status == null)
          Empty(readHint(m), t)
        else if (!m.canSay)
          Empty('No changes. Edit a file and it shows up here.', t)
        else ...[
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
            child: FieldAndButton(
              field: Field(
                id: 'message',
                label: ChangesModel.messageLabel,
                showLabel: false,
                lines: 5,
                text: m.message,
                onChanged: m.typeMessage,
                onSubmit: m.commit,
              ),
              button: Btn(
                'Commit all',
                id: 'commit',
                main: true,
                onPressed: m.canCommit ? m.commit : null,
              ),
            ),
          ),
          if (m.canSkipPrivate)
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
              child: Align(
                alignment: Alignment.centerRight,
                child: Btn(
                  'Commit without the private files',
                  id: 'commit-public',
                  onPressed: m.canCommit
                      ? () => m.commit(skipPrivate: true)
                      : null,
                ),
              ),
            ),
          if (m.canFilter)
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
              child: Field(
                id: 'filter',
                label: ChangesModel.filterLabel,
                showLabel: false,
                text: m.filter,
                onChanged: m.setFilter,
              ),
            ),
          if (shown.isEmpty && all.isNotEmpty)
            Empty('No change matches the filter.', t),
        ],
        Flexible(
          child: CustomScrollView(
            shrinkWrap: true,
            slivers: [
              // Every row is as tall as the prototype, so a jump to the end
              // of a long list does not lay out what it skips.
              SliverPrototypeExtentList.builder(
                // Measured, never shown, so it must not take the keyboard.
                prototypeItem: ExcludeFocus(
                  child: _row(
                    const Change(path: 'a', change: 'added', visibility: 'a'),
                    word,
                  ),
                ),
                itemCount: shown.length,
                itemBuilder: (context, i) => _row(shown[i], word),
              ),
              if (shown.isNotEmpty)
                const SliverToBoxAdapter(child: SizedBox(height: 6)),
            ],
          ),
        ),
      ],
    );
  }

  Widget _row(Change c, double word) {
    final on = model.selected == c.path;
    return FileRow(
      id: ChangesModel.changeId(c.path),
      change: c,
      word: word,
      tokens: tokens,
      on: on,
      clash: model.isConflict(c.path),
      onPressed: () => model.pressRow(
        ChangesModel.changeId(c.path),
        () => model.select(on ? null : c.path),
      ),
    );
  }
}

String byWords(Commit c) => c.who.isEmpty ? 'unknown' : plain(c.who);

class _History extends StatelessWidget {
  const _History({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final now = m.now();
    return Box(
      tokens: tokens,
      title: 'History',
      action: m.undoes == null
          ? null
          : Btn(m.undoWords, id: 'undo', onPressed: m.held ? null : m.undo),
      children: [
        if (m.status != null && m.commits.isEmpty)
          Empty('Nothing committed yet.', tokens),
        Expanded(
          child: ListView.builder(
            itemCount: m.commits.length + (m.olderCommits ? 1 : 0),
            itemBuilder: (context, i) => i == m.commits.length
                ? Padding(
                    padding: const EdgeInsets.fromLTRB(12, 6, 12, 12),
                    child: Align(
                      alignment: Alignment.centerLeft,
                      child: Btn(
                        'Show older',
                        id: 'older',
                        onPressed: m.canShowOlder ? m.showOlder : null,
                      ),
                    ),
                  )
                : _row(m.commits[i], now),
          ),
        ),
      ],
    );
  }

  Widget _row(Commit c, DateTime now) {
    final on = model.openCommit == c.id;
    return Semantics(
      identifier: ChangesModel.commitId(c.id),
      button: true,
      selected: on,
      child: Pressable(
        radius: 0,
        onPressed: () => model.pressRow(
          ChangesModel.commitId(c.id),
          () => on ? model.select(null) : model.showCommit(c.id),
        ),
        child: Container(
          color: on ? tokens.focus.withValues(alpha: 0.12) : null,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                plain(c.message.split('\n').first),
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(fontWeight: on ? FontWeight.w700 : null),
              ),
              const SizedBox(height: 1),
              Text(
                '${byWords(c)} · ${ago(c.time, now)}',
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(color: tokens.muted, fontSize: 12),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

/// The right side: the open file's lines, the open commit, or, with neither,
/// what the changes come to.
class _Open extends StatelessWidget {
  const _Open({
    required this.model,
    required this.tokens,
    required this.wide,
    required this.back,
  });
  final ChangesModel model;
  final Tokens tokens;
  final FocusNode back;

  /// The lists are beside it, so there is nothing to go back to.
  final bool wide;

  @override
  Widget build(BuildContext context) => switch (model) {
    ChangesModel(shownPath: final _?) => _file(),
    ChangesModel(openCommit: final _?) => _commit(context),
    _ => _sum(),
  };

  static const _pad = EdgeInsets.fromLTRB(16, 0, 16, 12);

  /// Back sits in the same place for everything that is open.
  Widget _back(String text) =>
      Btn(text, id: 'back', focus: back, onPressed: model.back);

  Widget _sum() {
    final m = model;
    final all = m.changes;
    final t = tokens;
    if (all.isEmpty) {
      return Box(
        tokens: t,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 14),
            child: Empty(
              m.status == null
                  ? 'What you choose on the left opens here.'
                  : m.commits.isEmpty
                  ? 'Add files to this folder, then commit them.'
                  : 'Everything is committed. Choose a commit to see what it '
                        'changed.',
              t,
            ),
          ),
        ],
      );
    }
    final kinds = <String, int>{};
    for (final c in all) {
      kinds[c.change] = (kinds[c.change] ?? 0) + 1;
    }
    return Box(
      tokens: t,
      title: countOf(all.length, 'changed file', 'changed files'),
      about: [for (final e in kinds.entries) '${e.value} ${e.key}'].join(', '),
      children: [
        Padding(
          padding: _pad,
          child: VisibilityStrip(counts: m.byVisibility, tokens: t),
        ),
        Empty(
          'Choose a file to see its lines, or a commit to see what it '
          'changed.',
          t,
        ),
      ],
    );
  }

  Widget _file() {
    final m = model;
    final clash = m.shownConflict;
    return FileBox(
      tokens: tokens,
      path: m.shownPath!,
      change: m.shownChange,
      lines: m.lines,
      without: m.without,
      about: switch (m.openCommit) {
        final id? => 'in ${ChangesModel.short(id)}',
        null => null,
      },
      back: _back(
        !wide
            ? 'Back'
            : m.openFile == null
            ? 'Close'
            : 'Back to the commit',
      ),
      waits: m.isConflict(m.shownPath!),
      clash: clash == null
          ? null
          : _Clash(model: m, conflict: clash, tokens: tokens),
    );
  }

  Widget _commit(BuildContext context) {
    final m = model;
    final t = tokens;
    final d = m.detail;
    if (d == null) {
      return Box(
        tokens: t,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 14),
            child: Empty('Reading…', t),
          ),
        ],
      );
    }
    final c = d.commit;
    final said = c.message.trim().split('\n');
    final rest = said.skip(1).join('\n').trim();
    final word = widest(context, {for (final c in d.changes) c.change});
    return Box(
      tokens: t,
      children: [
        OpenTitle(plain(said.first), back: _back(wide ? 'Close' : 'Back')),
        Expanded(
          child: CustomScrollView(
            slivers: [
              SliverToBoxAdapter(
                child: Padding(
                  padding: _pad,
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      if (rest.isNotEmpty) ...[
                        for (final l in rest.split('\n')) Text(plain(l)),
                        const SizedBox(height: 10),
                      ],
                      Text(
                        '${byWords(c)} · ${when(c.time)} · '
                        '${ChangesModel.short(c.id)}',
                        style: TextStyle(color: t.muted),
                      ),
                      const SizedBox(height: 14),
                      Text(
                        countOf(
                          d.changes.length,
                          'changed file',
                          'changed files',
                        ),
                        style: const TextStyle(fontWeight: FontWeight.w600),
                      ),
                    ],
                  ),
                ),
              ),
              SliverList.builder(
                itemCount: d.changes.length,
                itemBuilder: (context, i) => FileRow(
                  id: ChangesModel.fileId(d.changes[i].path),
                  change: d.changes[i],
                  word: word,
                  tokens: t,
                  onPressed: () => m.showFile(d.changes[i].path),
                ),
              ),
              const SliverToBoxAdapter(child: SizedBox(height: 10)),
            ],
          ),
        ),
      ],
    );
  }
}

/// Both sides of each place that clashes, and the choices.
class _Clash extends StatelessWidget {
  const _Clash({
    required this.model,
    required this.conflict,
    required this.tokens,
  });
  final ChangesModel model;
  final Conflict conflict;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final ours = m.status!.branch, theirs = m.status!.merging!;
    final c = conflict;
    final n = c.regions.length;
    final asks = m.confirmingTake != null;
    return Padding(
      padding: _Open._pad,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            c.byHand
                ? 'Settled in the file itself: committing takes it as it is.'
                : switch (c.kind) {
                    'text' when n == 1 =>
                      'Both sides changed the same lines. Choose one, or edit '
                          'the file and take out the marks.',
                    'text' =>
                      'Both sides changed the same lines in $n places. A '
                          'choice here is for all of them; to mix, edit the '
                          'file and take out the marks.',
                    'delete-vs-change' => switch (c.deletedBy) {
                      'ours' =>
                        '${plain(ours)} deleted this file, and '
                            '${plain(theirs)} still has it.',
                      'theirs' =>
                        '${plain(theirs)} deleted this file, and '
                            '${plain(ours)} still has it.',
                      _ =>
                        'One side deleted this file and the other still has '
                            'it.',
                    },
                    'both-moved' =>
                      'Both sides moved this file, each to another place.',
                    _ =>
                      'Both sides changed this file, and it is not text: one '
                          'of them has to go.',
                  },
          ),
          if (!c.byHand && c.kind != 'text' && c.kind != 'binary')
            Text(plain(c.hint), style: TextStyle(color: tokens.muted)),
          const SizedBox(height: 8),
          Wrap(
            spacing: 4,
            runSpacing: 4,
            children: [
              for (final (take, words) in m.takes(c))
                Btn(
                  plain(words),
                  id: 'take-$take',
                  onPressed: m.canTake(c) ? () => m.resolve(take) : null,
                ),
            ],
          ),
          if (asks) ...[
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Semantics(
                  identifier: 'take-asks',
                  liveRegion: true,
                  child: const Text(ChangesModel.takeAsks),
                ),
                // The button that was pressed can't be any more: the focus
                // goes to the harmless answer.
                Focused(
                  builder: (focus) => Btn(
                    'Keep the edits',
                    id: 'take-no',
                    focus: focus,
                    onPressed: m.held ? null : m.takeNo,
                  ),
                ),
                Btn(
                  'Yes, replace them',
                  id: 'take-yes',
                  onPressed: m.held ? null : m.takeYes,
                ),
              ],
            ),
          ],
          if (n > 0 || c.oursBy.isNotEmpty || c.theirsBy.isNotEmpty) ...[
            const SizedBox(height: 10),
            _side(ours, c.oursBy, (r) => r.ours),
            const SizedBox(height: 10),
            _side(theirs, c.theirsBy, (r) => r.theirs),
          ],
        ],
      ),
    );
  }

  Widget _side(String name, List<String> by, String Function(Region) of) {
    final t = tokens;
    return Container(
      decoration: BoxDecoration(
        border: Border.all(color: t.line),
        borderRadius: BorderRadius.circular(6),
      ),
      padding: const EdgeInsets.all(10),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Text(
            plain(name),
            style: const TextStyle(fontWeight: FontWeight.w600),
          ),
          for (final b in by.take(3))
            Text(
              plain(b),
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(color: t.muted, fontSize: 12),
            ),
          for (final r in conflict.regions) ...[
            const SizedBox(height: 6),
            Text(
              of(r).isEmpty
                  ? '(nothing)'
                  : of(r).trimRight().split('\n').map(shownLine).join('\n'),
              maxLines: 12,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontFamily: of(r).isEmpty ? null : mono,
                fontSize: 13,
                color: of(r).isEmpty ? t.muted : null,
              ),
            ),
          ],
        ],
      ),
    );
  }
}

/// One bar split into who may see what: public, private and not stored.
/// The same strip the HTML report has.
class VisibilityStrip extends StatelessWidget {
  const VisibilityStrip({
    super.key,
    required this.counts,
    required this.tokens,
  });
  final Map<String, int> counts;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.stretch,
    children: [
      ExcludeSemantics(
        child: ClipRRect(
          borderRadius: BorderRadius.circular(3),
          child: SizedBox(
            height: 8,
            child: Row(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                for (final MapEntry(:key, :value) in counts.entries)
                  Expanded(
                    flex: value,
                    child: Padding(
                      padding: const EdgeInsets.only(right: 1),
                      child: ColoredBox(color: tokens.classColor(key)),
                    ),
                  ),
              ],
            ),
          ),
        ),
      ),
      const SizedBox(height: 6),
      Text(
        [
          for (final MapEntry(:key, :value) in counts.entries)
            '$value ${switch (key) {
              'public' => 'public (anyone can read it once pushed)',
              'private' => 'private (stored encrypted)',
              _ => 'never stored',
            }}',
        ].join(' · '),
        style: TextStyle(color: tokens.muted),
      ),
    ],
  );
}
