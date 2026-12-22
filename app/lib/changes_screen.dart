// The "Changes" screen: branch, changed files and recent history.
// Every control, commit and the branch carries a Semantics identifier that
// matches its id in ChangesModel.dumpState().
import 'package:flutter/widgets.dart';

import 'editor.dart';
import 'model.dart';
import 'parts.dart';
import 'sc_source.dart';
import 'theme.dart';

class ChangesScreen extends StatelessWidget {
  const ChangesScreen({super.key, required this.model, this.tabs});
  final ChangesModel model;

  /// Switches between screens, when there are more.
  final Widget? tabs;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final s = model.status;
      final where = s == null
          ? 'Not loaded'
          : (s.merging != null ? '${s.branch}, merging' : s.branch);
      return ColoredBox(
        color: t.ground,
        child: DefaultTextStyle(
          style: TextStyle(
            color: t.ink,
            fontSize: 14,
            fontFeatures: const [FontFeature.tabularFigures()],
          ),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Rail(
                tokens: t,
                id: 'branch',
                where: where,
                label: 'Branch $where',
                loading: model.loading,
                onRefresh: model.refresh,
                tabs: tabs,
              ),
              if (model.error case final e?) ErrorBar(e, tokens: t),
              Expanded(
                child: TwoPanes(
                  first: _ChangesPanel(model: model, tokens: t),
                  second: _HistoryPanel(model: model, tokens: t),
                ),
              ),
            ],
          ),
        ),
      );
    },
  );
}

class _ChangesPanel extends StatelessWidget {
  const _ChangesPanel({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final changes = model.status?.changes ?? const <Change>[];
    return Panel(
      title: 'Changes',
      tokens: tokens,
      children: [
        if (model.status == null)
          Empty('Press Refresh to read this repository.', tokens)
        else if (changes.isEmpty)
          Empty('No changes. Edit a file, then press Refresh.', tokens),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
          child: Row(
            children: [
              Expanded(
                child: Field(
                  id: 'message',
                  label: 'What did you change?',
                  showLabel: false,
                  text: model.message,
                  onChanged: model.typeMessage,
                  onSubmit: model.commit,
                ),
              ),
              const SizedBox(width: 8),
              Btn(
                'Commit all',
                id: 'commit',
                main: true,
                onPressed: model.canCommit ? model.commit : null,
              ),
            ],
          ),
        ),
        for (final c in changes)
          Semantics(
            identifier: ChangesModel.changeId(c.path),
            selected: model.selected == c.path,
            button: true,
            child: Pressable(
              radius: 0,
              onPressed: () =>
                  model.select(model.selected == c.path ? null : c.path),
              child: Container(
                color: model.selected == c.path
                    ? tokens.focus.withValues(alpha: 0.10)
                    : null,
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 8,
                ),
                child: Row(
                  children: [
                    SizedBox(
                      width: 96, // "reclassified" on one line
                      child: Text(
                        c.change,
                        style: TextStyle(color: tokens.muted, fontSize: 13),
                      ),
                    ),
                    Expanded(
                      child: Text(
                        c.path,
                        overflow: TextOverflow.ellipsis,
                        // Bold too: colour alone never marks a state.
                        style: TextStyle(
                          fontFamily: mono,
                          fontSize: 13,
                          fontWeight: model.selected == c.path
                              ? FontWeight.w700
                              : null,
                        ),
                      ),
                    ),
                    Badge(c.visibility, tokens.classColor(c.visibility)),
                  ],
                ),
              ),
            ),
          ),
        const SizedBox(height: 8),
      ],
    );
  }
}

class _HistoryPanel extends StatelessWidget {
  const _HistoryPanel({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Panel(
    title: 'History',
    tokens: tokens,
    children: [
      if (model.status != null && model.commits.isEmpty)
        Empty('Nothing committed yet.', tokens),
      for (final c in model.commits)
        Semantics(
          identifier: ChangesModel.commitId(c.id),
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 6),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(c.message, maxLines: 2, overflow: TextOverflow.ellipsis),
                Text(
                  '${c.by.isEmpty ? 'unknown' : c.by} · ${ChangesModel.commitId(c.id).substring(7)}',
                  style: TextStyle(
                    color: tokens.muted,
                    fontSize: 12,
                    fontFamily: mono,
                  ),
                ),
              ],
            ),
          ),
        ),
      const SizedBox(height: 8),
    ],
  );
}
