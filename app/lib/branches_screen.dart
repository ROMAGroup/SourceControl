// The Branches screen: every branch, what each brings, and going to or
// merging one.
import 'package:flutter/widgets.dart';

import 'branches_model.dart';
import 'diff.dart';
import 'fields.dart';
import 'file_view.dart';
import 'frame.dart';
import 'parts.dart';
import 'sc_source.dart';
import 'theme.dart';
import 'work_view.dart';

class BranchesScreen extends StatelessWidget {
  const BranchesScreen({super.key, required this.model});
  final BranchesModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return Panes(
      lists: _List(model: model, tokens: t),
      isOpen: model.isOpen,
      what: '${model.selected} ${model.openFile}',
      open: ({required wide, required back}) =>
          _Open(model: model, tokens: t, wide: wide, back: back),
    );
  }
}

class _List extends StatelessWidget {
  const _List({required this.model, required this.tokens});
  final BranchesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final t = tokens;
    return Box(
      tokens: t,
      title: 'Branches',
      about: m.current == null ? null : '${m.others.length + 1}',
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
          child: FieldAndButton(
            field: Field(
              id: 'new-branch',
              label: BranchesModel.nameLabel,
              showLabel: false,
              text: m.name,
              onChanged: m.typeName,
              onSubmit: m.create,
            ),
            button: Btn(
              'Create',
              id: 'create-branch',
              onPressed: m.canCreate ? m.create : null,
            ),
          ),
        ),
        if (m.current case final c?)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 7, 16, 7),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                PathText(
                  c,
                  style: TextStyle(
                    fontFamily: mono,
                    fontSize: 13,
                    fontWeight: FontWeight.w700,
                  ),
                ),
                Text(
                  'you are here',
                  style: TextStyle(color: t.muted, fontSize: 12),
                ),
              ],
            ),
          )
        else
          Empty(readHint(m), t),
        if (m.current != null && m.others.isEmpty)
          Empty(
            'No other branch yet. Make one to try something without touching '
            '${m.current}.',
            t,
          ),
        Expanded(
          child: ListView.builder(
            itemCount: m.others.length,
            itemBuilder: (context, i) => _row(m.others[i]),
          ),
        ),
      ],
    );
  }

  Widget _row(Forecast f) {
    final on = model.selected == f.branch;
    final t = tokens;
    return Semantics(
      identifier: BranchesModel.branchId(f.branch),
      button: true,
      selected: on,
      child: Pressable(
        radius: 0,
        onPressed: () => model.pressRow(
          BranchesModel.branchId(f.branch),
          () => model.select(on ? null : f.branch),
        ),
        child: Container(
          color: on ? t.focus.withValues(alpha: 0.12) : null,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
          child: Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    PathText(
                      f.branch,
                      style: TextStyle(
                        fontFamily: mono,
                        fontSize: 13,
                        fontWeight: on ? FontWeight.w700 : null,
                      ),
                    ),
                    if (f.by.isNotEmpty)
                      Text(
                        'last by ${plain(f.by)}',
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(color: t.muted, fontSize: 12),
                      ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Badge(forecastWords(f), switch (f.outcome) {
                'up-to-date' => t.muted,
                'would-conflict' || 'needs-vault' || 'same-name' => t.review,
                _ => t.good,
              }),
            ],
          ),
        ),
      ),
    );
  }
}

class _Open extends StatelessWidget {
  const _Open({
    required this.model,
    required this.tokens,
    required this.wide,
    required this.back,
  });
  final BranchesModel model;
  final Tokens tokens;
  final bool wide;
  final FocusNode back;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final t = tokens;
    Widget button(String text) =>
        Btn(text, id: 'back', focus: back, onPressed: m.back);
    if (!m.isOpen) {
      return Box(
        tokens: t,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 14),
            child: Empty(
              'Choose a branch to see what it brings, go to it, or merge it.',
              t,
            ),
          ),
        ],
      );
    }
    if (m.openFile != null) {
      return WorkFile(
        model: m,
        tokens: t,
        back: button(wide ? 'Back to the branch' : 'Back'),
      );
    }
    return Box(
      tokens: t,
      children: [
        OpenTitle(plain(m.selected!), back: button(wide ? 'Close' : 'Back')),
        Expanded(
          child: CustomScrollView(
            slivers: [
              SliverToBoxAdapter(
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(14, 0, 16, 10),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      MergeLine(
                        model: m,
                        tokens: t,
                        also: Btn(
                          'Switch to it',
                          id: 'switch',
                          onPressed: m.canLeave ? m.go : null,
                        ),
                      ),
                    ],
                  ),
                ),
              ),
              ...workFiles(context, m, t),
              const SliverToBoxAdapter(child: SizedBox(height: 10)),
            ],
          ),
        ),
      ],
    );
  }
}
