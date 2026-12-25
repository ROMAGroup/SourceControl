// What a branch brings and what merging it would do: the same on Branches
// and for whatever else brings one.
import 'package:flutter/widgets.dart';

import 'branches_model.dart';
import 'file_view.dart';
import 'model.dart';
import 'parts.dart';
import 'sc_source.dart';
import 'theme.dart';

/// What merging it would do, in words, and the button that does it.
class MergeLine extends StatelessWidget {
  const MergeLine({
    super.key,
    required this.model,
    required this.tokens,
    this.also,
  });
  final BranchWork model;
  final Tokens tokens;

  /// Another button, before Merge: that one comes and goes, and must not come
  /// where this one was.
  final Widget? also;

  @override
  Widget build(BuildContext context) => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      Wrap(
        spacing: 4,
        runSpacing: 4,
        children: [
          ?also,
          if (model.canMerge)
            Btn(
              'Merge into ${model.current}',
              id: 'merge',
              main: true,
              onPressed: model.held ? null : model.merge,
            ),
        ],
      ),
      const SizedBox(height: 4),
      Padding(
        padding: const EdgeInsets.only(left: 2),
        child: Text(
          model.mergeWords,
          style: TextStyle(
            color: switch (model.forecast?.outcome) {
              'would-conflict' || 'needs-vault' || 'same-name' => tokens.review,
              _ => tokens.muted,
            },
          ),
        ),
      ),
    ],
  );
}

/// The files it changed, as slivers for the scrolling part of a box.
List<Widget> workFiles(BuildContext context, BranchWork m, Tokens t) {
  final files = m.files ?? const <Change>[];
  if (files.isEmpty) return const [];
  final word = widest(context, {for (final c in files) c.change});
  return [
    SliverToBoxAdapter(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 6, 16, 4),
        child: Text(
          countOf(files.length, 'changed file', 'changed files'),
          style: const TextStyle(fontWeight: FontWeight.w600),
        ),
      ),
    ),
    SliverList.builder(
      itemCount: files.length,
      itemBuilder: (context, i) => FileRow(
        id: ChangesModel.fileId(files[i].path),
        change: files[i],
        word: word,
        tokens: t,
        onPressed: () => m.showFile(files[i].path),
      ),
    ),
  ];
}

/// One file of it, open.
class WorkFile extends StatelessWidget {
  const WorkFile({
    super.key,
    required this.model,
    required this.tokens,
    required this.back,
  });
  final BranchWork model;
  final Tokens tokens;
  final Widget back;

  @override
  Widget build(BuildContext context) => FileBox(
    tokens: tokens,
    path: model.openFile!,
    change: model.shownChange,
    lines: model.lines,
    without: model.without,
    back: back,
  );
}
