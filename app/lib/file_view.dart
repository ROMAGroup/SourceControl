// One changed file: a row in a list, and its lines when it is open. Every
// screen that lists changed files shows them this way.
import 'dart:math' as math;

import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'diff_view.dart';
import 'model.dart';
import 'parts.dart';
import 'sc_source.dart';
import 'theme.dart';

/// How wide the column for [words] is: the longest on one line, whatever
/// the font and its size.
double widest(BuildContext context, Set<String> words) {
  final p = TextPainter(
    textDirection: TextDirection.ltr,
    textScaler: MediaQuery.textScalerOf(context),
  );
  final style = DefaultTextStyle.of(context).style
      .copyWith(fontSize: 13, fontWeight: FontWeight.w700);
  var most = 0.0;
  for (final w in words) {
    p
      ..text = TextSpan(text: w, style: style)
      ..layout();
    if (p.width > most) most = p.width;
  }
  p.dispose();
  // Large text in a tiny window: the path matters more.
  return math.min(
    most.ceilToDouble() + 12,
    MediaQuery.sizeOf(context).width * 0.3,
  );
}

/// How it changed, its path, and who may see it.
class FileRow extends StatelessWidget {
  const FileRow({
    super.key,
    required this.id,
    required this.change,
    required this.word,
    required this.tokens,
    required this.onPressed,
    this.on = false,
    this.clash = false,
  });
  final String id;
  final Change change;

  /// The width of the first column, from [widest].
  final double word;
  final Tokens tokens;
  final VoidCallback onPressed;

  /// It is the one that is open.
  final bool on;

  /// A merge waits for a decision about it.
  final bool clash;

  @override
  Widget build(BuildContext context) => Semantics(
    identifier: id,
    selected: on,
    button: true,
    child: Pressable(
      radius: 0,
      onPressed: onPressed,
      child: Container(
        color: on ? tokens.focus.withValues(alpha: 0.12) : null,
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
        child: Row(
          children: [
            SizedBox(
              width: word,
              child: Text(
                clash ? 'conflict' : change.change,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: clash ? tokens.review : tokens.muted,
                  fontWeight: clash ? FontWeight.w700 : null,
                  fontSize: 13,
                ),
              ),
            ),
            Expanded(
              child: PathText(
                change.path,
                // Bold too: colour alone never marks a state.
                style: TextStyle(
                  fontFamily: mono,
                  fontSize: 13,
                  fontWeight: on ? FontWeight.w700 : null,
                ),
              ),
            ),
            const SizedBox(width: 8),
            if (change.visibility.isNotEmpty)
              Badge(change.visibility, tokens.classColor(change.visibility)),
          ],
        ),
      ),
    ),
  );
}

/// The open file: its path, what is known about it, and its lines or why
/// there are none.
class FileBox extends StatelessWidget {
  const FileBox({
    super.key,
    required this.tokens,
    required this.path,
    required this.change,
    required this.lines,
    required this.without,
    required this.back,
    this.about,
    this.clash,
    this.waits = false,
  });
  final Tokens tokens;
  final String path;
  final Change? change;

  /// Null while they are being read.
  final List<DiffLine>? lines;

  /// Why there are none, as [Patch.without] says it.
  final String? without;

  /// The Back button.
  final Widget back;

  /// Said after how it changed: where these lines are from.
  final String? about;

  /// The choices, when both sides of a merge changed this file.
  final Widget? clash;

  /// The merge still waits for one.
  final bool waits;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final muted = TextStyle(color: t.muted);
    final c = change;
    final lines = this.lines;
    int of(LineKind k) => lines!.where((l) => l.kind == k).length;
    return Box(
      tokens: t,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 12, 10, 10),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Semantics(
                      header: true,
                      child: Text(
                        plain(path),
                        maxLines: 6,
                        overflow: TextOverflow.ellipsis,
                        style: TextStyle(
                          fontFamily: mono,
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                    ),
                    const SizedBox(height: 6),
                    Wrap(
                      spacing: 10,
                      runSpacing: 4,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      children: [
                        if (c != null) ...[
                          Text(waits ? 'conflict' : c.change, style: muted),
                          if (c.visibility.isNotEmpty)
                            Badge(c.visibility, t.classColor(c.visibility)),
                        ],
                        if (clash == null && (lines?.isNotEmpty ?? false))
                          Text(
                            '+${of(LineKind.added)} −${of(LineKind.removed)}',
                            semanticsLabel:
                                '${countOf(of(LineKind.added), 'line', 'lines')}'
                                ' added, ${of(LineKind.removed)} removed',
                            style: muted,
                          ),
                        if (about case final a?) Text(a, style: muted),
                      ],
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              back,
            ],
          ),
        ),
        if (clash case final clash?)
          Expanded(
            child: ListView(
              children: [
                clash,
                if (lines != null && lines.isNotEmpty) ...[
                  Padding(
                    padding: const EdgeInsets.fromLTRB(16, 4, 16, 6),
                    child: Text(
                      waits
                          ? 'The file as it is now, with marks around both '
                                'sides:'
                          : 'What changed in the file, as it is now:',
                      style: muted,
                    ),
                  ),
                  SizedBox(height: 320, child: _lines(lines)),
                ],
              ],
            ),
          )
        else if (lines == null)
          Empty('Reading…', t)
        else if (_why(lines) case final words?)
          Empty(words, t)
        else
          Expanded(child: _lines(lines)),
      ],
    );
  }

  Widget _lines(List<DiffLine> lines) => DecoratedBox(
    decoration: BoxDecoration(
      border: Border(top: BorderSide(color: tokens.line)),
    ),
    child: DiffView(
      lines: lines,
      label: 'Changed lines of $path',
      tokens: tokens,
    ),
  );

  String? _why(List<DiffLine> lines) => switch (without) {
    'binary' =>
      'This is not text, so there are no lines to compare. The whole file is '
          'committed.',
    'too-large' => 'This file is too large to compare here.',
    'too-long' =>
      'The changes are too long to show here. `sc diff --path` prints them.',
    'unreadable' => 'This file could not be read.',
    final other? => 'There is nothing to show: $other.',
    null when lines.isEmpty => switch (change?.change) {
      'reclassified' =>
        'Its lines are the same. Who may see it changed: it is now '
            '${change!.visibility}.',
      _ => 'Its lines are the same: an empty file, or changed back since.',
    },
    null => null,
  };
}

/// The top of what is open: its name, and Back.
class OpenTitle extends StatelessWidget {
  const OpenTitle(this.text, {super.key, required this.back});
  final String text;
  final Widget back;

  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 12, 10, 10),
    child: Row(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Expanded(
          child: Padding(
            padding: const EdgeInsets.only(top: 4),
            child: Semantics(
              header: true,
              child: Text(
                text,
                maxLines: 6,
                overflow: TextOverflow.ellipsis,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ),
        ),
        const SizedBox(width: 8),
        back,
      ],
    ),
  );
}
