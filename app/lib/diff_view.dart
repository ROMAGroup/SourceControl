// The lines of one changed file: numbered, not wrapped, only those near the
// screen built. Text can be selected and copied.
import 'dart:math' as math;

import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'theme.dart';

class DiffView extends StatefulWidget {
  const DiffView({
    super.key,
    required this.lines,
    required this.label,
    required this.tokens,
  });
  final List<DiffLine> lines;

  /// Which file, for someone who hears it.
  final String label;
  final Tokens tokens;

  @override
  State<DiffView> createState() => _DiffViewState();
}

class _DiffViewState extends State<DiffView> {
  final _down = ScrollController(), _across = ScrollController();
  final _focus = FocusNode();

  static TextStyle get _text => TextStyle(fontFamily: mono, fontSize: 13);

  @override
  void initState() {
    super.initState();
    _focus.addListener(() => setState(() {}));
  }

  @override
  void didUpdateWidget(DiffView old) {
    super.didUpdateWidget(old);
    // Another file starts at its top; the same one, read again, stays.
    if (old.label != widget.label) {
      for (final c in [_down, _across]) {
        if (c.hasClients) c.jumpTo(0);
      }
    }
  }

  @override
  void dispose() {
    _down.dispose();
    _across.dispose();
    _focus.dispose();
    super.dispose();
  }

  void _by(ScrollController c, double Function(ScrollPosition p) to) {
    if (!c.hasClients) return;
    final p = c.position;
    p.jumpTo(to(p).clamp(p.minScrollExtent, p.maxScrollExtent));
  }

  @override
  Widget build(BuildContext context) {
    final t = widget.tokens;
    final scale = MediaQuery.textScalerOf(context);
    final row = scale.scale(20);
    final one = _charWidth(scale);
    var most = 0, last = 0;
    for (final l in widget.lines) {
      most = math.max(most, l.text.length);
      last = math.max(last, math.max(l.before ?? 0, l.after ?? 0));
    }
    final digits = math.max(3, '$last'.length);
    final number = digits * one + 12;
    // Letters outside Latin can be twice as wide; a line wider than this is
    // cut by the edge, so be generous where any is.
    final wide = widget.lines.any((l) => l.text.runes.any((c) => c > 0x2FF));
    final needed = number * 2 + one * 2 + most * one * (wide ? 2 : 1) + 32;
    void Function() by(ScrollController c, double Function(ScrollPosition) f) =>
        () => _by(c, f);
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.arrowDown): by(
          _down,
          (p) => p.pixels + 3 * row,
        ),
        const SingleActivator(LogicalKeyboardKey.arrowUp): by(
          _down,
          (p) => p.pixels - 3 * row,
        ),
        const SingleActivator(LogicalKeyboardKey.pageDown): by(
          _down,
          (p) => p.pixels + p.viewportDimension - row,
        ),
        const SingleActivator(LogicalKeyboardKey.pageUp): by(
          _down,
          (p) => p.pixels - p.viewportDimension + row,
        ),
        const SingleActivator(LogicalKeyboardKey.home): by(_down, (p) => 0),
        const SingleActivator(LogicalKeyboardKey.end): by(
          _down,
          (p) => p.maxScrollExtent,
        ),
        const SingleActivator(LogicalKeyboardKey.arrowRight): by(
          _across,
          (p) => p.pixels + 8 * one,
        ),
        const SingleActivator(LogicalKeyboardKey.arrowLeft): by(
          _across,
          (p) => p.pixels - 8 * one,
        ),
      },
      child: Semantics(
        identifier: 'diff',
        label: widget.label,
        container: true,
        explicitChildNodes: true,
        child: DecoratedBox(
          position: DecorationPosition.foreground,
          decoration: BoxDecoration(
            border: Border.all(
              color: _focus.hasFocus ? t.focus : const Color(0x00000000),
              width: 2,
            ),
          ),
          child: SelectableRegion(
            focusNode: _focus,
            selectionControls: emptyTextSelectionControls,
            child: LayoutBuilder(
              builder: (context, box) => RawScrollbar(
                controller: _down,
                thumbVisibility: true,
                thumbColor: t.muted.withValues(alpha: 0.5),
                notificationPredicate: (n) => n.metrics.axis == Axis.vertical,
                child: RawScrollbar(
                  controller: _across,
                  thumbVisibility: true,
                  thumbColor: t.muted.withValues(alpha: 0.5),
                  child: ScrollConfiguration(
                    behavior: ScrollConfiguration.of(context)
                        .copyWith(scrollbars: false),
                    child: SingleChildScrollView(
                      controller: _across,
                      scrollDirection: Axis.horizontal,
                      child: SizedBox(
                        width: math.max(needed, box.maxWidth),
                        child: ListView.builder(
                          controller: _down,
                          padding: const EdgeInsets.only(bottom: 12),
                          itemExtent: row,
                          itemCount: widget.lines.length,
                          itemBuilder: (context, i) =>
                              _row(widget.lines[i], number),
                        ),
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }

  double _charWidth(TextScaler scale) {
    final p = TextPainter(
      text: TextSpan(text: '0' * 20, style: _text),
      textDirection: TextDirection.ltr,
      textScaler: scale,
    )..layout();
    final w = p.width / 20;
    p.dispose();
    return w;
  }

  Widget _row(DiffLine l, double number) {
    final t = widget.tokens;
    final tint = switch (l.kind) {
      LineKind.added => t.good,
      LineKind.removed => t.error,
      _ => null,
    };
    final quiet = _text.copyWith(color: t.muted);
    Widget n(int? v) => SizedBox(
      width: number,
      child: Padding(
        padding: const EdgeInsets.only(right: 12),
        child: Text(
          v == null ? '' : '$v',
          textAlign: TextAlign.right,
          maxLines: 1,
          softWrap: false,
          style: quiet,
        ),
      ),
    );
    if (l.kind == LineKind.gap) {
      return Semantics(
        label: l.spoken,
        excludeSemantics: true,
        child: ColoredBox(
          color: t.ground,
          child: SelectionContainer.disabled(
            child: Padding(
              padding: const EdgeInsets.only(left: 8),
              child: Text('⋯', style: quiet),
            ),
          ),
        ),
      );
    }
    final part = l.changed;
    return Semantics(
      label: l.spoken,
      excludeSemantics: true,
      child: ColoredBox(
        color: tint?.withValues(alpha: 0.10) ?? const Color(0x00000000),
        child: Row(
          children: [
            SelectionContainer.disabled(
              child: Row(
                children: [
                  n(l.before),
                  n(l.after),
                  Text(
                    '${l.mark} ',
                    style: _text.copyWith(
                      color: tint ?? t.muted,
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ],
              ),
            ),
            Expanded(
              child: _CopiedLine(
                child: Text.rich(
                  TextSpan(
                    children: part == null
                        ? [TextSpan(text: l.text)]
                        : [
                            TextSpan(text: l.text.substring(0, part.$1)),
                            TextSpan(
                              text: l.text.substring(part.$1, part.$2),
                              style: TextStyle(
                                backgroundColor: tint!.withValues(alpha: 0.25),
                              ),
                            ),
                            TextSpan(text: l.text.substring(part.$2)),
                          ],
                  ),
                  maxLines: 1,
                  softWrap: false,
                  style: _text.copyWith(color: t.ink),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

/// Ends what is copied from it with a line end: Flutter joins the texts of a
/// selection with nothing between them, and code copied that way is one line.
class _CopiedLine extends StatefulWidget {
  const _CopiedLine({required this.child});
  final Widget child;

  @override
  State<_CopiedLine> createState() => _CopiedLineState();
}

class _CopiedLineState extends State<_CopiedLine> {
  final _delegate = _LineDelegate();

  @override
  void dispose() {
    _delegate.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) =>
      SelectionContainer(delegate: _delegate, child: widget.child);
}

class _LineDelegate extends StaticSelectionContainerDelegate {
  @override
  SelectedContent? getSelectedContent() {
    final got = super.getSelectedContent();
    return got == null
        ? null
        : SelectedContent(plainText: '${got.plainText}\n');
  }
}
