// The "Changes" screen: branch, changed files and recent history.
// Every control, commit and the branch carries a Semantics identifier that
// matches its id in ChangesModel.dumpState().
import 'dart:math' as math;

import 'package:flutter/rendering.dart';
import 'package:flutter/widgets.dart';

import 'model.dart';
import 'sc_source.dart';
import 'theme.dart';

class ChangesScreen extends StatelessWidget {
  const ChangesScreen({super.key, required this.model});
  final ChangesModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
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
              _Rail(model: model, tokens: t),
              if (model.error case final e?)
                Semantics(
                  identifier: 'error',
                  label: 'Error: $e',
                  liveRegion: true,
                  excludeSemantics: true,
                  child: Container(
                    color: t.error.withValues(alpha: 0.14),
                    padding: const EdgeInsets.symmetric(
                      horizontal: 24,
                      vertical: 10,
                    ),
                    // The start says what went wrong; the label and the state
                    // dump hold all of it.
                    child: Text(
                      'Error: $e',
                      maxLines: 6,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: t.ink),
                    ),
                  ),
                ),
              Expanded(
                child: LayoutBuilder(
                  builder: (context, box) {
                    final changes = _ChangesPanel(model: model, tokens: t);
                    final history = _HistoryPanel(model: model, tokens: t);
                    return Padding(
                      padding: EdgeInsets.all(box.maxWidth < 640 ? 16 : 24),
                      child: box.maxWidth < 900
                          ? CustomScrollView(
                              slivers: [
                                changes,
                                const SliverToBoxAdapter(
                                  child: SizedBox(height: 16),
                                ),
                                history,
                              ],
                            )
                          : Row(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Expanded(
                                  flex: 3,
                                  child: CustomScrollView(slivers: [changes]),
                                ),
                                const SizedBox(width: 16),
                                Expanded(
                                  flex: 2,
                                  child: CustomScrollView(slivers: [history]),
                                ),
                              ],
                            ),
                    );
                  },
                ),
              ),
            ],
          ),
        ),
      );
    },
  );
}

class _Rail extends StatelessWidget {
  const _Rail({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final s = model.status;
    final where = s == null
        ? 'Not loaded'
        : (s.merging != null ? '${s.branch}, merging' : s.branch);
    return Container(
      color: tokens.rail,
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
      child: Row(
        children: [
          const Text(
            'SourceControl',
            style: TextStyle(
              color: Color(0xFFFFFFFF),
              fontSize: 20,
              fontWeight: FontWeight.w600,
            ),
          ),
          const SizedBox(width: 16),
          Expanded(
            child: Semantics(
              identifier: 'branch',
              label: 'Branch $where',
              excludeSemantics: true,
              child: Text(
                where,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(color: tokens.railText, fontFamily: mono),
              ),
            ),
          ),
          const SizedBox(width: 16),
          if (model.loading)
            Padding(
              padding: const EdgeInsets.only(right: 12),
              child: Text('Loading…', style: TextStyle(color: tokens.railText)),
            ),
          Semantics(
            identifier: 'refresh',
            button: true,
            enabled: !model.loading,
            child: Pressable(
              onPressed: model.loading ? null : model.refresh,
              child: Container(
                padding: const EdgeInsets.symmetric(
                  horizontal: 14,
                  vertical: 6,
                ),
                decoration: BoxDecoration(
                  border: Border.all(color: const Color(0xFF5A6B80)),
                  borderRadius: BorderRadius.circular(6),
                ),
                child: Text(
                  'Refresh',
                  style: TextStyle(
                    color: model.loading
                        ? tokens.railText.withValues(alpha: 0.5)
                        : const Color(0xFFFFFFFF),
                  ),
                ),
              ),
            ),
          ),
        ],
      ),
    );
  }
}

/// A titled box around [slivers]. A sliver itself, so a long list inside it
/// builds only the rows near the screen.
class _Panel extends StatelessWidget {
  const _Panel({
    required this.title,
    required this.tokens,
    required this.slivers,
  });
  final String title;
  final Tokens tokens;
  final List<Widget> slivers;

  @override
  Widget build(BuildContext context) => _Frame(
    fill: tokens.panel,
    line: tokens.line,
    child: SliverPadding(
      padding: const EdgeInsets.fromLTRB(1, 1, 1, 9), // inside the border
      sliver: SliverMainAxisGroup(
        slivers: [
          SliverToBoxAdapter(
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 14, 16, 8),
              child: Semantics(
                header: true,
                child: Text(
                  title,
                  style: const TextStyle(
                    fontSize: 16,
                    fontWeight: FontWeight.w600,
                  ),
                ),
              ),
            ),
          ),
          ...slivers,
        ],
      ),
    ),
  );
}

/// Draws a panel's rounded box behind a sliver, but never more of it than
/// just past the screen: a box as tall as thousands of rows loses its
/// corners and thickens its edges (seen with `DecoratedSliver`).
class _Frame extends SingleChildRenderObjectWidget {
  const _Frame({required this.fill, required this.line, super.child});
  final Color fill, line;

  @override
  _RenderFrame createRenderObject(BuildContext context) =>
      _RenderFrame(fill, line);

  @override
  void updateRenderObject(BuildContext context, _RenderFrame frame) => frame
    ..fill = fill
    ..line = line
    ..markNeedsPaint();
}

class _RenderFrame extends RenderProxySliver {
  _RenderFrame(this.fill, this.line);
  Color fill, line;

  /// Far enough past the screen to hide the corners.
  static const _past = 16.0;

  /// The box, measured from where this sliver starts painting.
  Rect get _box {
    final top = -constraints.scrollOffset;
    return Rect.fromLTRB(
      0,
      math.max(top, -_past),
      constraints.crossAxisExtent,
      math.min(
        top + geometry!.scrollExtent,
        constraints.remainingPaintExtent + _past,
      ),
    );
  }

  @override
  void paint(PaintingContext context, Offset offset) {
    if (geometry!.visible) {
      final r = RRect.fromRectAndRadius(
        _box.shift(offset),
        const Radius.circular(8),
      );
      context.canvas
        ..drawRRect(r, Paint()..color = fill)
        ..drawDRRect(r, r.deflate(1), Paint()..color = line);
    }
    super.paint(context, offset);
  }
}

class _Empty extends StatelessWidget {
  const _Empty(this.text, this.tokens);
  final String text;
  final Tokens tokens;
  @override
  Widget build(BuildContext context) => SliverToBoxAdapter(
    child: Padding(
      padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
      child: Text(text, style: TextStyle(color: tokens.muted)),
    ),
  );
}

class _ChangesPanel extends StatelessWidget {
  const _ChangesPanel({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final changes = model.status?.changes ?? const <Change>[];
    return _Panel(
      title: 'Changes',
      tokens: tokens,
      slivers: [
        if (model.status == null)
          _Empty('Press Refresh to read this repository.', tokens)
        else if (changes.isEmpty)
          _Empty('No changes. Edit a file, then press Refresh.', tokens),
        // Every row is as tall as the prototype, so a jump to the end of a
        // long list does not lay out what it skips.
        SliverPrototypeExtentList.builder(
          // Measured, never shown, so it must not take the keyboard.
          prototypeItem: ExcludeFocus(
            child: _row(
              const Change(path: 'a', change: 'reclassified', visibility: 'a'),
            ),
          ),
          itemCount: changes.length,
          itemBuilder: (context, i) => _row(changes[i]),
        ),
      ],
    );
  }

  Widget _row(Change c) => Semantics(
    identifier: ChangesModel.changeId(c.path),
    selected: model.selected == c.path,
    button: true,
    child: Pressable(
      radius: 0,
      onPressed: () => model.select(model.selected == c.path ? null : c.path),
      child: Container(
        color: model.selected == c.path
            ? tokens.focus.withValues(alpha: 0.10)
            : null,
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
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
                  fontWeight: model.selected == c.path ? FontWeight.w700 : null,
                ),
              ),
            ),
            _Badge(c.visibility, tokens.classColor(c.visibility)),
          ],
        ),
      ),
    ),
  );
}

class _Badge extends StatelessWidget {
  const _Badge(this.text, this.color);
  final String text;
  final Color color;
  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
    decoration: BoxDecoration(
      border: Border.all(color: color),
      borderRadius: BorderRadius.circular(999),
    ),
    child: Text(text, style: TextStyle(color: color, fontSize: 12)),
  );
}

class _HistoryPanel extends StatelessWidget {
  const _HistoryPanel({required this.model, required this.tokens});
  final ChangesModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => _Panel(
    title: 'History',
    tokens: tokens,
    slivers: [
      if (model.status != null && model.commits.isEmpty)
        _Empty('Nothing committed yet.', tokens),
      SliverList.list(
        children: [
          for (final c in model.commits)
            Semantics(
              identifier: ChangesModel.commitId(c.id),
              child: Padding(
                padding: const EdgeInsets.symmetric(
                  horizontal: 16,
                  vertical: 6,
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      c.message,
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                    ),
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
        ],
      ),
    ],
  );
}
