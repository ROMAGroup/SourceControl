// Pieces every screen shares: the rail, panels, the error bar.
import 'dart:math' as math;

import 'package:flutter/rendering.dart';
import 'package:flutter/widgets.dart';

import 'theme.dart';

/// The dark bar at the top: where you are, Refresh, and the screens.
class Rail extends StatelessWidget {
  const Rail({
    super.key,
    required this.tokens,
    required this.id,
    required this.where,
    required this.label,
    required this.loading,
    required this.onRefresh,
    this.tabs,
  });
  final Tokens tokens;

  /// Identifier, words and spoken label of where you are.
  final String id, where, label;
  final bool loading;
  final VoidCallback onRefresh;
  final Widget? tabs;

  @override
  Widget build(BuildContext context) {
    return Container(
      color: tokens.rail,
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 12),
      child: _under(
        tabs,
        Row(
          children: [
            if (MediaQuery.sizeOf(context).width >= 480) ...const [
              Text(
                'SourceControl',
                style: TextStyle(
                  color: Color(0xFFFFFFFF),
                  fontSize: 20,
                  fontWeight: FontWeight.w600,
                ),
              ),
              SizedBox(width: 16),
            ],
            Expanded(
              child: Semantics(
                identifier: id,
                label: label,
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
            if (loading)
              Padding(
                padding: const EdgeInsets.only(right: 12),
                child: Text(
                  'Loading…',
                  style: TextStyle(color: tokens.railText),
                ),
              ),
            Semantics(
              identifier: 'refresh',
              button: true,
              enabled: !loading,
              child: Pressable(
                onPressed: loading ? null : onRefresh,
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
                      color: loading
                          ? tokens.railText.withValues(alpha: 0.5)
                          : const Color(0xFFFFFFFF),
                    ),
                  ),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }

  static Widget _under(Widget? tabs, Widget row) => tabs == null
      ? row
      : Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [row, const SizedBox(height: 8), tabs],
        );
}

/// What went wrong, in words.
class ErrorBar extends StatelessWidget {
  const ErrorBar(this.message, {super.key, required this.tokens});
  final String message;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Semantics(
    identifier: 'error',
    label: 'Error: $message',
    liveRegion: true,
    excludeSemantics: true,
    child: Container(
      color: tokens.error.withValues(alpha: 0.14),
      padding: const EdgeInsets.symmetric(horizontal: 24, vertical: 10),
      // The start says what went wrong; the label and the state dump hold
      // all of it.
      child: Text(
        'Error: $message',
        maxLines: 6,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(color: tokens.ink),
      ),
    ),
  );
}

/// Two columns of panels side by side, or one under the other when narrow.
/// Both are slivers, so a long list builds only the rows near the screen.
class TwoPanes extends StatelessWidget {
  const TwoPanes({super.key, required this.first, required this.second});
  final List<Widget> first, second;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) => Padding(
      padding: EdgeInsets.all(box.maxWidth < 640 ? 16 : 24),
      child: box.maxWidth < 900
          ? CustomScrollView(slivers: [...first, gap, ...second])
          : Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(flex: 3, child: CustomScrollView(slivers: first)),
                const SizedBox(width: 16),
                Expanded(flex: 2, child: CustomScrollView(slivers: second)),
              ],
            ),
    ),
  );

  /// Between two panels, one under the other.
  static const gap = SliverToBoxAdapter(child: SizedBox(height: 16));
}

/// A titled box. A sliver itself: [children] are always there, [slivers]
/// come after them and can build their rows as they are needed.
class Panel extends StatelessWidget {
  const Panel({
    super.key,
    required this.title,
    required this.tokens,
    this.children = const [],
    this.slivers = const [],
  });
  final String title;
  final Tokens tokens;
  final List<Widget> children, slivers;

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
          for (final c in children) SliverToBoxAdapter(child: c),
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

class Empty extends StatelessWidget {
  const Empty(this.text, this.tokens, {super.key});
  final String text;
  final Tokens tokens;
  @override
  Widget build(BuildContext context) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
    child: Text(text, style: TextStyle(color: tokens.muted)),
  );
}

class Badge extends StatelessWidget {
  const Badge(this.text, this.color, {super.key});
  final String text;
  final Color color;
  @override
  Widget build(BuildContext context) => Container(
    // Long words are cut, so they never push the rest off the row.
    constraints: const BoxConstraints(maxWidth: 200),
    padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
    decoration: BoxDecoration(
      border: Border.all(color: color),
      borderRadius: BorderRadius.circular(999),
    ),
    child: Text(
      text,
      maxLines: 1,
      overflow: TextOverflow.ellipsis,
      style: TextStyle(color: color, fontSize: 12),
    ),
  );
}
