// Panels that scroll together, for screens with several short lists: Code,
// Agents, Environment and Imports. [Box] is for one long list that scrolls
// inside its own border.
import 'dart:math' as math;

import 'package:flutter/rendering.dart';
import 'package:flutter/widgets.dart';

import 'frame.dart';
import 'theme.dart';

/// Two columns of panels side by side, or one under the other when narrow.
/// Both are slivers, so a long list builds only the rows near the screen.
class TwoPanes extends StatelessWidget {
  const TwoPanes({super.key, required this.first, required this.second});
  final List<Widget> first, second;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) => Padding(
      padding: EdgeInsets.all(box.maxWidth < 640 ? 12 : 16),
      child: box.maxWidth < twoColumns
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
