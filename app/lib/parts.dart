// Pieces every screen shares: the rail, panels, the error bar.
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

/// Two panels side by side, or one under the other when narrow.
class TwoPanes extends StatelessWidget {
  const TwoPanes({super.key, required this.first, required this.second});
  final Widget first, second;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) => Padding(
      padding: EdgeInsets.all(box.maxWidth < 640 ? 16 : 24),
      child: box.maxWidth < 900
          ? ListView(children: [first, const SizedBox(height: 16), second])
          : Row(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Expanded(flex: 3, child: SingleChildScrollView(child: first)),
                const SizedBox(width: 16),
                Expanded(flex: 2, child: SingleChildScrollView(child: second)),
              ],
            ),
    ),
  );
}

class Panel extends StatelessWidget {
  const Panel({
    super.key,
    required this.title,
    required this.tokens,
    required this.children,
  });
  final String title;
  final Tokens tokens;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => Container(
    decoration: BoxDecoration(
      color: tokens.panel,
      border: Border.all(color: tokens.line),
      borderRadius: BorderRadius.circular(8),
    ),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 14, 16, 8),
          child: Semantics(
            header: true,
            child: Text(
              title,
              style: const TextStyle(fontSize: 16, fontWeight: FontWeight.w600),
            ),
          ),
        ),
        ...children,
      ],
    ),
  );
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

/// A button with a word on it. [main]: the one thing to do here.
class Btn extends StatelessWidget {
  const Btn(
    this.text, {
    super.key,
    required this.id,
    required this.onPressed,
    this.label,
    this.main = false,
    this.on = false,
    this.radio = false,
  });
  final String text, id;

  /// Said instead of [text], where that alone would not tell.
  final String? label;
  final VoidCallback? onPressed;
  final bool main;

  /// The one chosen, of several.
  final bool on, radio;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final can = onPressed != null;
    return Semantics(
      identifier: id,
      label: label,
      excludeSemantics: label != null,
      button: true,
      enabled: can,
      onTap: label == null ? null : onPressed,
      inMutuallyExclusiveGroup: radio ? true : null,
      checked: radio ? on : null,
      child: Pressable(
        onPressed: onPressed,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          decoration: BoxDecoration(
            color: main && can ? t.ink : null,
            border: Border.all(
              color: main && can
                  ? t.ink
                  : on
                  ? t.focus
                  : t.line,
            ),
            borderRadius: BorderRadius.circular(6),
          ),
          child: Text(
            radio && on ? '✓ $text' : text,
            style: TextStyle(
              fontWeight: on ? FontWeight.w600 : null,
              color: main && can
                  ? t.panel
                  : can
                  ? t.ink
                  : t.muted,
            ),
          ),
        ),
      ),
    );
  }
}
