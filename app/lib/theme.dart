// Tokens from docs/ui/DESIGN.md: ink rail, flat panels, borders not shadows,
// class colours always beside a word. Plain widgets, no Material: the app
// draws its own few controls and stays small.
import 'package:flutter/widgets.dart';

class Tokens {
  const Tokens({
    required this.rail,
    required this.railText,
    required this.ground,
    required this.panel,
    required this.line,
    required this.ink,
    required this.muted,
    required this.focus,
    required this.error,
    required this.isDark,
  });
  final Color rail, railText, ground, panel, line, ink, muted, focus, error;
  final bool isDark;

  static const light = Tokens(
    rail: Color(0xFF1D2A3A),
    railText: Color(0xFFC9D3DE),
    ground: Color(0xFFF6F5F1),
    panel: Color(0xFFFFFFFF),
    line: Color(0xFFDCD9D0),
    ink: Color(0xFF1B2128),
    muted: Color(0xFF55606C),
    focus: Color(0xFF1F5FAD),
    error: Color(0xFFB3261E),
    isDark: false,
  );
  static const dark = Tokens(
    rail: Color(0xFF0B1016),
    railText: Color(0xFFC9D3DE),
    ground: Color(0xFF11161D),
    panel: Color(0xFF18202A),
    line: Color(0xFF2A3542),
    ink: Color(0xFFE7EAEE),
    muted: Color(0xFFA3ADB8),
    focus: Color(0xFF7FB2F0),
    error: Color(0xFFF2B8B5),
    isDark: true,
  );

  static Tokens of(BuildContext context) =>
      MediaQuery.platformBrightnessOf(context) == Brightness.dark
      ? dark
      : light;

  /// Visibility class colour. Always shown with its word, never alone.
  Color classColor(String visibility) => switch (visibility) {
    'public' => isDark ? const Color(0xFF7FB2F0) : const Color(0xFF1F5FAD),
    'private' => isDark ? const Color(0xFFC3A6F2) : const Color(0xFF6A3FB0),
    _ => muted,
  };

  /// Code in the editor: words of the language, texts, numbers. Remarks are
  /// [muted].
  Color get codeWord =>
      isDark ? const Color(0xFFC3A6F2) : const Color(0xFF6A3FB0);
  Color get codeText =>
      isDark ? const Color(0xFF9CCB9A) : const Color(0xFF2B6A3A);
  Color get codeNumber =>
      isDark ? const Color(0xFFE3B778) : const Color(0xFF8A5210);

  /// It went well. Always beside a word.
  Color get good => codeText;
}

const mono = 'monospace';

/// A focusable, keyboard-operable control with a visible focus ring.
class Pressable extends StatefulWidget {
  const Pressable({
    super.key,
    required this.onPressed,
    required this.child,
    this.radius = 6,
  });
  final VoidCallback? onPressed;
  final Widget child;
  final double radius;

  @override
  State<Pressable> createState() => _PressableState();
}

class _PressableState extends State<Pressable> {
  bool _focused = false, _hovered = false;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final on = widget.onPressed;
    return FocusableActionDetector(
      enabled: on != null,
      mouseCursor: on == null
          ? SystemMouseCursors.basic
          : SystemMouseCursors.click,
      onShowFocusHighlight: (v) => setState(() => _focused = v),
      onShowHoverHighlight: (v) => setState(() => _hovered = v),
      actions: {
        ActivateIntent: CallbackAction<ActivateIntent>(
          onInvoke: (_) => on?.call(),
        ),
      },
      child: GestureDetector(
        behavior: HitTestBehavior.opaque,
        onTap: on,
        child: AnimatedContainer(
          duration: const Duration(milliseconds: 150),
          decoration: BoxDecoration(
            borderRadius: BorderRadius.circular(widget.radius),
            border: Border.all(
              color: _focused ? t.focus : const Color(0x00000000),
              width: 2,
            ),
            color: _hovered && on != null
                ? t.line.withValues(alpha: 0.35)
                : null,
          ),
          child: widget.child,
        ),
      ),
    );
  }
}
