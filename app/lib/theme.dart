// Tokens from docs/ui/DESIGN.md: ink rail, flat panels, borders not shadows,
// class colours always beside a word. Plain widgets, no Material: the app
// draws its own few controls and stays small.
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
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

  /// The edge of a control: 3:1 against what is around it (WCAG 1.4.11),
  /// which [line] is not.
  Color get edge => isDark ? const Color(0xFF6B7A8C) : const Color(0xFF858B91);

  /// It went well, or a line that came. Always beside a word or a mark.
  Color get good => isDark ? const Color(0xFF9CCB9A) : const Color(0xFF2B6A3A);

  /// Someone has to decide. Always beside a word.
  Color get review =>
      isDark ? const Color(0xFFE3B778) : const Color(0xFF8A5210);

  /// Code in the editor: words of the language, texts, numbers. Remarks are
  /// [muted].
  Color get codeWord =>
      isDark ? const Color(0xFFC3A6F2) : const Color(0xFF6A3FB0);
  Color get codeText => good;
  Color get codeNumber => review;
}

/// The font for paths and code. Only Linux knows the word "monospace";
/// elsewhere it would quietly become a font whose columns do not line up.
String get mono => switch (defaultTargetPlatform) {
  TargetPlatform.windows => 'Consolas',
  TargetPlatform.macOS || TargetPlatform.iOS => 'Menlo',
  _ => 'monospace',
};

/// A focusable, keyboard-operable control with a visible focus ring.
class Pressable extends StatefulWidget {
  const Pressable({
    super.key,
    required this.onPressed,
    required this.child,
    this.radius = 6,
    this.focus,
    this.onRail = false,
  });
  final FocusNode? focus;

  /// It stands on the dark rail: its focus ring is light in both themes.
  final bool onRail;
  final VoidCallback? onPressed;
  final Widget child;
  final double radius;

  @override
  State<Pressable> createState() => _PressableState();
}

class _PressableState extends State<Pressable>
    with AutomaticKeepAliveClientMixin {
  bool _focused = false, _hovered = false, _hasFocus = false;

  /// A focused row scrolled out of a lazy list is kept, so the keyboard
  /// stays where the person left it.
  @override
  bool get wantKeepAlive => _hasFocus;

  @override
  Widget build(BuildContext context) {
    super.build(context);
    final t = Tokens.of(context);
    final on = widget.onPressed;
    final detector = FocusableActionDetector(
      enabled: on != null,
      focusNode: widget.focus,
      mouseCursor: on == null
          ? SystemMouseCursors.basic
          : SystemMouseCursors.click,
      onFocusChange: (v) {
        _hasFocus = v;
        updateKeepAlive();
      },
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
              color: !_focused
                  ? const Color(0x00000000)
                  : widget.onRail
                  ? Tokens.dark.focus
                  : t.focus,
              width: 2,
            ),
            color: _hovered && on != null
                ? (widget.onRail ? t.railText : t.line).withValues(
                    alpha: widget.onRail ? 0.12 : 0.35,
                  )
                : null,
          ),
          child: widget.child,
        ),
      ),
    );
    // A key held down is one press, however long: what it did may have put
    // another button here.
    return Focus(
      canRequestFocus: false,
      skipTraversal: true,
      includeSemantics: false,
      onKeyEvent: (_, e) =>
          e is KeyRepeatEvent &&
              const [
                LogicalKeyboardKey.enter,
                LogicalKeyboardKey.numpadEnter,
                LogicalKeyboardKey.space,
              ].contains(e.logicalKey)
          ? KeyEventResult.handled
          : KeyEventResult.ignored,
      child: detector,
    );
  }
}
