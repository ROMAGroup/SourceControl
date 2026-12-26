// Pieces every screen shares: the rail, boxes, bars, buttons.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'model.dart';
import 'theme.dart';

/// The dark bar at the top: which repository, where in it, and Refresh.
class Rail extends StatelessWidget {
  const Rail({
    super.key,
    required this.tokens,
    required this.id,
    required this.where,
    required this.label,
    required this.loading,
    required this.onRefresh,
    this.folder,
    this.tabs,
    this.onFolder,
    this.hasOthers = false,
    this.choosing = false,
  });
  final Tokens tokens;

  /// Identifier, words and spoken label of where you are.
  final String id, where, label;

  /// The repository's folder; its last part is shown.
  final String? folder;
  final bool loading;
  final VoidCallback? onRefresh;
  final Widget? tabs;

  /// Goes to the folders to choose another repository; while [choosing],
  /// back from there.
  final VoidCallback? onFolder;
  final bool hasOthers;
  final bool choosing;

  @override
  Widget build(BuildContext context) {
    const white = Color(0xFFFFFFFF);
    final width = MediaQuery.sizeOf(context).width;
    // One row when there is room, else the tabs go under it.
    final inline =
        tabs != null && width >= MediaQuery.textScalerOf(context).scale(1760);
    final row = Row(
      children: [
        Expanded(
          child: Row(
            children: [
              if (width >= 720) ...const [
                Text(
                  'SourceControl',
                  style: TextStyle(
                    color: white,
                    fontSize: 20,
                    fontWeight: FontWeight.w600,
                  ),
                ),
                SizedBox(width: 18),
              ],
              Flexible(child: _where(white)),
              if (inline) ...[const SizedBox(width: 24), tabs!],
            ],
          ),
        ),
        const SizedBox(width: 16),
        if (loading)
          Padding(
            padding: const EdgeInsets.only(right: 12),
            child: Text('Loading…', style: TextStyle(color: tokens.railText)),
          ),
        Semantics(
          identifier: 'refresh',
          button: true,
          enabled: onRefresh != null,
          child: Pressable(
            onRail: true,
            onPressed: onRefresh,
            child: Container(
              padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 6),
              decoration: BoxDecoration(
                border: Border.all(color: const Color(0xFF5A6B80)),
                borderRadius: BorderRadius.circular(6),
              ),
              child: Text(
                'Refresh',
                style: TextStyle(
                  color: onRefresh == null
                      ? tokens.railText.withValues(alpha: 0.5)
                      : white,
                ),
              ),
            ),
          ),
        ),
      ],
    );
    return Semantics(
      container: true,
      explicitChildNodes: true,
      child: Container(
        color: tokens.rail,
        padding: EdgeInsets.symmetric(
          horizontal: width < 640 ? 16 : 24,
          vertical: 12,
        ),
        child: tabs == null || inline
            ? row
            : Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  row,
                  const SizedBox(height: 8),
                  // In a very low window with large letters they scroll, or
                  // they would leave no room for the screen itself.
                  ConstrainedBox(
                    constraints: BoxConstraints(
                      maxHeight: MediaQuery.sizeOf(context).height * 0.4,
                    ),
                    child: SingleChildScrollView(child: tabs),
                  ),
                ],
              ),
      ),
    );
  }

  /// The repository and the branch. The repository is a button when another
  /// can be opened.
  Widget _where(Color white) {
    Widget button(String text, String id, String label, {double size = 14}) =>
        Semantics(
          identifier: id,
          label: label,
          button: true,
          enabled: onFolder != null,
          excludeSemantics: true,
          onTap: onFolder,
          child: Pressable(
            onRail: true,
            onPressed: onFolder,
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 6, vertical: 2),
              child: Text(
                text,
                maxLines: 1,
                overflow: TextOverflow.ellipsis,
                style: TextStyle(
                  color: white,
                  fontSize: size,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
          ),
        );
    if (choosing && onFolder == null) {
      return Text(
        'Open a repository',
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(color: tokens.railText, fontSize: 16),
      );
    }
    if (choosing) {
      return button(
        folder == null ? '‹ Back' : '‹ Back to ${plain(nameOf(folder!))}',
        'keep-folder',
        'Back',
      );
    }
    final name = folder == null ? null : plain(nameOf(folder!));
    final repo = Semantics(
      identifier: 'folder',
      label: 'Repository $folder',
      excludeSemantics: true,
      child: Text(
        name ?? '',
        maxLines: 1,
        overflow: TextOverflow.ellipsis,
        style: TextStyle(
          color: white,
          fontSize: 16,
          fontWeight: FontWeight.w600,
        ),
      ),
    );
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        if (hasOthers)
          Flexible(
            child: button(
              '${name ?? 'Open a repository'} ▾',
              'open-folder',
              name == null
                  ? 'Open a repository'
                  : 'Repository $folder. Open another',
              size: 16,
            ),
          )
        else if (name != null)
          Flexible(child: repo),
        const SizedBox(width: 10),
        Flexible(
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
      ],
    );
  }
}

/// A strip under the rail that says one thing, with what can be done about
/// it. [tint] is never the only sign: the words say it too.
class Bar extends StatelessWidget {
  const Bar(
    this.text, {
    super.key,
    required this.id,
    required this.tint,
    this.spoken,
    this.actions = const [],
  });
  final String id, text;
  final String? spoken;
  final Color tint;
  final List<Widget> actions;

  @override
  Widget build(BuildContext context) => Container(
    color: tint.withValues(alpha: 0.14),
    padding: EdgeInsets.symmetric(
      horizontal: MediaQuery.sizeOf(context).width < 640 ? 16 : 24,
      vertical: 8,
    ),
    child: Wrap(
      spacing: 16,
      runSpacing: 8,
      crossAxisAlignment: WrapCrossAlignment.center,
      children: [
        Semantics(
          identifier: id,
          label: spoken ?? text,
          liveRegion: true,
          excludeSemantics: true,
          // The start says what matters; the label and the state dump hold
          // all of it.
          child: Text(text, maxLines: 6, overflow: TextOverflow.ellipsis),
        ),
        if (actions.isNotEmpty)
          Wrap(spacing: 4, runSpacing: 4, children: actions),
      ],
    ),
  );
}

/// What went wrong, in words.
class ErrorBar extends StatelessWidget {
  const ErrorBar(this.message, {super.key, required this.tokens});
  final String message;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) =>
      Bar('Error: $message', id: 'error', tint: tokens.error);
}

/// A bordered panel that takes the space it is given, or as much as it
/// needs. What scrolls in it scrolls inside it, so its title stays.
class Box extends StatelessWidget {
  const Box({
    super.key,
    required this.tokens,
    required this.children,
    this.title,
    this.about,
    this.action,
    this.fill = true,
  });
  final Tokens tokens;
  final String? title;

  /// Beside the title, quieter.
  final String? about;
  final Widget? action;
  final List<Widget> children;
  final bool fill;

  @override
  Widget build(BuildContext context) => Semantics(
    // One region, read from its title down before the next one starts.
    container: true,
    explicitChildNodes: true,
    child: DecoratedBox(
      position: DecorationPosition.foreground,
      decoration: BoxDecoration(
        border: Border.all(color: tokens.line),
        borderRadius: BorderRadius.circular(8),
      ),
      child: ClipRRect(
        borderRadius: BorderRadius.circular(8),
        child: ColoredBox(
          color: tokens.panel,
          child: Column(
            mainAxisSize: fill ? MainAxisSize.max : MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              if (title case final title?)
                ConstrainedBox(
                  constraints: const BoxConstraints(minHeight: 48),
                  child: Padding(
                    padding: const EdgeInsets.fromLTRB(16, 6, 10, 6),
                    // Beside each other, or under when there is no room.
                    child: Wrap(
                      alignment: WrapAlignment.spaceBetween,
                      runAlignment: WrapAlignment.center,
                      crossAxisAlignment: WrapCrossAlignment.center,
                      spacing: 8,
                      runSpacing: 4,
                      children: [
                        Wrap(
                          spacing: 8,
                          crossAxisAlignment: WrapCrossAlignment.center,
                          children: [
                            Semantics(
                              header: true,
                              child: Text(
                                title,
                                style: const TextStyle(
                                  fontSize: 16,
                                  fontWeight: FontWeight.w600,
                                ),
                              ),
                            ),
                            if (about case final a?)
                              Text(a, style: TextStyle(color: tokens.muted)),
                          ],
                        ),
                        ?action,
                      ],
                    ),
                  ),
                ),
              ...children,
            ],
          ),
        ),
      ),
    ),
  );
}

/// What a list says before anything was read.
String readHint(ScreenModel m) => m.error == null
    ? m.loading
          ? 'Reading…'
          : 'Press Refresh to read this repository.'
    : 'Nothing could be read here. Mend it and press Refresh, or open '
          'another repository.';

/// A text box with the button that uses it: beside it, or under it when
/// large text leaves no room.
class FieldAndButton extends StatelessWidget {
  const FieldAndButton({super.key, required this.field, required this.button});
  final Widget field, button;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) =>
        box.maxWidth > MediaQuery.textScalerOf(context).scale(290)
        ? Row(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [
              Expanded(child: field),
              const SizedBox(width: 6),
              button,
            ],
          )
        : Column(
            crossAxisAlignment: CrossAxisAlignment.end,
            children: [field, const SizedBox(height: 6), button],
          ),
  );
}

/// Something to read that may be taller than its box. When it is, the keyboard
/// can stop at it and scroll it: there may be no button in it to stop at.
class Reading extends StatefulWidget {
  const Reading({super.key, required this.label, required this.builder});

  /// What it is, for someone who hears it.
  final String label;
  final Widget Function(ScrollController scroll) builder;

  @override
  State<Reading> createState() => _ReadingState();
}

class _ReadingState extends State<Reading> {
  final _scroll = ScrollController();
  bool _taller = false;

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  KeyEventResult _key(FocusNode node, KeyEvent e) {
    // What stands in it has its own keys.
    if (!node.hasPrimaryFocus || e is KeyUpEvent || !_scroll.hasClients) {
      return KeyEventResult.ignored;
    }
    final p = _scroll.position;
    final line = MediaQuery.textScalerOf(context).scale(60);
    final page = p.viewportDimension - line;
    final to = switch (e.logicalKey) {
      LogicalKeyboardKey.arrowDown => p.pixels + line,
      LogicalKeyboardKey.arrowUp => p.pixels - line,
      LogicalKeyboardKey.pageDown ||
      LogicalKeyboardKey.space => p.pixels + page,
      LogicalKeyboardKey.pageUp => p.pixels - page,
      LogicalKeyboardKey.home => p.minScrollExtent,
      LogicalKeyboardKey.end => p.maxScrollExtent,
      _ => null,
    };
    if (to == null) return KeyEventResult.ignored;
    p.jumpTo(to.clamp(p.minScrollExtent, p.maxScrollExtent));
    return KeyEventResult.handled;
  }

  @override
  Widget build(BuildContext context) => Semantics(
    label: widget.label,
    container: true,
    explicitChildNodes: true,
    child: Focus(
      canRequestFocus: _taller,
      onKeyEvent: _key,
      onFocusChange: (_) => setState(() {}),
      child: Builder(
        builder: (context) {
          final focused = Focus.of(context).hasPrimaryFocus;
          return DecoratedBox(
            position: DecorationPosition.foreground,
            decoration: BoxDecoration(
              border: Border.all(
                color: focused
                    ? Tokens.of(context).focus
                    : const Color(0x00000000),
                width: 2,
              ),
            ),
            child: NotificationListener<ScrollMetricsNotification>(
              onNotification: (n) {
                final taller = n.metrics.maxScrollExtent > 0;
                if (n.depth == 0 && taller != _taller) {
                  setState(() => _taller = taller);
                }
                return false;
              },
              child: widget.builder(_scroll),
            ),
          );
        },
      ),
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
    constraints: BoxConstraints(
      maxWidth: ((MediaQuery.maybeSizeOf(context)?.width ?? 600) * 0.35).clamp(
        60,
        200,
      ),
    ),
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

/// Takes the keyboard when it comes up, as an answer that is asked for does.
class Focused extends StatefulWidget {
  const Focused({super.key, required this.builder});
  final Widget Function(FocusNode focus) builder;

  @override
  State<Focused> createState() => _FocusedState();
}

class _FocusedState extends State<Focused> {
  final _focus = FocusNode();

  @override
  void initState() {
    super.initState();
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (mounted) _focus.requestFocus();
    });
  }

  @override
  void dispose() {
    _focus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => widget.builder(_focus);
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
    this.focus,
  });
  final String text, id;
  final FocusNode? focus;

  /// Said instead of [text], where that alone would not tell.
  final String? label;
  final VoidCallback? onPressed;
  final bool main;

  /// One of several that go together, and [on]: the chosen one.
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
        focus: focus,
        onPressed: onPressed,
        child: Container(
          padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 4),
          decoration: BoxDecoration(
            color: main && can ? t.ink : t.panel,
            border: Border.all(
              color: main && can
                  ? t.ink
                  : on
                  ? t.focus
                  : t.edge,
            ),
            borderRadius: BorderRadius.circular(6),
          ),
          child: Text(
            // Never colour alone.
            radio && on ? '✓ $text' : text,
            // That it is chosen is said already.
            semanticsLabel: radio && on ? text : null,
            style: TextStyle(
              fontWeight: on ? FontWeight.w600 : null,
              color: !can
                  ? t.muted
                  : main
                  ? t.panel
                  : t.ink,
            ),
          ),
        ),
      ),
    );
  }
}

/// A path that keeps its end when it is too long: the file's name is what
/// tells two of them apart.
class PathText extends StatelessWidget {
  const PathText(this.path, {super.key, this.style});
  final String path;
  final TextStyle? style;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) {
      final all = plain(path);
      final style = DefaultTextStyle.of(context).style.merge(this.style);
      final painter = TextPainter(
        textDirection: TextDirection.ltr,
        textScaler: MediaQuery.textScalerOf(context),
        maxLines: 1,
      );
      double width(String s) =>
          (painter
                ..text = TextSpan(text: s, style: style)
                ..layout())
              .width;
      var shown = all;
      if (width(all) > box.maxWidth) {
        final chars = all.characters;
        // Most of what fits goes to the end.
        String cut(int keep) {
          final head = keep ~/ 4;
          return '${chars.take(head)}…${chars.takeLast(keep - head)}';
        }

        var low = 0, high = chars.length - 1;
        while (low < high) {
          final mid = (low + high + 1) ~/ 2;
          if (width(cut(mid)) <= box.maxWidth) {
            low = mid;
          } else {
            high = mid - 1;
          }
        }
        shown = cut(low);
      }
      painter.dispose();
      return Text(
        shown,
        semanticsLabel: all,
        maxLines: 1,
        softWrap: false,
        style: this.style,
      );
    },
  );
}

/// "3 h ago", so a list of times can be read at a glance.
String ago(int seconds, DateTime now) {
  final then = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
  final d = now.difference(then);
  if (d.inMinutes < 1) return 'just now';
  if (d.inHours < 1) return '${d.inMinutes} min ago';
  if (d.inDays < 1) return '${d.inHours} h ago';
  if (d.inDays < 7) return d.inDays == 1 ? '1 day ago' : '${d.inDays} days ago';
  return day(seconds);
}

String _two(int n) => n.toString().padLeft(2, '0');

String day(int seconds) {
  final t = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
  return '${t.year}-${_two(t.month)}-${_two(t.day)}';
}

/// The whole time, on this computer's clock.
String when(int seconds) {
  final t = DateTime.fromMillisecondsSinceEpoch(seconds * 1000);
  return '${day(seconds)} ${_two(t.hour)}:${_two(t.minute)}';
}
