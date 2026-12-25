// What language servers say, on the screen: a line over the text, the list
// of problems, and what is shown at a letter.
import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'editing.dart';
import 'diff.dart';
import 'editor.dart';
import 'language_model.dart';
import 'parts.dart';
import 'theme.dart';

/// F8 goes to the next problem, F12 to a definition, Alt+Left back. Those
/// about the letter at the cursor, and those that a text box has a use for
/// itself, only [inText]: while the keyboard is in no other one.
Map<ShortcutActivator, VoidCallback> languageKeys(
  Languages of, {
  required bool inText,
}) => {
  if (of.helps) ...{
    const SingleActivator(LogicalKeyboardKey.f8): of.next,
    const SingleActivator(LogicalKeyboardKey.f8, shift: true): () =>
        of.next(back: true),
    if (inText) ...{
      const SingleActivator(LogicalKeyboardKey.f12): of.definition,
      for (final mac in [false, true])
        SingleActivator(LogicalKeyboardKey.keyI, control: !mac, meta: mac):
            of.about,
      const SingleActivator(LogicalKeyboardKey.space, control: true):
          of.complete,
    },
  },
  if (of.canGoBack && inText)
    const SingleActivator(LogicalKeyboardKey.arrowLeft, alt: true): of.goBack,
};

/// Between the editor and [Languages].
class LanguageHelp implements EditorHelp {
  LanguageHelp(this.of, this.buffer);
  final Languages of;
  final Buffer buffer;

  /// What the mouse is on: that stays. It may go without the mouse leaving.
  Popup? held;

  /// What is on the screen: what cannot be seen takes no keys.
  Popup? drawn;

  /// What is shown came by the mouse, and goes with it.
  bool _mouse = false;
  bool _writes = false;

  @override
  List<(int, int, Bad)> get wrong => [
    for (final m in of.marksOf(buffer))
      if (m.to > m.from)
        (
          m.from,
          m.to,
          switch (m.problem.kind) {
            'error' => Bad.error,
            'warning' => Bad.warning,
            _ => Bad.note,
          },
        ),
  ];

  @override
  void wrote() {
    _mouse = false;
    _writes = true;
    of.wrote(buffer);
    // The text moves to show the cursor: that closes nothing.
    WidgetsBinding.instance.addPostFrameCallback((_) => _writes = false);
  }

  @override
  void moved() {
    if (_writes) return;
    // It goes to a place and shows something there: that is the same move.
    if (of.popup case About(:final at)
        when at == buffer.wordAt(buffer.main.at).$1) {
      return;
    }
    _mouse = false;
    of.close();
  }

  @override
  void scrolled() {
    // What is asked for with a key goes along with the text.
    if (_mouse) of.close();
    _mouse = false;
  }

  @override
  bool key(KeyEvent e) {
    final p = of.popup;
    final k = e.logicalKey;
    if (p == null || !identical(p, drawn)) {
      // Nor is what was asked for to come up after all.
      if (k == LogicalKeyboardKey.escape) of.close();
      return false;
    }
    final plain =
        !HardwareKeyboard.instance.isShiftPressed &&
        !HardwareKeyboard.instance.isControlPressed &&
        !HardwareKeyboard.instance.isAltPressed &&
        !HardwareKeyboard.instance.isMetaPressed;
    if (!plain) return false;
    if (k == LogicalKeyboardKey.escape) {
      of.close();
      return true;
    }
    if (p is About) return false;
    final by = switch (k) {
      LogicalKeyboardKey.arrowDown => 1,
      LogicalKeyboardKey.arrowUp => -1,
      LogicalKeyboardKey.pageDown => 8,
      LogicalKeyboardKey.pageUp => -8,
      _ => 0,
    };
    if (by != 0) {
      of.step(by);
      return true;
    }
    return (k == LogicalKeyboardKey.enter ||
            k == LogicalKeyboardKey.numpadEnter ||
            k == LogicalKeyboardKey.tab) &&
        of.take();
  }

  @override
  void rest(int? at) {
    final p = of.popup;
    if (p != null && (identical(p, held) || !_mouse)) return;
    if (at == null) {
      if (_mouse) of.close();
      _mouse = false;
      return;
    }
    final (a, b) = buffer.wordAt(at);
    if (of.popup?.at == a) return;
    if (buffer.text.substring(a, b).trim().isEmpty) {
      of.close();
      return;
    }
    if (!of.helps) return;
    _mouse = true;
    unawaited(of.about(at: at, pressed: false));
  }

  @override
  void follow(int at) => unawaited(of.definition(at: at));
}

/// How it stands, what a person can turn on, and the problems.
class LanguageBar extends StatelessWidget {
  const LanguageBar({super.key, required this.of});
  final Languages of;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final words = of.words;
    if (words.isEmpty &&
        !of.helps &&
        !of.asking &&
        !of.canGoBack &&
        of.said == null) {
      return const SizedBox();
    }
    final bad = of.counted;
    Widget text(String s, {bool live = false}) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 4),
      child: Semantics(
        liveRegion: live,
        child: Text(plain(s), style: TextStyle(color: t.muted, fontSize: 13)),
      ),
    );
    return Container(
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: t.line)),
      ),
      padding: const EdgeInsets.fromLTRB(8, 6, 8, 6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (of.asking) ...[
            for (final l in of.question)
              Padding(
                padding: const EdgeInsets.fromLTRB(4, 0, 4, 6),
                child: Text(plain(l), style: TextStyle(color: t.ink)),
              ),
            Wrap(
              spacing: 4,
              runSpacing: 4,
              children: [
                if (of.question.isNotEmpty)
                  Btn(
                    of.mayGoOut ? 'Turn on without the sandbox' : 'Turn on',
                    id: 'language-on',
                    onPressed: of.turnOn,
                  ),
                Btn('Not now', id: 'language-later', onPressed: of.later),
              ],
            ),
          ] else
            Wrap(
              spacing: 4,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                if (of.helps) ...[
                  Semantics(
                    toggled: of.listed,
                    child: Btn(
                      bad.isEmpty ? 'No errors' : bad,
                      id: 'problems',
                      on: of.listed,
                      onPressed: of.list,
                    ),
                  ),
                  Btn(
                    'Next problem',
                    id: 'next-problem',
                    onPressed: bad.isEmpty ? null : of.next,
                  ),
                  Btn('What is this', id: 'about', onPressed: of.about),
                  Btn(
                    'Go to definition',
                    id: 'definition',
                    onPressed: of.definition,
                  ),
                  Btn('Complete', id: 'complete', onPressed: of.complete),
                  if (of.listed)
                    Btn('Turn off', id: 'language-off', onPressed: of.turnOff),
                ],
                if (of.canGoBack)
                  Btn('Back', id: 'go-back', onPressed: of.goBack),
                if (words.isNotEmpty) ...[
                  text(words),
                  if (of.offered && of.installed || of.mayGoOut)
                    Btn('Turn on…', id: 'language-ask', onPressed: of.ask),
                  if (of.state?.state == 'ended' || of.broken != null)
                    Btn('Try again', id: 'language-again', onPressed: of.again),
                  if (of.offered || of.broken != null)
                    Btn('Not now', id: 'language-later', onPressed: of.later),
                ],
              ],
            ),
          if (of.said case final s?)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: text(s, live: true),
            ),
          if (of.helps && of.listed) _Problems(of: of, tokens: t),
        ],
      ),
    );
  }
}

class _Problems extends StatelessWidget {
  const _Problems({required this.of, required this.tokens});
  final Languages of;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final all = of.all.take(Languages.shownMost).toList();
    return Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        const SizedBox(height: 4),
        ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 160),
          child: ListView.builder(
            shrinkWrap: true,
            itemCount: all.length,
            itemBuilder: (context, i) {
              final p = all[i];
              return Semantics(
                identifier: 'problem:$i',
                button: true,
                label: Languages.problemWords(p),
                excludeSemantics: true,
                onTap: () => of.goTo(i),
                child: Pressable(
                  radius: 0,
                  onPressed: () => of.goTo(i),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 4,
                      vertical: 2,
                    ),
                    child: Text.rich(
                      TextSpan(
                        children: [
                          TextSpan(
                            text: '${p.kind} ',
                            style: TextStyle(color: _colour(p.kind, t)),
                          ),
                          TextSpan(
                            text: '${plain(p.path)}:${p.from.$1}  ',
                            style: TextStyle(color: t.muted, fontFamily: mono),
                          ),
                          TextSpan(text: plain(p.text.split('\n').first)),
                        ],
                      ),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: const TextStyle(fontSize: 13),
                    ),
                  ),
                ),
              );
            },
          ),
        ),
      ],
    );
  }
}

String _lines(String s) => s.split('\n').map(plain).join('\n');

Color _colour(String kind, Tokens t) => switch (kind) {
  'error' => t.error,
  'warning' => t.review,
  _ => t.muted,
};

/// What is shown at a letter: over everything, where there is room.
class LanguagePopup extends StatefulWidget {
  const LanguagePopup({
    super.key,
    required this.of,
    required this.help,
    required this.placeOf,
  });
  final Languages of;
  final LanguageHelp help;
  final Rect? Function(int offset) placeOf;

  @override
  State<LanguagePopup> createState() => _LanguagePopupState();
}

class _LanguagePopupState extends State<LanguagePopup> {
  Languages get of => widget.of;
  LanguageHelp get help => widget.help;

  /// Where it was drawn. The text may move after this was built: it scrolls,
  /// the window changes, a line goes above it. So it is looked up again after
  /// each frame, which costs no frame when it is still there.
  Rect? _at;

  @override
  void initState() {
    super.initState();
    _look();
  }

  void _look() => WidgetsBinding.instance.addPostFrameCallback((_) {
    if (!mounted) return;
    final p = of.popup;
    if (p != null && widget.placeOf(p.at) != _at) setState(() {});
    _look();
  }, debugLabel: 'where the popup belongs');

  @override
  void dispose() {
    help
      ..drawn = null
      ..held = null;
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: of,
    builder: (context, _) {
      final p = of.popup;
      final at = _at = p == null ? null : widget.placeOf(p.at);
      help.drawn = at == null ? null : p;
      if (p == null || at == null) return const SizedBox();
      final t = Tokens.of(context);
      return CustomSingleChildLayout(
        delegate: _Near(at),
        child: MouseRegion(
          onHover: (_) => help.held = p,
          onExit: (_) => help.held = null,
          child: Container(
            decoration: BoxDecoration(
              color: t.panel,
              border: Border.all(color: t.edge),
              borderRadius: BorderRadius.circular(6),
            ),
            clipBehavior: Clip.antiAlias,
            child: DefaultTextStyle.merge(
              style: TextStyle(color: t.ink, fontSize: 13),
              child: switch (p) {
                Choices() => _List(
                  on: p.on,
                  count: p.shown.length,
                  row: (i) => _choice(p, i, t),
                ),
                Targets() => _List(
                  on: p.on,
                  count: p.all.length,
                  row: (i) => _target(p, i, t),
                ),
                About() => _about(p, t),
              },
            ),
          ),
        ),
      );
    },
  );

  Widget _row({
    required String id,
    required String label,
    required bool on,
    required VoidCallback press,
    required Tokens t,
    required List<Widget> children,
  }) => Semantics(
    identifier: id,
    label: label,
    selected: on,
    button: true,
    excludeSemantics: true,
    onTap: press,
    child: GestureDetector(
      // Not the keyboard with it: that stays in the text.
      behavior: HitTestBehavior.opaque,
      onTap: press,
      child: Container(
        color: on ? t.focus.withValues(alpha: 0.18) : null,
        padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 2),
        child: Row(children: children),
      ),
    ),
  );

  Widget _choice(Choices c, int i, Tokens t) {
    final x = c.shown[i];
    return _row(
      id: 'completion:$i',
      label: [x.label, x.kind, x.detail].where((s) => s.isNotEmpty).join(', '),
      on: i == c.on,
      press: () => of.choose(i),
      t: t,
      children: [
        Flexible(
          flex: 3,
          child: Text(
            plain(x.label),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(
              fontFamily: mono,
              fontWeight: i == c.on ? FontWeight.w700 : null,
            ),
          ),
        ),
        const SizedBox(width: 12),
        Flexible(
          flex: 2,
          child: Text(
            plain(x.detail.isEmpty ? x.kind : x.detail),
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(color: t.muted, fontFamily: mono),
          ),
        ),
      ],
    );
  }

  Widget _target(Targets p, int i, Tokens t) {
    final x = p.all[i];
    return _row(
      id: 'definition:$i',
      label: '${x.path}, line ${x.from.$1}',
      on: i == p.on,
      press: () => of.goToTarget(i),
      t: t,
      children: [
        Expanded(
          child: Text(
            '${plain(x.path)}:${x.from.$1}',
            maxLines: 1,
            overflow: TextOverflow.ellipsis,
            style: TextStyle(fontFamily: mono),
          ),
        ),
      ],
    );
  }

  Widget _about(About p, Tokens t) => Semantics(
    identifier: 'about-text',
    liveRegion: true,
    explicitChildNodes: false,
    child: SingleChildScrollView(
      padding: const EdgeInsets.all(8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        mainAxisSize: MainAxisSize.min,
        children: [
          for (final x in p.problems)
            Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Text.rich(
                TextSpan(
                  children: [
                    TextSpan(
                      text: '${x.kind}: ',
                      style: TextStyle(color: _colour(x.kind, t)),
                    ),
                    TextSpan(text: _lines(x.text)),
                    if (x.source.isNotEmpty)
                      TextSpan(
                        text: '  ${plain(x.source)}',
                        style: TextStyle(color: t.muted),
                      ),
                  ],
                ),
              ),
            ),
          for (final (s, code) in p.parts)
            Padding(
              padding: const EdgeInsets.only(bottom: 6),
              child: Text(
                _lines(s),
                style: code ? TextStyle(fontFamily: mono) : null,
              ),
            ),
        ],
      ),
    ),
  );
}

/// Rows of one height, with the chosen one in sight.
class _List extends StatefulWidget {
  const _List({required this.on, required this.count, required this.row});
  final int on, count;
  final Widget Function(int i) row;

  @override
  State<_List> createState() => _ListState();
}

class _ListState extends State<_List> {
  static const _rows = 9;
  final _scroll = ScrollController();

  @override
  void didUpdateWidget(_List old) {
    super.didUpdateWidget(old);
    if (old.on != widget.on || old.count != widget.count) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!_scroll.hasClients) return;
        final p = _scroll.position, h = _high(context);
        final top = widget.on * h;
        if (top < p.pixels) {
          _scroll.jumpTo(top);
        } else if (top + h > p.pixels + p.viewportDimension) {
          _scroll.jumpTo(top + h - p.viewportDimension);
        }
      });
    }
  }

  double _high(BuildContext context) =>
      MediaQuery.textScalerOf(context).scale(13) * 1.4 + 6;

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final h = _high(context);
    return SizedBox(
      width: 480,
      height: math.min(widget.count, _rows) * h + 2,
      child: ListView.builder(
        controller: _scroll,
        itemExtent: h,
        itemCount: widget.count,
        itemBuilder: (context, i) => widget.row(i),
      ),
    );
  }
}

/// Under the letter, or over it when there is more room.
class _Near extends SingleChildLayoutDelegate {
  const _Near(this.at);
  final Rect at;
  static const _wide = 560.0, _high = 280.0, _gap = 4.0;

  double _below(Size s) => s.height - at.bottom - 2 * _gap;
  double _above(Size s) => at.top - 2 * _gap;
  bool _under(Size s) =>
      _below(s) >= math.min(_high, 200) || _below(s) >= _above(s);

  @override
  BoxConstraints getConstraintsForChild(BoxConstraints c) {
    final s = c.biggest;
    return BoxConstraints(
      maxWidth: math.max(0, math.min(_wide, s.width - 2 * _gap)),
      maxHeight: math.max(
        0,
        math.min(_high, _under(s) ? _below(s) : _above(s)),
      ),
    );
  }

  @override
  Offset getPositionForChild(Size s, Size child) => Offset(
    at.left.clamp(_gap, math.max(_gap, s.width - child.width - _gap)),
    _under(s) ? at.bottom + _gap : at.top - _gap - child.height,
  );

  @override
  bool shouldRelayout(_Near old) => old.at != at;
}
