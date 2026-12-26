// The code editor: numbered lines that do not wrap, with any number of
// cursors. It draws only the lines in sight, so a file of a few megabytes
// costs as little as a short one. What is written is in [Buffer].
import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/gestures.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/scheduler.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'colours.dart';
import 'editing.dart';
import 'rows.dart';
import 'theme.dart';

export 'colours.dart' show codeParts;
export 'editing.dart' show indentOf;

/// Up to this many letters a screen reader gets the whole text; of a longer
/// one the lines in sight.
const readWhole = 60000;

/// Places in the text that are marked: from, to.
typedef Marks = List<(int, int)>;

/// What else knows about the text, and hears of what is done in it.
abstract interface class EditorHelp {
  /// Places with something wrong, in order; how bad says how they look.
  List<(int from, int to, Bad bad)> get wrong;

  /// Something was typed, or taken back letter by letter.
  void wrote();

  /// The text or the cursor changed in another way.
  void moved();

  /// The text is at another place on the screen.
  void scrolled();

  /// A key, before the editor has it. True: it was for this.
  bool key(KeyEvent e);

  /// The mouse rests on a letter; null: on none any more.
  void rest(int? at);

  /// A press with Ctrl on a letter.
  void follow(int at);
}

enum Bad { error, warning, note }

/// How a line looks where a program is to stop.
enum Dot { stop, only, never }

/// What is beside the numbers of the lines, which count from 1 here.
class Beside {
  const Beside({
    this.dots = const {},
    this.at,
    this.top = true,
    required this.press,
  });
  final Map<int, Dot> dots;

  /// The line that the program is at, or [top] is false: that called what it
  /// is in now.
  final int? at;
  final bool top;
  final void Function(int line) press;

  bool same(Beside o) =>
      at == o.at &&
      top == o.top &&
      dots.length == o.dots.length &&
      dots.entries.every((e) => o.dots[e.key] == e.value);
}

class CodeEditor extends StatefulWidget {
  const CodeEditor({
    super.key,
    required this.buffer,
    this.line,
    this.found = const [],
    this.focus,
    this.help,
    this.beside,
  });
  final Buffer buffer;
  final EditorHelp? help;
  final Beside? beside;

  /// Go to this line (counted from 1); the number tells one wish from the
  /// next.
  final Wish? line;

  /// What a search found, in order.
  final Marks found;
  final FocusNode? focus;

  @override
  State<CodeEditor> createState() => CodeEditorState();
}

class CodeEditorState extends State<CodeEditor> implements TextInputClient {
  static const _size = 13.0, _height = 20.0;
  final _own = FocusNode();
  late final _down = ScrollController(
    initialScrollOffset: widget.buffer.down,
    keepScrollOffset: false,
  );
  late final _across = ScrollController(
    initialScrollOffset: widget.buffer.across,
    keepScrollOffset: false,
  );
  final _box = GlobalKey();

  Buffer get buffer => widget.buffer;
  FocusNode get focus => widget.focus ?? _own;
  _CodeBox? get _render => _box.currentContext?.findRenderObject() as _CodeBox?;

  @override
  void initState() {
    super.initState();
    buffer.addListener(_changed);
    focus.addListener(_focused);
    focus.onKeyEvent = _key;
    // Another file in the same place: the keyboard is here already, and
    // nobody says so.
    if (focus.hasFocus) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _input == null && focus.hasFocus) _focused();
      });
    }
    _follow();
    _goto();
  }

  /// Lets go of [f], unless the editor of another file has it by now.
  void _release(FocusNode f) {
    f.removeListener(_focused);
    if (f.onKeyEvent == _key) f.onKeyEvent = null;
  }

  @override
  void didUpdateWidget(CodeEditor old) {
    super.didUpdateWidget(old);
    if (old.buffer != buffer) {
      old.buffer.removeListener(_changed);
      buffer.addListener(_changed);
    }
    if ((old.focus ?? _own) != focus) {
      _release(old.focus ?? _own);
      focus
        ..addListener(_focused)
        ..onKeyEvent = _key;
    }
    // Read again from the disk or taken back: what the system still holds
    // is of a text that is gone.
    if (old.buffer != buffer || _version != buffer.version) {
      _restart();
    }
    _version = buffer.version;
    _goto();
  }

  late int _version = buffer.version;

  void _goto() {
    if (widget.line == null || widget.line == buffer.went) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      buffer.goto(widget.line);
      focus.requestFocus();
    });
  }

  @override
  void dispose() {
    buffer.removeListener(_changed);
    _release(focus);
    _blink?.cancel();
    _pull?.cancel();
    _rest?.cancel();
    _input?.close();
    _own.dispose();
    _down.dispose();
    _across.dispose();
    super.dispose();
  }

  // ---- the cursor ----

  /// Off for half a second, on for half a second; steady after a while, so
  /// that a window nobody writes in costs nothing.
  final _shows = ValueNotifier(true);
  Timer? _blink;
  static const _half = Duration(milliseconds: 500), _blinks = 20;

  void _beat() {
    _blink?.cancel();
    _shows.value = true;
    if (!focus.hasFocus) return;
    var left = _blinks;
    _blink = Timer.periodic(_half, (t) {
      left--;
      _shows.value = left <= 0 || !_shows.value;
      if (left <= 0) t.cancel();
    });
  }

  /// Where the letter at [offset] is on the screen; null: not in sight.
  Rect? placeOf(int offset) {
    final r = _render;
    if (r == null || !r.hasSize || offset > buffer.text.length) return null;
    final at = r.rectOf(offset);
    if (!at.overlaps(Offset.zero & r.size)) return null;
    return MatrixUtils.transformRect(r.getTransformTo(null), at);
  }

  void _changed() {
    _version = buffer.version;
    if (!_typing) _restart();
    _beat();
    setState(() {});
    _follow();
    _tellWhere();
    if (!_typing) widget.help?.moved();
  }

  void _follow() {
    if (buffer.wish == buffer.seen) return;
    buffer.seen = buffer.wish;
    WidgetsBinding.instance.addPostFrameCallback((_) => _reveal());
  }

  /// Brings the followed cursor into sight.
  void _reveal() {
    final r = _render;
    if (!mounted || r == null || !_down.hasClients) return;
    final at = r.placeOf(buffer.main.at);
    final p = _down.position;
    final high = p.viewportDimension;
    final line = r.high;
    if (at.dy < p.pixels || at.dy + line > p.pixels + high) {
      _down.jumpTo(
        (buffer.far
                ? at.dy - high / 3
                : at.dy < p.pixels
                ? at.dy
                : at.dy + line - high)
            .clamp(0, math.max(0, p.maxScrollExtent)),
      );
    }
    final a = _across.position;
    final wide = r.textWidth;
    // Of what is chosen, its start as well if there is room.
    final from = buffer.far
        ? math.max(r.placeOf(buffer.main.start).dx, at.dx - wide + 60)
        : at.dx;
    if (from < a.pixels + 4 || at.dx > a.pixels + wide - 24) {
      a.jumpTo(
        (from < a.pixels + 4
                ? (from < wide * 0.8 ? 0.0 : from - wide / 3)
                : at.dx - wide * 0.8)
            .clamp(0, math.max(0, a.maxScrollExtent)),
      );
    }
  }

  // ---- what is typed ----

  TextInputConnection? _input;

  /// What the system keeps of the text while someone writes. Not the text
  /// itself, which can be megabytes: only what was typed since the cursor
  /// was last put somewhere, behind a sign of its own that tells an answer
  /// which is late from one that is new.
  final _runs = <int, String>{};
  int _run = 0;
  static const _sign = 0xE000, _signs = 4096;
  bool _typing = false;

  /// The part an input method is still making, in letters before the cursor.
  int _making = 0;
  bool get composing => _making > 0;

  void _focused() {
    if (focus.hasFocus) {
      _input ??= TextInput.attach(
        this,
        TextInputConfiguration(
          viewId: View.of(context).viewId,
          inputType: TextInputType.multiline,
          inputAction: TextInputAction.newline,
          autocorrect: false,
          enableSuggestions: false,
          smartDashesType: SmartDashesType.disabled,
          smartQuotesType: SmartQuotesType.disabled,
        ),
      );
      _run++;
      _begin();
      _input!.show();
      _tellWhere();
    } else {
      _input?.close();
      _input = null;
      _making = 0;
    }
    _beat();
    setState(() {});
  }

  void _restart() {
    if (_input == null || _runs[_run] == '') return;
    _run++;
    _begin();
  }

  void _begin() {
    _making = 0;
    _runs[_run] = '';
    _runs.remove(_run - 8);
    _input?.setEditingState(
      TextEditingValue(
        text: String.fromCharCode(_sign + _run % _signs),
        selection: const TextSelection.collapsed(offset: 1),
      ),
    );
  }

  @override
  void updateEditingValue(TextEditingValue v) {
    var run = _run, text = v.text.replaceAll('\r\n', '\n');
    // The sign comes first; what stands before it was typed as well.
    final at = text.codeUnits.indexWhere(
      (c) => c >= _sign && c < _sign + _signs,
    );
    var signed = 0;
    if (at >= 0) {
      final sign = text.codeUnitAt(at) - _sign;
      final of = _runs.keys.where((r) => r % _signs == sign).firstOrNull;
      if (of != null) {
        run = of;
        text = text.replaceRange(at, at + 1, '');
        signed = 1;
      } else if (at == 0) {
        return;
      }
    }
    final was = _runs[run] ?? '';
    var same = 0;
    while (same < was.length &&
        same < text.length &&
        was.codeUnitAt(same) == text.codeUnitAt(same)) {
      same++;
    }
    if (same > 0 && text.codeUnitAt(same - 1) & 0xFC00 == 0xD800) same--;
    _runs[run] = text;
    final add = text.substring(same);
    final back = was.length - same;
    if (run != _run) {
      // Typed before the cursor went elsewhere, heard after: it is written
      // where the cursor is now, and takes nothing back.
      if (back == 0 && add.isNotEmpty) buffer.write(add);
      return;
    }
    _typing = true;
    try {
      if (back > 0 || add.isNotEmpty) {
        buffer.write(add, back: back, still: composing);
      }
    } finally {
      _typing = false;
    }
    if (back > 0 || add.isNotEmpty) widget.help?.wrote();
    final c = v.composing;
    _making = c.isValid && !c.isCollapsed
        ? text.length - math.max(0, c.start - signed)
        : 0;
    if (_making == 0 && text.length > 200) _restart();
    setState(() {});
    _tellWhere();
  }

  /// Where the cursor is: input methods put their window there.
  void _tellWhere() {
    if (_input == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final r = _render;
      final to = _input;
      if (!mounted || r == null || to == null || !r.hasSize) return;
      final rect = r.rectOf(buffer.main.at);
      to
        ..setEditableSizeAndTransform(r.size, r.getTransformTo(null))
        ..setCaretRect(rect)
        ..setComposingRect(rect);
    });
  }

  @override
  AutofillScope? get currentAutofillScope => null;
  @override
  TextEditingValue get currentTextEditingValue => TextEditingValue(
    text: '${String.fromCharCode(_sign + _run % _signs)}${_runs[_run] ?? ''}',
  );
  @override
  void connectionClosed() {
    _input?.connectionClosedReceived();
    _input = null;
    focus.unfocus();
  }

  @override
  void performAction(TextInputAction action) {}
  @override
  bool onFocusReceived() => false;
  @override
  void didChangeInputControl(TextInputControl? a, TextInputControl? b) {}
  @override
  void insertContent(KeyboardInsertedContent content) {}
  @override
  void insertTextPlaceholder(Size size) {}
  @override
  void removeTextPlaceholder() {}
  @override
  void performPrivateCommand(String action, Map<String, dynamic> data) {}
  @override
  void performSelector(String selectorName) {}
  @override
  void showAutocorrectionPromptRect(int start, int end) {}
  @override
  void showToolbar() {}
  @override
  void updateFloatingCursor(RawFloatingCursorPoint point) {}

  // ---- keys ----

  late final Map<ShortcutActivator, bool Function()> _keys = {
    const SingleActivator(LogicalKeyboardKey.enter): _enter,
    const SingleActivator(LogicalKeyboardKey.enter, shift: true): _enter,
    const SingleActivator(LogicalKeyboardKey.numpadEnter): _enter,
    const SingleActivator(LogicalKeyboardKey.escape): () => buffer.alone(),
    // Tab writes; Shift+Tab leaves, so the keyboard is never stuck here.
    const SingleActivator(LogicalKeyboardKey.tab): () {
      buffer.tab();
      return true;
    },
    for (final mac in [false, true]) ...{
      SingleActivator(LogicalKeyboardKey.keyD, control: !mac, meta: mac): () {
        buffer.addNext();
        return true;
      },
      SingleActivator(
        LogicalKeyboardKey.keyL,
        control: !mac,
        meta: mac,
        shift: true,
      ): () {
        buffer.addAll();
        return true;
      },
      SingleActivator(LogicalKeyboardKey.keyY, control: !mac, meta: mac): () {
        buffer.redo();
        return true;
      },
      for (final below in [false, true])
        SingleActivator(
          below ? LogicalKeyboardKey.arrowDown : LogicalKeyboardKey.arrowUp,
          control: !mac,
          meta: mac,
          alt: true,
        ): () {
          buffer.addLine(below: below);
          return true;
        },
    },
  };

  bool _enter() {
    buffer.newLine();
    return true;
  }

  KeyEventResult _key(FocusNode node, KeyEvent e) {
    if (e is KeyUpEvent) return KeyEventResult.ignored;
    // The keys are the input method's while it makes something.
    if (composing) return KeyEventResult.skipRemainingHandlers;
    if (widget.help?.key(e) ?? false) return KeyEventResult.handled;
    for (final MapEntry(key: k, value: act) in _keys.entries) {
      if (k.accepts(e, HardwareKeyboard.instance)) {
        return act() ? KeyEventResult.handled : KeyEventResult.ignored;
      }
    }
    return KeyEventResult.ignored;
  }

  int get _page => math.max(1, (_render?.linesInSight ?? 20) - 1);

  CallbackAction<T> _on<T extends Intent>(void Function(T) act) =>
      CallbackAction<T>(
        onInvoke: (i) {
          act(i);
          return null;
        },
      );

  CallbackAction<T> _moves<T extends DirectionalCaretMovementIntent>(By by) =>
      _on<T>(
        (i) => buffer.move(
          by,
          i.forward,
          extend: !i.collapseSelection,
          page: _page,
        ),
      );

  CallbackAction<T> _takes<T extends DirectionalTextEditingIntent>(By by) =>
      _on<T>((i) => buffer.remove(by, i.forward));

  late final _actions = <Type, Action<Intent>>{
    DoNothingAndStopPropagationTextIntent: DoNothingAction(consumesKey: false),
    ScrollToDocumentBoundaryIntent: _on<ScrollToDocumentBoundaryIntent>(
      (i) => buffer.move(By.all, i.forward),
    ),
    DeleteCharacterIntent: _on<DeleteCharacterIntent>((i) {
      _typing = true;
      try {
        buffer.remove(By.letter, i.forward);
      } finally {
        _typing = false;
      }
      _restart();
      widget.help?.wrote();
    }),
    DeleteToNextWordBoundaryIntent: _takes<DeleteToNextWordBoundaryIntent>(
      By.word,
    ),
    DeleteToLineBreakIntent: _takes<DeleteToLineBreakIntent>(By.lineEnd),
    ExtendSelectionByCharacterIntent: _moves<ExtendSelectionByCharacterIntent>(
      By.letter,
    ),
    ExtendSelectionToNextWordBoundaryIntent:
        _moves<ExtendSelectionToNextWordBoundaryIntent>(By.word),
    ExtendSelectionToLineBreakIntent: _moves<ExtendSelectionToLineBreakIntent>(
      By.lineEnd,
    ),
    ExpandSelectionToLineBreakIntent: _moves<ExpandSelectionToLineBreakIntent>(
      By.lineEnd,
    ),
    ExtendSelectionVerticallyToAdjacentLineIntent:
        _moves<ExtendSelectionVerticallyToAdjacentLineIntent>(By.line),
    ExtendSelectionVerticallyToAdjacentPageIntent:
        _moves<ExtendSelectionVerticallyToAdjacentPageIntent>(By.page),
    ExtendSelectionToNextParagraphBoundaryIntent:
        _moves<ExtendSelectionToNextParagraphBoundaryIntent>(By.line),
    ExtendSelectionToDocumentBoundaryIntent:
        _moves<ExtendSelectionToDocumentBoundaryIntent>(By.all),
    ExpandSelectionToDocumentBoundaryIntent:
        _moves<ExpandSelectionToDocumentBoundaryIntent>(By.all),
    // What only macOS keys ask for.
    ExtendSelectionToNextWordBoundaryOrCaretLocationIntent:
        _moves<ExtendSelectionToNextWordBoundaryOrCaretLocationIntent>(By.word),
    ExtendSelectionToNextParagraphBoundaryOrCaretLocationIntent:
        _moves<ExtendSelectionToNextParagraphBoundaryOrCaretLocationIntent>(
          By.line,
        ),
    TransposeCharactersIntent: _on<TransposeCharactersIntent>((_) {}),
    SelectAllTextIntent: _on<SelectAllTextIntent>((_) => buffer.chooseAll()),
    UndoTextIntent: _on<UndoTextIntent>((_) => buffer.undo()),
    RedoTextIntent: _on<RedoTextIntent>((_) => buffer.redo()),
    CopySelectionTextIntent: _on<CopySelectionTextIntent>((i) {
      final s = buffer.chosen;
      if (s == null) return;
      Clipboard.setData(ClipboardData(text: s));
      if (i.collapseSelection) buffer.write('');
    }),
    PasteTextIntent: _on<PasteTextIntent>((_) => _paste()),
  };

  Future<void> _paste() async {
    final s = (await Clipboard.getData(Clipboard.kTextPlain))?.text;
    if (mounted && s != null && s.isNotEmpty) buffer.paste(s);
  }

  // ---- the mouse ----

  int _presses = 0;
  Duration _pressed = Duration.zero;
  Offset _where = Offset.zero;

  /// What the first press of a drag chose: it stays chosen.
  (int, int)? _anchor;
  int _anchored = 0;
  Timer? _pull;
  Offset _last = Offset.zero;

  void _pressAt(PointerDownEvent e) {
    final r = _render;
    if (r == null) return;
    if (e.kind != PointerDeviceKind.mouse) {
      _where = e.localPosition;
      return;
    }
    if (e.buttons != kPrimaryButton) return;
    final again =
        e.timeStamp - _pressed < kDoubleTapTimeout &&
        (e.localPosition - _where).distance < kDoubleTapSlop / 10;
    _presses = again ? _presses % 3 + 1 : 1;
    _pressed = e.timeStamp;
    _where = _last = e.localPosition;
    // After the text box that had the keyboard has let go of it, which it
    // does when it hears of the same press.
    scheduleMicrotask(() {
      if (mounted) focus.requestFocus();
    });
    final at = r.offsetAt(e.localPosition);
    final keys = HardwareKeyboard.instance;
    if (_besideAt(r, e.localPosition)) {
      _presses = 0;
      return;
    }
    if ((keys.isControlPressed || keys.isMetaPressed) &&
        _presses == 1 &&
        widget.help != null) {
      buffer.placeAt(at);
      widget.help!.follow(at);
      return;
    }
    if (keys.isAltPressed && _presses == 1) {
      buffer.toggleAt(at);
      return;
    }
    if (keys.isShiftPressed && _presses == 1) {
      _anchor = (buffer.main.base, buffer.main.base);
    } else {
      _anchor = _unit(at);
    }
    _anchored = buffer.version;
    _drag(at);
  }

  /// A press beside the lines is no press in the text.
  bool _besideAt(_CodeBox r, Offset at) {
    final b = widget.beside;
    if (b == null || !r.isBeside(at)) return false;
    b.press(buffer.lineAt(r.offsetAt(at)) + 1);
    return true;
  }

  /// What one, two or three presses at [at] choose.
  (int, int) _unit(int at) {
    switch (_presses) {
      case 2:
        return buffer.wordAt(at);
      case 3:
        final n = buffer.lineAt(at);
        return (
          buffer.startOf(n),
          math.min(buffer.endOf(n) + 1, buffer.text.length),
        );
      default:
        final w = buffer.whole(at);
        return (w, w);
    }
  }

  void _drag(int at, {bool show = false}) {
    // In another text it is somewhere else.
    if (_anchored != buffer.version) _anchor = null;
    final a = _anchor;
    if (a == null) return;
    final (from, to) = _unit(at);
    buffer.place([
      from < a.$1 ? Cursor(a.$2, from) : Cursor(a.$1, math.max(to, a.$2)),
    ], show: show);
  }

  void _moved(PointerMoveEvent e) {
    final r = _render;
    if (_anchor == null || r == null) return;
    _last = e.localPosition;
    _drag(r.offsetAt(_last));
    final out = _last.dy < 0 || _last.dy > r.size.height;
    if (!out) {
      _pull?.cancel();
      _pull = null;
    } else {
      _pull ??= Timer.periodic(const Duration(milliseconds: 40), (_) {
        final r = _render;
        if (r == null || !_down.hasClients) return;
        final p = _down.position;
        final by = _last.dy < 0 ? _last.dy : _last.dy - r.size.height;
        _down.jumpTo(
          (p.pixels + by.clamp(-100, 100)).clamp(
            0,
            math.max(0, p.maxScrollExtent),
          ),
        );
        _drag(r.offsetAt(_last));
      });
    }
  }

  void _released(PointerEvent e) {
    _pull?.cancel();
    _pull = null;
    _anchor = null;
    // A finger may have come to scroll.
    if (e is PointerUpEvent &&
        e.kind != PointerDeviceKind.mouse &&
        (e.localPosition - _where).distance < kTouchSlop) {
      final r = _render;
      if (r == null || _besideAt(r, e.localPosition)) return;
      focus.requestFocus();
      buffer.placeAt(r.offsetAt(e.localPosition));
    }
  }

  // ---- where the mouse rests ----

  Timer? _rest;
  static const _long = Duration(milliseconds: 400);

  void _hover(PointerHoverEvent e) {
    final help = widget.help;
    if (help == null) return;
    _rest?.cancel();
    _rest = Timer(_long, () {
      final r = _render;
      if (!mounted || r == null) return;
      final at = r.letterAt(e.localPosition);
      help.rest(at);
    });
  }

  /// The mouse is on another letter now.
  void _scrolledTo() => scheduleMicrotask(() {
    if (mounted) widget.help?.scrolled();
  });

  void _left(PointerExitEvent e) {
    _rest?.cancel();
    _rest = Timer(_long, () => widget.help?.rest(null));
  }

  // ---- how it looks ----

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final scale = MediaQuery.textScalerOf(context).scale(_size) / _size;
    final style = TextStyle(
      color: t.ink,
      fontFamily: mono,
      fontSize: _size * scale,
      height: _height / _size,
    );
    Widget bar(ScrollController of, Axis axis, Widget child) => RawScrollbar(
      controller: of,
      thumbColor: t.muted.withValues(alpha: 0.5),
      notificationPredicate: (n) => n.metrics.axis == axis,
      child: child,
    );
    return Semantics(
      identifier: 'editor',
      label: 'Text of ${buffer.path}',
      child: Actions(
        actions: _actions,
        child: Focus(
          focusNode: focus,
          includeSemantics: false,
          child: DecoratedBox(
            position: DecorationPosition.foreground,
            decoration: BoxDecoration(
              border: Border.all(
                color: focus.hasFocus ? t.focus : const Color(0x00000000),
                width: 2,
              ),
            ),
            child: ColoredBox(
              color: t.panel,
              child: ScrollConfiguration(
                behavior: ScrollConfiguration.of(context)
                    .copyWith(scrollbars: false),
                child: bar(
                  _across,
                  Axis.horizontal,
                  bar(
                    _down,
                    Axis.vertical,
                    Scrollable(
                      axisDirection: AxisDirection.right,
                      controller: _across,
                      excludeFromSemantics: true,
                      viewportBuilder: (context, across) => Scrollable(
                        controller: _down,
                        excludeFromSemantics: true,
                        viewportBuilder: (context, down) => MouseRegion(
                          cursor: SystemMouseCursors.text,
                          onHover: _hover,
                          onExit: _left,
                          child: Listener(
                            onPointerDown: _pressAt,
                            onPointerMove: _moved,
                            onPointerUp: _released,
                            onPointerCancel: _released,
                            child: RepaintBoundary(
                              child: LinesOfCode(
                                key: _box,
                                buffer: buffer,
                                version: buffer.version,
                                cursors: buffer.cursors,
                                main: buffer.main,
                                found: widget.found,
                                wrong: widget.help?.wrong ?? const [],
                                beside: widget.beside,
                                down: down,
                                across: across,
                                style: style,
                                high: _height * scale,
                                tokens: t,
                                focused: focus.hasFocus,
                                making: _making,
                                shows: _shows,
                                onFocus: focus.requestFocus,
                                onScroll: _scrolledTo,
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
          ),
        ),
      ),
    );
  }
}

/// What of the text is in sight.
class LinesOfCode extends LeafRenderObjectWidget {
  const LinesOfCode({
    super.key,
    required this.buffer,
    required this.version,
    required this.cursors,
    required this.main,
    required this.found,
    required this.wrong,
    required this.beside,
    required this.down,
    required this.across,
    required this.style,
    required this.high,
    required this.tokens,
    required this.focused,
    required this.making,
    required this.shows,
    required this.onFocus,
    required this.onScroll,
  });
  final Buffer buffer;
  final int version, making;
  final List<Cursor> cursors;
  final Cursor main;
  final Marks found;
  final List<(int, int, Bad)> wrong;
  final Beside? beside;
  final ViewportOffset down, across;
  final TextStyle style;
  final double high;
  final Tokens tokens;
  final bool focused;
  final ValueNotifier<bool> shows;
  final VoidCallback onFocus, onScroll;

  @override
  RenderObject createRenderObject(BuildContext context) => _CodeBox(this);
  @override
  void updateRenderObject(BuildContext context, _CodeBox r) => r.take(this);
}

class _CodeBox extends RenderBox {
  _CodeBox(this._w) {
    _measure();
  }
  LinesOfCode _w;
  Buffer get _b => _w.buffer;
  double get high => _w.high;

  /// How wide a digit is, and whether all the usual letters are as wide.
  double _letter = 0;
  bool _even = true;

  /// The room for the numbers of the lines.
  double get _gutter =>
      _letter * math.max(3, '${_b.lines}'.length) + 20 + _side;

  /// The room for what is beside the numbers.
  double get _side => _w.beside == null ? 0 : 16;

  /// Whether a press at [at] is for what is beside the numbers.
  bool isBeside(Offset at) =>
      _w.beside != null &&
      at.dx < _gutter - 6 &&
      at.dy + _w.down.pixels < _b.lines * high;
  double get textWidth => size.width - _gutter;
  int get linesInSight => (size.height / high).floor();

  void _measure() {
    double wide(String s) {
      final p = TextPainter(
        text: TextSpan(text: s * 10, style: _w.style),
        textDirection: TextDirection.ltr,
      )..layout();
      final w = p.width / 10;
      p.dispose();
      return w;
    }

    _letter = wide('0');
    _even = [
      for (final s in ['i', 'W', ' .']) (wide(s) / s.length - _letter).abs(),
    ].every((d) => d < 0.001);
    _strut = StrutStyle(
      fontFamily: _w.style.fontFamily,
      fontSize: _w.style.fontSize,
      height: _w.style.height,
      forceStrutHeight: true,
    );
    _widest = 0;
  }

  void take(LinesOfCode w) {
    final o = _w;
    _w = w;
    if (o.style != w.style ||
        o.tokens.isDark != w.tokens.isDark ||
        o.buffer != w.buffer) {
      _forget();
      _measure();
      markNeedsLayout();
    }
    if (o.version != w.version || o.high != w.high) markNeedsLayout();
    if (attached && (o.down != w.down || o.across != w.across)) {
      _leave(o);
      _join(w);
      markNeedsLayout();
    }
    markNeedsPaint();
    markNeedsSemanticsUpdate();
  }

  void _join(LinesOfCode w) {
    w.down.addListener(_scrolled);
    w.across.addListener(_scrolled);
    w.shows.addListener(markNeedsPaint);
  }

  void _leave(LinesOfCode w) {
    w.down.removeListener(_scrolled);
    w.across.removeListener(_scrolled);
    w.shows.removeListener(markNeedsPaint);
  }

  void _scrolled() {
    _w.onScroll();
    _b
      ..down = _w.down.pixels
      ..across = _w.across.pixels;
    _inView.clear();
    markNeedsPaint();
    if (_b.text.length > readWhole) markNeedsSemanticsUpdate();
  }

  @override
  void attach(PipelineOwner owner) {
    super.attach(owner);
    _join(_w);
  }

  @override
  void detach() {
    _leave(_w);
    super.detach();
  }

  @override
  void dispose() {
    _forget();
    super.dispose();
  }

  // ---- lines, laid out ----

  /// Pieces of lines by what is in them, those needed last at the end.
  final _rows = <(String, int), CodeRow>{};
  static const _most = 400;

  @visibleForTesting
  int get kept => _rows.length;

  /// Of lines that are drawn in pieces, where those are.
  final _long = <int, LongLine>{};
  int _of = -1;

  /// What is kept by line is of one text.
  void _fresh() {
    if (_of == _b.version && _partsOf.length < 1000) return;
    _of = _b.version;
    _long.clear();
    _partsOf.clear();
    _inView.clear();
  }

  /// How wide pieces with letters that join are, and single letters.
  final _wides = <String, double>{};
  final _widths = <int, double>{};

  /// The coloured parts of lines, and what of them is in sight.
  final _partsOf = <int, List<Part>>{};
  final _inView = <int, (int, int)>{};

  void _forget() {
    for (final r in _rows.values) {
      r.dispose();
    }
    _rows.clear();
    _of = -1;
    _fresh();
    _wides.clear();
    _widths.clear();
  }

  late StrutStyle _strut;

  CodeRow _rowOf(String text, List<Part> parts) {
    final key = (text, Object.hashAll(parts));
    return _rows[key] =
        _rows.remove(key) ?? CodeRow(text, parts, _w.style, _strut, _w.tokens);
  }

  /// Not while they are drawn.
  void _tidy() {
    while (_rows.length > _most) {
      _rows.remove(_rows.keys.first)!.dispose();
    }
    if (_wides.length > 10000) _wides.clear();
  }

  /// Colours are found on the way; a frame has little time for those of a
  /// file that was never looked at that far down.
  final _frame = Stopwatch()..start();
  static const _time = Duration(milliseconds: 8);

  List<Part> _parts(int n) {
    _fresh();
    if (_partsOf[n] case final known?) return known;
    final parts = _b.partsOf(n, most: _time - _frame.elapsed);
    if (parts == null) {
      _comeAgain();
      return const [];
    }
    return _partsOf[n] = parts;
  }

  LongLine? _longAt(int n) {
    final from = _b.startOf(n), to = _b.endOf(n);
    if (to - from <= 2 * rowPiece) return null;
    _fresh();
    return _long[n] ??= LongLine.of(
      _b.text,
      from,
      to,
      letter: _even ? _letter : null,
      ofLetter: (c) => _widths[c] ??= _measured(String.fromCharCode(c)),
      widthOf: (a, b) {
        final s = _b.text.substring(a, b);
        return _wides[s] ??= _measured(s);
      },
    );
  }

  double _measured(String s) {
    final r = CodeRow(s, const [], _w.style, _strut, _w.tokens);
    final w = r.width;
    r.dispose();
    return w;
  }

  CodeRow _row(int n) => _rowOf(_b.line(n), _parts(n));

  CodeRow _piece(int n, LongLine l, int i) {
    final s = _b.startOf(n), a = l.from[i], b = l.from[i + 1];
    return _rowOf(_b.text.substring(s + a, s + b), [
      for (final (x, y, what) in _parts(n))
        if (x < b && y > a) (math.max(x, a) - a, math.min(y, b) - a, what),
    ]);
  }

  /// Where the letter at [offset] of line [n] starts.
  double _xOf(int n, int offset) {
    final l = _longAt(n);
    if (l == null) return _row(n).xOf(offset);
    final i = l.pieceOf(offset);
    return l.left[i] + _piece(n, l, i).xOf(offset - l.from[i]);
  }

  /// Where the letters from [a] to [b] of line [n] are, from the left: more
  /// than one place when some of them are written from right to left.
  List<(double, double)> _spans(int n, int a, int b) {
    if (b <= a) return [];
    final l = _longAt(n);
    if (l == null) return _row(n).spans(a, b);
    final out = <(double, double)>[];
    for (var i = l.pieceOf(a); i < l.pieces && l.from[i] < b; i++) {
      final from = l.from[i], left = l.left[i];
      for (final (x, y) in _piece(
        n,
        l,
        i,
      ).spans(math.max(a, from) - from, math.min(b, l.from[i + 1]) - from)) {
        if (out.isNotEmpty && left + x - out.last.$2 < 0.5) {
          out.last = (out.last.$1, left + y);
        } else {
          out.add((left + x, left + y));
        }
      }
    }
    return out;
  }

  int _nearest(int n, double x) {
    final l = _longAt(n);
    if (l == null) return _row(n).offsetAt(x);
    final i = l.pieceAt(x);
    return l.from[i] + _piece(n, l, i).offsetAt(x - l.left[i]);
  }

  /// The letters of line [n] that are in sight, or more, as places in the
  /// text.
  (int, int) _seen(int n) => _inView[n] ??= () {
    final s = _b.startOf(n), l = _longAt(n);
    if (l == null) return (s, _b.endOf(n));
    final left = _w.across.pixels - 4;
    final last = l.pieceAt(left + textWidth + 4);
    return (s + l.from[l.pieceAt(left)], s + l.from[last + 1]);
  }();

  double _widthOf(int n) => _longAt(n)?.width ?? _row(n).width;

  /// Draws of line [n] what is between [left] and [right].
  void _draw(int n, Canvas canvas, Offset at, double left, double right) {
    final l = _longAt(n);
    if (l == null) {
      _row(n).paint(canvas, at);
      return;
    }
    for (var i = l.pieceAt(left); i < l.pieces && l.left[i] <= right; i++) {
      _piece(n, l, i).paint(canvas, at + Offset(l.left[i], 0));
    }
  }

  bool _coming = false;
  void _comeAgain() {
    if (_coming) return;
    _coming = true;
    SchedulerBinding.instance.addPostFrameCallback((_) {
      _coming = false;
      if (attached) markNeedsPaint();
    });
    SchedulerBinding.instance.scheduleFrame();
  }

  @override
  bool get sizedByParent => true;
  @override
  Size computeDryLayout(BoxConstraints c) => c.biggest;

  double _widest = 0;

  @override
  void performLayout() => _extents();

  void _extents() {
    final wide = math.max(
      // Tabs and wide letters take more than one place; the lines in sight
      // say how much.
      (_b.longest + 8) * _letter,
      _widest + 8 * _letter,
    );
    _w.down
      ..applyViewportDimension(size.height)
      ..applyContentDimensions(0, math.max(0, _b.lines * high - size.height));
    _w.across
      ..applyViewportDimension(size.width)
      ..applyContentDimensions(0, math.max(0, wide - textWidth));
  }

  // ---- places ----

  /// Where [offset] is in the whole text, in pixels.
  Offset placeOf(int offset) {
    final n = _b.lineAt(offset);
    return Offset(_xOf(n, offset - _b.startOf(n)), n * high);
  }

  /// The cursor at [offset], on the screen.
  Rect rectOf(int offset) {
    final p = placeOf(offset);
    return Rect.fromLTWH(
      p.dx - _w.across.pixels + _gutter + 4,
      p.dy - _w.down.pixels,
      2,
      high,
    );
  }

  int offsetAt(Offset at) {
    final y = at.dy + _w.down.pixels;
    final n = (y / high).floor().clamp(0, _b.lines - 1);
    // Above the first line is its start, below the last its end.
    if (y < 0) return 0;
    if (y >= _b.lines * high) return _b.text.length;
    return _b.startOf(n) + _nearest(n, at.dx - _gutter - 4 + _w.across.pixels);
  }

  /// The letter that is drawn at [at]; null: there is none.
  int? letterAt(Offset at) {
    final y = at.dy + _w.down.pixels;
    if (y < 0 || y >= _b.lines * high || at.dx < _gutter) return null;
    final n = y ~/ high, x = at.dx - _gutter - 4 + _w.across.pixels;
    if (x < 0 || x > _widthOf(n)) return null;
    final near = _b.startOf(n) + _nearest(n, x);
    // The nearest place may be behind the letter.
    return near > _b.startOf(n) && placeOf(near).dx > x ? near - 1 : near;
  }

  @override
  bool hitTestSelf(Offset position) => true;

  // ---- drawing ----

  @override
  void paint(PaintingContext context, Offset offset) {
    context.pushClipRect(needsCompositing, offset, Offset.zero & size, _paint);
  }

  void _paint(PaintingContext context, Offset o) {
    _frame.reset();
    _inView.clear();
    final canvas = context.canvas;
    final t = _w.tokens;
    final top = _w.down.pixels, left = _w.across.pixels;
    final first = math.max(0, top ~/ high);
    final last = math.min(_b.lines, ((top + size.height) / high).ceil());
    final here = _b.lineAt(_w.main.at);
    final x0 = o.dx + _gutter + 4 - left;

    canvas
      ..save()
      ..clipRect(Rect.fromLTWH(o.dx + _gutter, o.dy, textWidth, size.height));
    void over(int from, int to, Paint paint, {bool box = false}) {
      final a = math.max(first, _b.lineAt(from));
      final b = math.min(last - 1, _b.lineAt(to));
      for (var n = a; n <= b; n++) {
        final s = _b.startOf(n), e = _b.endOf(n);
        final (seen, unseen) = _seen(n);
        if (from > unseen || to < seen) continue;
        final spans = _spans(
          n,
          math.max(from, seen) - s,
          math.min(to, unseen) - s,
        );
        // A line end that is chosen shows as half a letter.
        if (to > e && unseen == e) {
          final x = _xOf(n, e - s);
          if (spans.isNotEmpty && (spans.last.$2 - x).abs() < 0.5) {
            spans.last = (spans.last.$1, x + _letter / 2);
          } else {
            spans.add((x, x + _letter / 2));
          }
        }
        for (final (x, y) in spans) {
          canvas.drawRect(
            Rect.fromLTRB(
              x0 + x,
              o.dy + n * high - top,
              x0 + y,
              o.dy + (n + 1) * high - top,
            ).deflate(box ? 0.5 : 0),
            paint,
          );
        }
      }
    }

    if (_w.beside?.at case final at? when at > first && at <= last) {
      canvas.drawRect(
        Rect.fromLTWH(
          o.dx + _gutter,
          o.dy + (at - 1) * high - top,
          textWidth,
          high,
        ),
        Paint()..color = t.focus.withValues(alpha: 0.14),
      );
    }
    if (first < last) {
      final from = _b.startOf(first), to = _b.endOf(last - 1);
      final edge = Paint()
        ..style = PaintingStyle.stroke
        ..color = t.review;
      final fill = Paint()..color = t.review.withValues(alpha: 0.22);
      for (
        var i = _firstAfter(_w.found.length, (i) => _w.found[i].$2 >= from);
        i < _w.found.length && _w.found[i].$1 <= to;
        i++
      ) {
        final (a, b) = _w.found[i];
        over(a, b, fill);
        // Told apart from what is chosen without colour.
        over(a, b, edge, box: true);
      }
      final chosen = Paint()..color = t.focus.withValues(alpha: 0.3);
      for (final c in _inSight(from, to)) {
        if (!c.isEmpty) over(c.start, c.end, chosen);
      }
      for (var n = first; n < last; n++) {
        _draw(
          n,
          canvas,
          Offset(x0, o.dy + n * high - top),
          left - 4,
          left + textWidth,
        );
      }
      _wrong(canvas, Offset(x0, o.dy - top), first, last);
      if (_w.making > 0) {
        final line = Paint()..color = t.ink;
        for (final c in _inSight(from, to)) {
          if (!_inSightAt(c.at, first, last)) continue;
          final y = o.dy + (_b.lineAt(c.at) + 1) * high - top - 2;
          final a = placeOf(math.max(0, c.at - _w.making)).dx;
          canvas.drawRect(
            Rect.fromLTRB(x0 + a, y, x0 + placeOf(c.at).dx, y + 1),
            line,
          );
        }
      }
      if (_w.focused && _w.shows.value) {
        final caret = Paint()..color = t.focus;
        for (final c in _inSight(from, to)) {
          if (!_inSightAt(c.at, first, last)) continue;
          final p = placeOf(c.at);
          canvas.drawRect(
            Rect.fromLTWH(x0 + p.dx - 1, o.dy + p.dy - top + 1, 2, high - 2),
            caret,
          );
        }
      }
    }
    canvas.restore();

    if (_w.beside case final b?) _beside(b, canvas, o, first, last, top);
    for (var n = first; n < last; n++) {
      final p = _number(n + 1, here: n == here);
      p.paint(
        canvas,
        Offset(o.dx + _gutter - 12 - p.width, o.dy + n * high - top),
      );
      p.dispose();
    }

    // A line wider than was thought makes room.
    var widest = 0.0;
    for (var n = first; n < last; n++) {
      widest = math.max(widest, _widthOf(n));
    }
    if (widest > _widest && widest > _b.longest * _letter) {
      _widest = widest;
      SchedulerBinding.instance.addPostFrameCallback((_) {
        if (attached) markNeedsLayout();
      });
    }
    _tidy();
  }

  /// Where the program is to stop, and where it is. Told apart by shape: a
  /// disc stops always, a diamond only when something holds, a ring never.
  void _beside(
    Beside b,
    Canvas canvas,
    Offset o,
    int first,
    int last,
    double top,
  ) {
    final t = _w.tokens;
    if (b.at case final at? when at - 1 >= first && at - 1 < last) {
      final r = high * 0.26;
      final y = o.dy + (at - 0.5) * high - top, x = o.dx + 3;
      final path = Path()
        ..addPolygon([
          Offset(x, y - r * 0.6),
          Offset(x + 7, y - r * 0.6),
          Offset(x + 7, y - r * 1.4),
          Offset(x + 15, y),
          Offset(x + 7, y + r * 1.4),
          Offset(x + 7, y + r * 0.6),
          Offset(x, y + r * 0.6),
        ], true);
      canvas
        ..drawPath(path, Paint()..color = b.top ? t.focus : t.panel)
        ..drawPath(
          path,
          Paint()
            ..color = b.top ? t.panel : t.focus
            ..style = PaintingStyle.stroke,
        );
    }
    for (final MapEntry(key: line, value: dot) in b.dots.entries) {
      final n = line - 1;
      if (n < first || n >= last) continue;
      final c = Offset(o.dx + 4 + 7, o.dy + (n + 0.5) * high - top);
      // Beside the arrow it is smaller, and still there.
      final r = high * (line == b.at ? 0.14 : 0.26);
      final p = Paint()
        ..color = t.error
        ..strokeWidth = 1.5
        ..style = dot == Dot.never ? PaintingStyle.stroke : PaintingStyle.fill;
      if (dot == Dot.only) {
        canvas.drawPath(
          Path()..addPolygon([
            c.translate(0, -r * 1.25),
            c.translate(r * 1.25, 0),
            c.translate(0, r * 1.25),
            c.translate(-r * 1.25, 0),
          ], true),
          p,
        );
      } else {
        canvas.drawCircle(c, r, p);
      }
    }
  }

  /// Lines under what is wrong, told apart without colour too: a wave for an
  /// error, strokes for a warning, dots for a note.
  void _wrong(Canvas canvas, Offset o, int first, int last) {
    final from = _b.startOf(first), to = _b.endOf(last - 1);
    final t = _w.tokens;
    // They may lie in one another, so an early one can reach far.
    for (final (a, b, bad) in _w.wrong) {
      if (a > to) break;
      if (b < from) continue;
      final paint = Paint()
        ..style = PaintingStyle.stroke
        ..strokeWidth = bad == Bad.error ? 1.4 : 1.2
        ..color = switch (bad) {
          Bad.error => t.error,
          Bad.warning => t.review,
          Bad.note => t.muted,
        };
      final z = math.min(last - 1, _b.lineAt(b));
      for (var n = math.max(first, _b.lineAt(a)); n <= z; n++) {
        final s = _b.startOf(n);
        final (seen, unseen) = _seen(n);
        final y = o.dy + (n + 1) * high - 1.5;
        for (final (l, r) in _spans(
          n,
          math.max(a, seen) - s,
          math.min(b, unseen) - s,
        )) {
          final path = Path();
          final step = bad == Bad.error
              ? 2.5
              : (bad == Bad.warning ? 6.0 : 4.0);
          final end = o.dx + math.max(r, l + _letter);
          var x = o.dx + l, up = true;
          path.moveTo(x, y);
          while (x < end) {
            final next = math.min(end, x + step);
            if (bad == Bad.error) {
              path.lineTo(next, up ? y - 2 : y + 0.5);
              up = !up;
            } else {
              path
                ..moveTo(x, y)
                ..lineTo(math.min(end, x + (bad == Bad.warning ? 4 : 1.2)), y);
            }
            x = next;
          }
          canvas.drawPath(path, paint);
        }
      }
    }
  }

  TextPainter _number(int n, {required bool here}) => TextPainter(
    text: TextSpan(
      text: '$n',
      style: _w.style.copyWith(
        color: here && _w.focused ? _w.tokens.ink : _w.tokens.muted,
      ),
    ),
    strutStyle: _strut,
    textDirection: TextDirection.ltr,
  )..layout();

  static int _firstAfter(int length, bool Function(int) after) {
    var a = 0, b = length;
    while (a < b) {
      final m = (a + b) >> 1;
      after(m) ? b = m : a = m + 1;
    }
    return a;
  }

  bool _inSightAt(int at, int first, int last) {
    final n = _b.lineAt(at);
    if (n < first || n >= last) return false;
    final (from, to) = _seen(n);
    return at >= from && at <= to;
  }

  Iterable<Cursor> _inSight(int from, int to) sync* {
    final all = _w.cursors;
    for (
      var i = _firstAfter(all.length, (i) => all[i].end >= from);
      i < all.length && all[i].start <= to;
      i++
    ) {
      yield all[i];
    }
  }

  // ---- for who does not see it ----

  /// The part of the text that a screen reader gets.
  (int, int) get _read {
    if (_b.text.length <= readWhole || !hasSize) return (0, _b.text.length);
    final first = (_w.down.pixels ~/ high).clamp(0, _b.lines - 1);
    final last = math.min(_b.lines - 1, first + linesInSight);
    final from = _seen(first).$1, to = _seen(last).$2;
    if (to - from <= readWhole) return (from, to);
    // A packed line among them: the part in sight of the one with the cursor.
    final (a, b) = _seen(_b.lineAt(_w.main.at).clamp(first, last));
    return (a, math.min(b, a + readWhole));
  }

  @override
  void describeSemanticsConfiguration(SemanticsConfiguration config) {
    super.describeSemanticsConfiguration(config);
    final (from, to) = _read;
    final c = _w.main;
    config
      ..isTextField = true
      ..isMultiline = true
      ..isFocused = _w.focused
      ..textDirection = TextDirection.ltr
      ..value = _b.text.substring(from, to)
      ..textSelection = TextSelection(
        baseOffset: c.base.clamp(from, to) - from,
        extentOffset: c.at.clamp(from, to) - from,
      )
      ..onTap = _w.onFocus
      ..onSetSelection = (s) {
        final (from, to) = _read;
        _b.place([
          Cursor(
            _b.whole((from + s.baseOffset).clamp(from, to)),
            _b.whole((from + s.extentOffset).clamp(from, to)),
          ),
        ]);
      }
      ..onSetText = (s) {
        final (from, to) = _read;
        // A file has one kind of line end here, unless it came with two.
        if (!_b.text.contains('\r\n')) s = s.replaceAll('\r\n', '\n');
        _b.setText(_b.text.replaceRange(from, to, s));
      };
  }
}
