// Text boxes: one for a word or a line, and the code editor. Plain Flutter
// widgets, as everywhere in this app.
import 'dart:math' as math;

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'theme.dart';

/// Editable text that the mouse can place the cursor and select in.
class EditBox extends StatefulWidget {
  const EditBox({
    super.key,
    required this.controller,
    required this.focus,
    required this.style,
    this.strut,
    this.lines,
    this.fill = false,
    this.obscure = false,
    this.scroll,
    this.onSubmit,
    this.formatters = const [],
  });
  final TextEditingController controller;
  final FocusNode focus;
  final TextStyle style;
  final StrutStyle? strut;

  /// How many lines it shows; `null`: as many as there are.
  final int? lines;

  /// Fill the space there is.
  final bool fill;
  final bool obscure;
  final ScrollController? scroll;
  final VoidCallback? onSubmit;
  final List<TextInputFormatter> formatters;

  @override
  State<EditBox> createState() => _EditBoxState();
}

class _EditBoxState extends State<EditBox>
    implements TextSelectionGestureDetectorBuilderDelegate {
  @override
  final editableTextKey = GlobalKey<EditableTextState>();
  @override
  bool get forcePressEnabled => false;
  @override
  bool get selectionEnabled => true;
  late final _gestures = TextSelectionGestureDetectorBuilder(delegate: this);

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return _gestures.buildGestureDetector(
      behavior: HitTestBehavior.translucent,
      child: MouseRegion(
        cursor: SystemMouseCursors.text,
        child: EditableText(
          key: editableTextKey,
          rendererIgnoresPointer: true,
          controller: widget.controller,
          focusNode: widget.focus,
          style: widget.style,
          strutStyle: widget.strut,
          cursorColor: t.focus,
          backgroundCursorColor: t.muted,
          selectionColor: t.focus.withValues(alpha: 0.25),
          maxLines: widget.lines,
          expands: widget.fill,
          obscureText: widget.obscure,
          autocorrect: false,
          enableSuggestions: false,
          scrollController: widget.scroll,
          inputFormatters: widget.formatters,
          onSubmitted: widget.onSubmit == null
              ? null
              : (_) => widget.onSubmit!(),
          // Keep the cursor here after Enter.
          onEditingComplete: () {},
        ),
      ),
    );
  }
}

/// A box for a few words, with its name above it.
class Field extends StatefulWidget {
  const Field({
    super.key,
    required this.id,
    required this.label,
    required this.text,
    required this.onChanged,
    this.onSubmit,
    this.obscure = false,
    this.code = false,
    this.showLabel = true,
    this.hint,
  });
  final String id, label, text;

  /// What an empty box says, instead of [label].
  final String? hint;
  final ValueChanged<String> onChanged;
  final VoidCallback? onSubmit;

  /// Nobody reads over the shoulder.
  final bool obscure;
  final bool code;

  /// Without: the label is what an empty box says.
  final bool showLabel;

  @override
  State<Field> createState() => _FieldState();
}

class _FieldState extends State<Field> {
  // With a cursor from the start: only then does undo know this text.
  late final _text = TextEditingController.fromValue(
    TextEditingValue(
      text: widget.text,
      selection: TextSelection.collapsed(offset: widget.text.length),
    ),
  );
  final _focus = FocusNode();

  @override
  void initState() {
    super.initState();
    _text.addListener(() {
      if (_text.text != widget.text) widget.onChanged(_text.text);
    });
    _focus.addListener(() => setState(() {}));
  }

  @override
  void didUpdateWidget(Field old) {
    super.didUpdateWidget(old);
    // Whoever owns the text changed it. After this frame: the controller
    // tells its listeners at once.
    if (_text.text != widget.text) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _text.text != widget.text) {
          _text.value = TextEditingValue(
            text: widget.text,
            selection: TextSelection.collapsed(offset: widget.text.length),
          );
        }
      });
    }
  }

  @override
  void dispose() {
    _text.dispose();
    _focus.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (widget.showLabel)
          ExcludeSemantics(
            child: Padding(
              padding: const EdgeInsets.only(bottom: 4),
              child: Text(
                widget.label,
                style: TextStyle(color: t.muted, fontSize: 12),
              ),
            ),
          ),
        Semantics(
          identifier: widget.id,
          label: widget.label,
          child: Container(
            padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 6),
            decoration: BoxDecoration(
              color: t.panel,
              border: Border.all(
                color: _focus.hasFocus ? t.focus : t.line,
                width: 2,
              ),
              borderRadius: BorderRadius.circular(6),
            ),
            child: Stack(
              children: [
                if (!widget.showLabel && widget.text.isEmpty)
                  ExcludeSemantics(
                    child: Text(
                      widget.hint ?? widget.label,
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: t.muted),
                    ),
                  ),
                EditBox(
                  controller: _text,
                  focus: _focus,
                  lines: 1,
                  obscure: widget.obscure,
                  onSubmit: widget.onSubmit,
                  style: TextStyle(
                    color: t.ink,
                    fontSize: widget.code ? 13 : 14,
                    fontFamily: widget.code ? mono : null,
                  ),
                ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// Longer files are shown in one colour: finding words again at each key
/// would make typing lag.
const colouredMax = 60000;

const _words = {
  'abstract', 'as', 'async', 'await', 'break', 'case', 'catch', 'class', //
  'const', 'continue', 'crate', 'def', 'default', 'do', 'dyn', 'elif', 'else',
  'enum', 'export', 'extends', 'extern', 'false', 'final', 'finally', 'fn',
  'for', 'from', 'func', 'function', 'go', 'if', 'impl', 'implements', 'import',
  'in', 'interface', 'is', 'let', 'loop', 'match', 'mod', 'move', 'mut',
  'namespace', 'new', 'nil', 'None', 'not', 'null', 'or', 'override', 'package',
  'pass', 'private', 'protected', 'pub', 'public', 'raise', 'ref', 'required',
  'return', 'self', 'Self', 'static', 'struct', 'super', 'switch', 'template',
  'this', 'throw', 'trait', 'true', 'True', 'False', 'try', 'type', 'typedef',
  'typename', 'union', 'unsafe', 'use', 'using', 'var', 'virtual', 'void',
  'where', 'while', 'with', 'yield',
};

RegExp? _parts(String path) {
  final name = path.split('/').last;
  final end = name.contains('.') ? name.split('.').last.toLowerCase() : name;
  final remark = switch (end) {
    'rs' ||
    'dart' ||
    'js' ||
    'ts' ||
    'jsx' ||
    'tsx' ||
    'mjs' ||
    'c' ||
    'h' ||
    'cc' ||
    'cpp' ||
    'hpp' ||
    'cs' ||
    'java' ||
    'kt' ||
    'go' ||
    'swift' ||
    'json' ||
    'jsonc' ||
    'css' ||
    'scss' ||
    'glsl' ||
    'wgsl' ||
    'hlsl' => r'//[^\n]*|/\*[\s\S]*?\*/',
    'py' ||
    'sh' ||
    'bash' ||
    'toml' ||
    'yaml' ||
    'yml' ||
    'rb' ||
    'cfg' ||
    'ini' ||
    'Makefile' ||
    'Dockerfile' ||
    'cmake' ||
    'ps1' ||
    'sc-env' ||
    'sc-visibility' ||
    'sc-governance' ||
    'gitignore' => r'#[^\n]*',
    'lua' || 'sql' => r'--[^\n]*',
    _ => null,
  };
  if (remark == null) return null;
  // In Rust a quote also names a lifetime.
  final single = end == 'rs' ? r"'(?:\\.|[^'\\\n])'" : r"'(?:\\.|[^'\\\n])*'";
  return RegExp(
    '($remark)|("(?:\\\\.|[^"\\\\])*"|$single)|'
    r'\b(\d[\w.]*)\b|\b([A-Za-z_]\w*)\b',
  );
}

/// The parts of [text] that have a colour, in order: start, end, and what
/// it is (`remark`, `text`, `number` or `word`).
@visibleForTesting
List<(int, int, String)> codeParts(String path, String text) {
  final re = text.length > colouredMax ? null : _parts(path);
  if (re == null) return const [];
  return [
    for (final m in re.allMatches(text))
      if (m[1] != null)
        (m.start, m.end, 'remark')
      else if (m[2] != null)
        (m.start, m.end, 'text')
      else if (m[3] != null)
        (m.start, m.end, 'number')
      else if (_words.contains(m[4]))
        (m.start, m.end, 'word'),
  ];
}

/// The text of a file, coloured by what its parts are.
class CodeController extends TextEditingController {
  CodeController({super.text});
  String path = '';
  (String, String, bool, TextSpan)? _made;

  @override
  TextSpan buildTextSpan({
    required BuildContext context,
    TextStyle? style,
    required bool withComposing,
  }) {
    if (withComposing && value.isComposingRangeValid) {
      // Someone writes with an input method; it marks its own part.
      return super.buildTextSpan(
        context: context,
        style: style,
        withComposing: withComposing,
      );
    }
    final t = Tokens.of(context);
    if (_made case (final p, final x, final dark, final s)
        when p == path && x == text && dark == t.isDark) {
      return s;
    }
    final spans = <TextSpan>[];
    var at = 0;
    for (final (from, to, what) in codeParts(path, text)) {
      if (from > at) spans.add(TextSpan(text: text.substring(at, from)));
      spans.add(
        TextSpan(
          text: text.substring(from, to),
          style: TextStyle(
            color: switch (what) {
              'remark' => t.muted,
              'text' => t.codeText,
              'number' => t.codeNumber,
              _ => t.codeWord,
            },
          ),
        ),
      );
      at = to;
    }
    if (at < text.length) spans.add(TextSpan(text: text.substring(at)));
    final s = TextSpan(style: style, children: spans);
    _made = (path, text, t.isDark, s);
    return s;
  }
}

/// A new line starts where the one before it did.
class _KeepIndent extends TextInputFormatter {
  @override
  TextEditingValue formatEditUpdate(TextEditingValue old, TextEditingValue v) {
    final at = v.selection.baseOffset;
    if (!v.selection.isCollapsed ||
        !old.selection.isValid ||
        at != old.selection.start + 1 ||
        at < 1 ||
        v.text[at - 1] != '\n' ||
        v.text.length != old.text.length - old.selection.end + at) {
      return v;
    }
    final from = v.text.lastIndexOf('\n', math.max(0, at - 2)) + 1;
    if (from > at - 1) return v;
    final gap = RegExp(r'[ \t]*')
        .matchAsPrefix(v.text.substring(from, at - 1))![0]!;
    return TextEditingValue(
      text: v.text.replaceRange(at, at, gap),
      selection: TextSelection.collapsed(offset: at + gap.length),
    );
  }
}

/// What Tab writes in a file: what its lines already start with.
@visibleForTesting
String indentOf(String text) {
  final m = RegExp(r'^(\t| {2,8})(?=\S)', multiLine: true).firstMatch(text);
  return m?[1] ?? '    ';
}

/// The code editor: numbered lines that do not wrap.
class CodeEditor extends StatefulWidget {
  const CodeEditor({
    super.key,
    required this.path,
    required this.text,
    required this.onChanged,
    this.line,
  });
  final String path, text;
  final ValueChanged<String> onChanged;

  /// Go to this line (counted from 1); the number tells one wish from the
  /// next.
  final (int line, int wish)? line;

  @override
  State<CodeEditor> createState() => _CodeEditorState();
}

class _CodeEditorState extends State<CodeEditor> {
  static const _size = 13.0, _height = 20.0;
  final _text = CodeController();
  final _focus = FocusNode();
  final _down = ScrollController();
  final _across = ScrollController();
  (int, int)? _went;

  @override
  void initState() {
    super.initState();
    _text
      ..path = widget.path
      // With a cursor from the start: only then does undo know this text.
      ..value = TextEditingValue(
        text: widget.text,
        selection: const TextSelection.collapsed(offset: 0),
      )
      ..addListener(() {
        if (_text.text != widget.text) widget.onChanged(_text.text);
      });
    _focus
      ..addListener(() => setState(() {}))
      ..onKeyEvent = _key;
    _goto();
  }

  @override
  void didUpdateWidget(CodeEditor old) {
    super.didUpdateWidget(old);
    _text.path = widget.path;
    if (_text.text != widget.text) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (!mounted || _text.text == widget.text) return;
        final at = _text.selection.baseOffset;
        _text.value = TextEditingValue(
          text: widget.text,
          selection: TextSelection.collapsed(
            offset: at.clamp(0, widget.text.length),
          ),
        );
      });
    }
    _goto();
  }

  void _goto() {
    final to = widget.line;
    if (to == null || to == _went) return;
    _went = to;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) return;
      var at = 0;
      for (var n = 1; n < to.$1; n++) {
        final e = widget.text.indexOf('\n', at);
        if (e < 0) break;
        at = e + 1;
      }
      final end = widget.text.indexOf('\n', at);
      _text.selection = TextSelection(
        baseOffset: at,
        extentOffset: end < 0 ? widget.text.length : end,
      );
      _focus.requestFocus();
      if (_down.hasClients) {
        final p = _down.position;
        _down.jumpTo(
          ((to.$1 - 1) * _height - p.viewportDimension / 3).clamp(
            0,
            math.max(0, p.maxScrollExtent),
          ),
        );
      }
    });
  }

  /// Tab writes; Shift+Tab leaves, so the keyboard is never stuck here.
  KeyEventResult _key(FocusNode node, KeyEvent e) {
    if (e is KeyUpEvent ||
        e.logicalKey != LogicalKeyboardKey.tab ||
        HardwareKeyboard.instance.isShiftPressed ||
        HardwareKeyboard.instance.isControlPressed ||
        !_text.selection.isValid) {
      return KeyEventResult.ignored;
    }
    final s = _text.selection;
    final by = indentOf(_text.text);
    _text.value = TextEditingValue(
      text: _text.text.replaceRange(s.start, s.end, by),
      selection: TextSelection.collapsed(offset: s.start + by.length),
    );
    return KeyEventResult.handled;
  }

  @override
  void dispose() {
    _text.dispose();
    _focus.dispose();
    _down.dispose();
    _across.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final style = TextStyle(
      color: t.ink,
      fontFamily: mono,
      fontSize: _size,
      height: _height / _size,
    );
    var longest = 0, lines = 1, from = 0;
    for (;;) {
      final e = widget.text.indexOf('\n', from);
      final end = e < 0 ? widget.text.length : e;
      longest = math.max(longest, end - from);
      if (e < 0) break;
      lines++;
      from = e + 1;
    }
    final one = TextPainter(
      text: TextSpan(text: '0' * 10, style: style),
      textDirection: TextDirection.ltr,
    )..layout();
    final wide = one.width / 10;
    one.dispose();
    final gutter = wide * math.max(3, '$lines'.length) + 20;
    return Semantics(
      identifier: 'editor',
      label: 'Text of ${widget.path}',
      child: DecoratedBox(
        decoration: BoxDecoration(
          color: t.panel,
          border: Border.all(
            color: _focus.hasFocus ? t.focus : const Color(0x00000000),
            width: 2,
          ),
        ),
        child: Row(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            SizedBox(
              width: gutter,
              child: ExcludeSemantics(
                child: ClipRect(
                  child: CustomPaint(
                    painter: _Numbers(
                      _down,
                      lines,
                      _height,
                      style.copyWith(color: t.muted),
                    ),
                  ),
                ),
              ),
            ),
            Expanded(
              child: LayoutBuilder(
                builder: (context, box) => RawScrollbar(
                  controller: _across,
                  thumbColor: t.muted.withValues(alpha: 0.5),
                  child: SingleChildScrollView(
                    controller: _across,
                    scrollDirection: Axis.horizontal,
                    child: SizedBox(
                      // Tabs and wide letters take more than one place.
                      width: math.max(box.maxWidth, (longest * 1.1 + 8) * wide),
                      child: RawScrollbar(
                        controller: _down,
                        thumbColor: t.muted.withValues(alpha: 0.5),
                        child: EditBox(
                          controller: _text,
                          focus: _focus,
                          fill: true,
                          scroll: _down,
                          formatters: [_KeepIndent()],
                          strut: const StrutStyle(
                            fontFamily: mono,
                            fontSize: _size,
                            height: _height / _size,
                            forceStrutHeight: true,
                          ),
                          style: style,
                        ),
                      ),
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
}

/// The numbers of the lines in sight.
class _Numbers extends CustomPainter {
  _Numbers(this.scroll, this.lines, this.height, this.style)
    : super(repaint: scroll);
  final ScrollController scroll;
  final int lines;
  final double height;
  final TextStyle style;

  @override
  void paint(Canvas canvas, Size size) {
    final top = scroll.hasClients ? scroll.offset : 0.0;
    final last = math.min(lines, ((top + size.height) / height).ceil());
    for (var n = math.max(0, top ~/ height); n < last; n++) {
      final p = TextPainter(
        text: TextSpan(text: '${n + 1}', style: style),
        textDirection: TextDirection.ltr,
      )..layout();
      p.paint(canvas, Offset(size.width - 12 - p.width, n * height - top));
      p.dispose();
    }
  }

  @override
  bool shouldRepaint(_Numbers old) =>
      old.lines != lines || old.style != style || old.scroll != scroll;
}
