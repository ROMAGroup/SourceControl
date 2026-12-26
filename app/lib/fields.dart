// Text boxes. Plain Flutter widgets, as everywhere in this app.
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
    this.minLines,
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
  final int? minLines;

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
          minLines: widget.minLines,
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
    this.lines = 1,
    this.formatters = const [],
    this.wish = 0,
  });
  final String id, label, text;

  /// What may come into it at all.
  final List<TextInputFormatter> formatters;

  /// Another number than before: write here now, over what it holds.
  final int wish;

  /// How tall it grows. With more than one, Enter starts a new line and
  /// Ctrl+Enter submits.
  final int lines;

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
    if (widget.wish > 0) _write();
  }

  void _write() => WidgetsBinding.instance.addPostFrameCallback((_) {
    if (!mounted) return;
    _focus.requestFocus();
    _text.selection = TextSelection(
      baseOffset: 0,
      extentOffset: _text.text.length,
    );
  });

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
    if (old.wish != widget.wish) _write();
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
          // A screen reader presses it to start writing.
          onTap: _focus.requestFocus,
          child: CallbackShortcuts(
            bindings: {
              if (widget.lines > 1)
                for (final mac in [false, true])
                  SingleActivator(
                    LogicalKeyboardKey.enter,
                    control: !mac,
                    meta: mac,
                    includeRepeats: false,
                  ): () =>
                      widget.onSubmit?.call(),
            },
            // The edge around the text is part of the box: a press there is
            // for it, not outside it.
            child: TextFieldTapRegion(
              child: GestureDetector(
                excludeFromSemantics: true,
                behavior: HitTestBehavior.opaque,
                onTap: _focus.requestFocus,
                child: MouseRegion(
                  cursor: SystemMouseCursors.text,
                  child: Container(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 8,
                      vertical: 6,
                    ),
                    decoration: BoxDecoration(
                      color: t.panel,
                      border: Border.all(
                        color: _focus.hasFocus ? t.focus : t.edge,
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
                          lines: widget.lines,
                          minLines: 1,
                          obscure: widget.obscure,
                          onSubmit: widget.lines > 1 ? null : widget.onSubmit,
                          formatters: widget.formatters,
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
              ),
            ),
          ),
        ),
      ],
    );
  }
}
