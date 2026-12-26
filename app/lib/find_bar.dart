// The editor with its Find bar, and the keys that lead there.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'debug_view.dart';
import 'editing.dart';
import 'editor.dart';
import 'editors.dart';
import 'fields.dart';
import 'language_model.dart';
import 'language_view.dart';
import 'parts.dart';
import 'theme.dart';

/// Ctrl+F finds and Ctrl+H replaces; F3 goes on, with Shift back.
Map<ShortcutActivator, VoidCallback> _keys(
  Editors of, {
  required bool inText,
}) => {
  for (final mac in [false, true]) ...{
    SingleActivator(LogicalKeyboardKey.keyF, control: !mac, meta: mac): of.open,
    SingleActivator(LogicalKeyboardKey.keyH, control: !mac, meta: mac): () =>
        of.open(replace: true),
  },
  ...languageKeys(of.language, inText: inText),
  ...debugKeys(of.debug, inText: inText),
  const SingleActivator(LogicalKeyboardKey.f3): of.next,
  const SingleActivator(LogicalKeyboardKey.f3, shift: true): () =>
      of.next(back: true),
};

/// The file on screen.
class EditorBox extends StatefulWidget {
  const EditorBox({super.key, required this.of, this.line});
  final Editors of;
  final Wish? line;

  @override
  State<EditorBox> createState() => _EditorBoxState();
}

class _EditorBoxState extends State<EditorBox> {
  final _editor = FocusNode();
  final _over = OverlayPortalController();
  LanguageHelp? _help;

  /// Wishes to write in the Find bar from before this was on the screen were
  /// for another time.
  late final _old = widget.of.finder.wish;
  late final bool Function() _writing = () => _editor.hasFocus;
  late final void Function() _write = _editor.requestFocus;

  @override
  void initState() {
    super.initState();
    HardwareKeyboard.instance.addHandler(_key);
    widget.of.language.addListener(_popup);
    _editor.addListener(_left);
  }

  /// What is shown at a letter goes when the keyboard leaves the text.
  void _left() {
    if (!_editor.hasFocus && widget.of.language.popup is! About) {
      widget.of.language.close();
    }
  }

  /// What is shown at a letter needs a place over everything while there is
  /// something.
  void _popup() {
    final some = widget.of.language.popup != null;
    if (some != _over.isShowing) some ? _over.show() : _over.hide();
  }

  /// The keys above work wherever the keyboard is while a file is shown, and
  /// also when it is nowhere, as after a file was opened with the mouse.
  bool _key(KeyEvent e) {
    if (e is KeyUpEvent) return false;
    for (final MapEntry(key: k, value: act) in _keys(
      widget.of,
      inText:
          primaryFocus?.context
              ?.findAncestorWidgetOfExactType<EditableText>() ==
          null,
    ).entries) {
      if (k.accepts(e, HardwareKeyboard.instance)) {
        act();
        return true;
      }
    }
    return false;
  }

  @override
  void dispose() {
    HardwareKeyboard.instance.removeHandler(_key);
    // It would be there, unseen, when this is on the screen again.
    widget.of.language
      ..removeListener(_popup)
      ..drop();
    if (widget.of.writing == _writing) {
      widget.of.writing = () => false;
      widget.of.write = () {};
    }
    _editor.dispose();
    super.dispose();
  }

  void _close() {
    widget.of.close();
    _editor.requestFocus();
  }

  @override
  Widget build(BuildContext context) {
    final of = widget.of
      ..writing = _writing
      ..write = _write;
    final old = _old;
    final b = of.buffer;
    if (b == null) return const SizedBox();
    final help = _help?.buffer == b
        ? _help!
        : _help = LanguageHelp(of.language, b);
    final text = GlobalObjectKey<CodeEditorState>(b);
    return ListenableBuilder(
      listenable: Listenable.merge([of.finder, of.language, of.debug]),
      builder: (context, _) => LayoutBuilder(
        builder: (context, box) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            if (of.finder.isOpen)
              // In a small window it scrolls, and leaves room for the text.
              ConstrainedBox(
                constraints: BoxConstraints(maxHeight: box.maxHeight / 2),
                child: SingleChildScrollView(
                  child: _Bar(
                    of: of,
                    wish: of.finder.wish - old,
                    onClose: _close,
                  ),
                ),
              ),
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: box.maxHeight / 2),
              child: SingleChildScrollView(child: LanguageBar(of: of.language)),
            ),
            Expanded(
              child: CallbackShortcuts(
                bindings: {
                  // When the text has nothing left to do with it.
                  if (of.finder.isOpen)
                    const SingleActivator(LogicalKeyboardKey.escape): _close,
                },
                child: OverlayPortal(
                  controller: _over,
                  overlayChildBuilder: (context) => LanguagePopup(
                    of: of.language,
                    help: help,
                    placeOf: (at) => text.currentState?.placeOf(at),
                  ),
                  child: CodeEditor(
                    key: text,
                    buffer: b,
                    line: widget.line,
                    found: of.finder.found,
                    focus: _editor,
                    help: help,
                    beside: besideOf(of.debug, b.path, locked: b.locked),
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

class _Bar extends StatelessWidget {
  const _Bar({required this.of, required this.wish, required this.onClose});
  final Editors of;
  final int wish;
  final VoidCallback onClose;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final f = of.finder;
    final some = f.some;
    final bad = f.wrong != null || (f.found.isEmpty && !f.looking);
    Widget box(Widget child) => ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 260),
      child: child,
    );
    Widget toggle(String text, String id, bool on) => Semantics(
      toggled: on,
      child: Btn(
        on ? '✓ $text' : text,
        id: id,
        label: text,
        on: on,
        onPressed: () => of.toggle(id),
      ),
    );
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.escape): onClose,
        const SingleActivator(LogicalKeyboardKey.enter, shift: true): () =>
            of.next(back: true),
      },
      child: Container(
        decoration: BoxDecoration(
          border: Border(top: BorderSide(color: t.line)),
        ),
        padding: const EdgeInsets.fromLTRB(12, 6, 8, 6),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Wrap(
              spacing: 4,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                box(
                  Field(
                    id: 'find-text',
                    label: 'Find in this file',
                    showLabel: false,
                    code: true,
                    text: f.wanted.what,
                    wish: wish,
                    onChanged: of.type,
                    onSubmit: of.next,
                  ),
                ),
                Btn(
                  'Previous',
                  id: 'find-previous',
                  onPressed: some ? () => of.next(back: true) : null,
                ),
                Btn('Next', id: 'find-next', onPressed: some ? of.next : null),
                if (f.words.isNotEmpty)
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 4),
                    child: Semantics(
                      liveRegion: true,
                      child: Text(
                        f.words,
                        style: TextStyle(color: bad ? t.review : t.muted),
                      ),
                    ),
                  ),
                Btn(
                  'A cursor at each',
                  id: 'find-cursors',
                  onPressed: some ? of.cursors : null,
                ),
                toggle('Same capitals', 'find-case', f.wanted.sameCase),
                toggle('Whole words', 'find-words', f.wanted.words),
                toggle('Pattern', 'find-pattern', f.wanted.pattern),
                if (!f.replaces)
                  Btn(
                    'Replace…',
                    id: 'find-replace',
                    onPressed: () => of.open(replace: true),
                  ),
                Btn('Close Find', id: 'find-close', onPressed: onClose),
              ],
            ),
            if (f.replaces)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    box(
                      Field(
                        id: 'replace-text',
                        label: 'Replace with',
                        showLabel: false,
                        code: true,
                        text: f.to,
                        onChanged: of.typeTo,
                        onSubmit: of.replace,
                      ),
                    ),
                    Btn(
                      'Replace',
                      id: 'replace',
                      onPressed: some ? of.replace : null,
                    ),
                    Btn(
                      'Replace all',
                      id: 'replace-all',
                      onPressed: some ? of.replaceAll : null,
                    ),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}
