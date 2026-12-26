// The files that are open for writing, and finding in them: what the Code
// screen has of the editor, apart from widgets.
import 'package:flutter/widgets.dart' show FocusScopeNode, primaryFocus;

import 'code_model.dart';
import 'debug_model.dart';
import 'editing.dart';
import 'finder.dart';
import 'language_model.dart';
import 'model.dart';

class Editors {
  Editors(this._of, {required this.emit});
  final CodeModel _of;
  final void Function(String event, Map<String, Object?> data) emit;
  final finder = Search();

  /// Whether the keyboard writes in the text now.
  bool Function() writing = () => false;
  final _buffers = <Doc, Buffer>{};

  /// What each held when it was last the same as its file here.
  final _same = <Doc, String>{};

  void dispose() {
    finder.dispose();
    for (final b in _buffers.values) {
      b.dispose();
    }
  }

  Languages get language => _of.language;
  Debugging get debug => _of.debug;

  /// What is written in the file on screen; null when none is.
  Buffer? get buffer {
    final d = _of.doc;
    _buffers.removeWhere((k, b) {
      final gone = !identical(_of.docs[k.path], k);
      // Its editor may still be on the screen until the next frame.
      if (gone) {
        finder.follow(null);
        _same.remove(k);
      }
      return gone;
    });
    if (d == null) return null;
    final b = _buffers.putIfAbsent(d, () {
      final b = Buffer(d.path, d.text, locked: d.outside);
      b.addListener(() {
        if (!identical(_of.doc, d)) return;
        // Someone else's text came in, and this was written in the one from
        // before: the person says which it is to be.
        if (_same[d] case final was? when was != d.text && b.text != d.text) {
          d.moved = true;
        }
        _same[d] = b.text;
        _of.type(b.text);
      });
      return b;
    });
    // Read again from the disk, or taken back.
    b.follow(d.text);
    _same[d] = d.text;
    finder.follow(b);
    return b;
  }

  // ---- what is pressed ----

  void _did(String id) => emit('action', {'id': id});

  void open({bool replace = false}) {
    if (buffer == null) return;
    _did(replace ? 'find-replace' : 'find-here');
    // What is written in the Find bar stays when it is open already.
    finder.open(replace: replace, take: !finder.isOpen || writing());
  }

  void close() {
    _did('find-close');
    finder.close();
  }

  /// The keyboard is nowhere, as after a button was pressed with the mouse.
  bool get _idle => primaryFocus is FocusScopeNode;

  /// Shows where the keyboard writes: in the text.
  void Function() write = () {};

  Future<void> next({bool back = false}) {
    if (_idle) write();
    if (!finder.isOpen) {
      if (buffer == null) return Future.value();
      // On with what was looked for last: the keyboard stays in the text.
      finder.open(take: false, write: finder.wanted.what.isEmpty);
    }
    _did(back ? 'find-previous' : 'find-next');
    return finder.go(back: back);
  }

  void cursors() {
    _did('find-cursors');
    finder.chooseAll();
    write();
  }

  void replace() {
    _did('replace');
    finder.replace();
    if (_idle) write();
  }

  void replaceAll() {
    _did('replace-all');
    finder.replaceAll();
    // Ctrl+Z works there.
    write();
  }

  void toggle(String id) {
    _did(id);
    if (_idle) finder.wish++;
    final w = finder.wanted;
    if (id == 'find-pattern') {
      finder.turn();
      return;
    }
    finder.want(
      Wanted(
        w.what,
        sameCase: w.sameCase != (id == 'find-case'),
        words: w.words != (id == 'find-words'),
        pattern: w.pattern,
      ),
    );
  }

  void type(String what) {
    final w = finder.wanted;
    if (what == w.what) return;
    finder.want(
      Wanted(what, sameCase: w.sameCase, words: w.words, pattern: w.pattern),
    );
  }

  void typeTo(String to) => finder.to = to;

  // ---- for agents ----

  List<Control> controls() {
    final f = finder;
    if (_of.doc == null) return const [];
    final some = f.some;
    return [
      const Control('find-here', 'button', 'Find'),
      if (f.isOpen) ...[
        const Control('find-text', 'textfield', 'Find in this file'),
        Control('find-previous', 'button', 'Previous', enabled: some),
        Control('find-next', 'button', 'Next', enabled: some),
        Control('find-cursors', 'button', 'A cursor at each', enabled: some),
        const Control('find-case', 'toggle', 'Same capitals'),
        const Control('find-words', 'toggle', 'Whole words'),
        const Control('find-pattern', 'toggle', 'Pattern'),
        if (!f.replaces)
          const Control('find-replace', 'button', 'Replace…')
        else ...[
          const Control('replace-text', 'textfield', 'Replace with'),
          Control('replace', 'button', 'Replace', enabled: some),
          Control('replace-all', 'button', 'Replace all', enabled: some),
        ],
        const Control('find-close', 'button', 'Close Find'),
      ],
    ];
  }

  /// Where the cursors are, counted from 1, and how finding stands. Never
  /// what is in the file.
  Map<String, Object?>? dump() {
    final b = buffer;
    if (b == null) return null;
    (int, int) at(int offset) {
      final n = b.lineAt(offset);
      return (n + 1, offset - b.startOf(n) + 1);
    }

    final f = finder;
    return {
      'cursors': [
        for (final c in b.cursors.take(50))
          {
            'line': at(c.at).$1,
            'column': at(c.at).$2,
            if (!c.isEmpty) ...{
              'from_line': at(c.base).$1,
              'from_column': at(c.base).$2,
            },
          },
      ],
      'cursor_count': b.cursors.length,
      'can_undo': b.canUndo,
      'can_redo': b.canRedo,
      'find': !f.isOpen
          ? null
          : {
              // Taken from the file, it is not said.
              'text': f.taken ? null : f.wanted.what,
              'case': f.wanted.sameCase,
              'words': f.wanted.words,
              'pattern': f.wanted.pattern,
              'found': f.found.length,
              'more': f.more,
              'current': f.current,
              'looking': f.looking,
              'said': f.words,
            },
    };
  }
}
