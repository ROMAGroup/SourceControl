// How long a key takes to show in the editor, by the size of the file. Run:
//   flutter build linux --release -t tool/typing.dart
//   xvfb-run build/linux/x64/release/bundle/sourcecontrol
// Prints one line per size: milliseconds from the key to its finished frame.
import 'dart:io';
import 'dart:math' as math;
import 'dart:ui' show FrameTiming;

import 'package:flutter/widgets.dart';
import 'package:sc_app/code_model.dart';
import 'package:sc_app/code_screen.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/language_source.dart';
import 'package:sc_app/sc_source.dart';

String code(int size) {
  final b = StringBuffer();
  for (var n = 0; b.length < size; n++) {
    b.write(
      '/// What number $n says.\n'
      'pub fn number_$n(of: &str) -> usize {\n'
      '    let x = "text $n"; // a remark\n    x.len() + of.len() * $n\n}\n\n',
    );
  }
  return b.toString();
}

/// The same in one line, as packed scripts and data are.
String packed(int size) => code(size).replaceAll('\n', ' ');

/// The whole Code screen with [text] open; with [help], a language server
/// that finds five hundred errors in it and has a list for every key.
Future<(Widget, CodeEditorState Function())> screen(
  String text, {
  required bool help,
}) async {
  final link = FakeLanguageLink({
    for (final w in ['open', 'change']) w: (_) => {'server': 'rust'},
    'complete': (q) => {
      'server': 'rust',
      'word': 1,
      'all': true,
      'items': [
        for (var i = 0; i < 200; i++)
          {'item': i, 'label': 'xxxxxxxxxxxxxxxx$i', 'text': 'x$i', 'from': 1},
      ],
    },
  });
  final m = CodeModel(
    FakeCodeSource(files: {'a.rs': text})..link = help ? link : null,
    FakeScSource(
      statusValue: const Status(
        branch: 'main',
        head: null,
        merging: null,
        changes: [],
      ),
    ),
  );
  await m.refresh();
  await m.open('a.rs');
  await Future<void>.delayed(const Duration(milliseconds: 900));
  final lines = '\n'.allMatches(text).length + 1;
  link
    ..say({
      'event': 'server',
      'server': 'rust',
      'state': 'ready',
      'why': null,
      'triggers': ['.'],
    })
    ..say({
      'event': 'errors',
      'path': 'a.rs',
      'errors': [
        for (var i = 0; i < 500; i++)
          {
            'from': [1 + i * lines ~/ 500, 1],
            'to': [1 + i * lines ~/ 500, 9],
            'kind': 'error',
            'text': 'no $i',
          },
      ],
    });
  final b = m.editors.buffer!;
  b.placeAt(b.startOf(b.lines ~/ 2));
  return (
    CodeScreen(model: m) as Widget,
    () => GlobalObjectKey<CodeEditorState>(b).currentState!,
  );
}

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final frames = <FrameTiming>[];
  WidgetsBinding.instance.addTimingsCallback(frames.addAll);
  for (final (size, what) in [
    for (final size in [2000, 60000, 200000, 1000000, 4000000]) (size, ''),
    for (final size in [200000, 1000000, 4000000]) (size, ' in one line'),
    for (final size in [2000, 200000, 1000000])
      for (final what in [', whole screen', ', with a language server'])
        (size, what),
  ]) {
    final line = what == ' in one line';
    final text = line ? packed(size) : code(size);
    final t = Stopwatch()..start();
    final Widget child;
    final CodeEditorState Function() state;
    if (what.startsWith(',')) {
      (child, state) = await screen(text, help: what.contains('server'));
      t.reset();
    } else {
      final buffer = Buffer('a.rs', text);
      if (line) buffer.placeAt(text.length ~/ 2);
      final editor = GlobalKey<CodeEditorState>();
      state = () => editor.currentState!;
      child = CodeEditor(
        key: editor,
        buffer: buffer,
        line: line ? null : (line: buffer.lines ~/ 2, n: 1, whole: true),
      );
    }
    runApp(
      WidgetsApp(
        color: const Color(0xff000000),
        builder: (_, _) => Overlay.wrap(key: UniqueKey(), child: child),
      ),
    );
    await WidgetsBinding.instance.endOfFrame;
    await WidgetsBinding.instance.endOfFrame;
    final opened = t.elapsedMilliseconds;
    final took = <int>[];
    for (var i = 0; i < 12 && t.elapsed.inSeconds < 25; i++) {
      await Future<void>.delayed(const Duration(milliseconds: 60));
      t
        ..reset()
        ..start();
      final e = state();
      if (i == 0) e.focus.requestFocus();
      final v = e.currentTextEditingValue;
      e.updateEditingValue(
        TextEditingValue(
          text: '${v.text}x',
          selection: TextSelection.collapsed(offset: v.text.length + 1),
        ),
      );
      await WidgetsBinding.instance.endOfFrame;
      took.add(t.elapsedMicroseconds);
    }
    // Flutter tells of its frames about once a second.
    await Future<void>.delayed(const Duration(milliseconds: 1500));
    final drawn = [
      for (final f in frames.skip(math.max(0, frames.length - took.length)))
        f.rasterDuration.inMicroseconds,
    ]..sort();
    frames.clear();
    took.sort();
    stdout.writeln(
      '${size ~/ 1000} KB$what: open $opened ms, a key '
      '${(took[took.length ~/ 2] / 1000).toStringAsFixed(1)} ms (most '
      '${(took.last / 1000).toStringAsFixed(1)}), drawing '
      '${(drawn[drawn.length ~/ 2] / 1000).toStringAsFixed(1)} ms, memory '
      '${ProcessInfo.currentRss >> 20} MB',
    );
  }
  exit(0);
}
