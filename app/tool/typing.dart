// How long a key takes to show in the editor, by the size of the file. Run:
//   flutter build linux --release -t tool/typing.dart
//   xvfb-run build/linux/x64/release/bundle/sourcecontrol
// Prints one line per size: milliseconds from the key to its finished frame.
import 'dart:io';
import 'dart:math' as math;
import 'dart:ui' show FrameTiming;

import 'package:flutter/widgets.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';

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

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  final frames = <FrameTiming>[];
  WidgetsBinding.instance.addTimingsCallback(frames.addAll);
  for (final (size, line) in [
    for (final size in [2000, 60000, 200000, 1000000, 4000000]) (size, false),
    for (final size in [200000, 1000000, 4000000]) (size, true),
  ]) {
    final text = line ? packed(size) : code(size);
    final t = Stopwatch()..start();
    final buffer = Buffer('a.rs', text);
    if (line) buffer.placeAt(text.length ~/ 2);
    final editor = GlobalKey<CodeEditorState>();
    runApp(
      WidgetsApp(
        color: const Color(0xff000000),
        builder: (_, _) => CodeEditor(
          key: editor,
          buffer: buffer,
          line: line ? null : (buffer.lines ~/ 2, 1),
        ),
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
      final e = editor.currentState!;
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
      '${size ~/ 1000} KB${line ? ' in one line' : ''}: open $opened ms, a key '
      '${(took[took.length ~/ 2] / 1000).toStringAsFixed(1)} ms (most '
      '${(took.last / 1000).toStringAsFixed(1)}), drawing '
      '${(drawn[drawn.length ~/ 2] / 1000).toStringAsFixed(1)} ms, memory '
      '${ProcessInfo.currentRss >> 20} MB',
    );
  }
  exit(0);
}
