// The editor on the screen: keys, input methods, the mouse, long files, and
// what an agent or a screen reader gets.
import 'dart:convert';

import 'package:flutter/gestures.dart';
import 'package:flutter/rendering.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/code_source.dart';
import 'package:sc_app/editing.dart';
import 'package:sc_app/editor.dart';
import 'package:sc_app/rows.dart';
import 'package:sc_app/theme.dart';

import 'common.dart';

/// The Code screen with one file open, and the editor holding the keyboard.
Future<AppModel> editing(
  WidgetTester tester,
  String text, {
  String path = 'a.rs',
  void Function(String)? onEvent,
  Size size = const Size(1200, 1000),
}) async {
  big(tester, size: size);
  final m = appOf(
    code: FakeCodeSource(files: {path: text, 'other.txt': 'other\n'}),
    screen: Screen.code,
    onEvent: onEvent,
  );
  await open(tester, m);
  await m.code.open(path);
  await tester.pumpAndSettle();
  tester.state<CodeEditorState>(find.byType(CodeEditor)).focus.requestFocus();
  await tester.pumpAndSettle();
  return m;
}

CodeEditorState state(WidgetTester tester) =>
    tester.state<CodeEditorState>(find.byType(CodeEditor));

/// Where letter [column] of line [line] (from 0) is on the screen.
Offset spot(WidgetTester tester, int line, int column) {
  final b = written(tester);
  final box = tester.renderObject<RenderBox>(find.byType(LinesOfCode));
  final r = (box as dynamic).rectOf(b.startOf(line) + column) as Rect;
  return box.localToGlobal(r.center);
}

Map<String, Object?> dump(AppModel m) =>
    m.dumpState()['editor']! as Map<String, Object?>;

/// Hands the editor what an input method says: what it wrote since the
/// cursor was put here, and which part it still works on.
void says(WidgetTester tester, String text, {int making = 0}) {
  final e = state(tester);
  final sign = e.currentTextEditingValue.text.substring(0, 1);
  e.updateEditingValue(
    TextEditingValue(
      text: '$sign$text',
      selection: TextSelection.collapsed(offset: text.length + 1),
      composing: making == 0
          ? TextRange.empty
          : TextRange(start: text.length + 1 - making, end: text.length + 1),
    ),
  );
}

/// Reading a file takes a while, as starting `sc` does.
class SlowSource extends FakeCodeSource {
  SlowSource({super.files});
  @override
  Future<FileText> read(String path) async {
    await Future<void>.delayed(const Duration(milliseconds: 50));
    return super.read(path);
  }
}

/// The colours of the editor on the screen, by place in it.
Future<Color Function(double x, double y)> painted(WidgetTester tester) async {
  final lines = find.byType(LinesOfCode);
  final box = tester.renderObject<RenderRepaintBoundary>(
    find.ancestor(of: lines, matching: find.byType(RepaintBoundary)).first,
  );
  late final int wide;
  late final Uint8List all;
  await tester.runAsync(() async {
    final image = await box.toImage();
    wide = image.width;
    all = (await image.toByteData())!.buffer.asUint8List();
  });
  return (double x, double y) {
    final i = (y.floor() * wide + x.floor()) * 4;
    // The white behind it is not part of the picture.
    final white = 255 - all[i + 3];
    return Color.fromARGB(
      255,
      all[i] + white,
      all[i + 1] + white,
      all[i + 2] + white,
    );
  };
}

void main() {
  testWidgets(
    'several cursors, by keys, and all of it typed',
    (tester) async {
      final m = await editing(tester, 'foo\nfoo\nfoo\n');
      await press(tester, LogicalKeyboardKey.keyD, control: true);
      await press(tester, LogicalKeyboardKey.keyD, control: true);
      expect(written(tester).cursors, [const Cursor(0, 3), const Cursor(4, 7)]);
      await write(tester, 'ab');
      expect(m.code.doc!.text, 'ab\nab\nfoo\n');
      await press(
        tester,
        LogicalKeyboardKey.arrowDown,
        control: true,
        alt: true,
      );
      expect(dump(m)['cursor_count'], 3);
      await press(tester, LogicalKeyboardKey.home);
      await press(tester, LogicalKeyboardKey.end, shift: true);
      expect(written(tester).chosen, 'ab\nab\nfoo');
      await press(tester, LogicalKeyboardKey.backspace);
      expect(m.code.doc!.text, '\n\n\n');
      await press(tester, LogicalKeyboardKey.escape);
      expect(dump(m)['cursor_count'], 1);
      for (var i = 0; i < 2; i++) {
        await press(tester, LogicalKeyboardKey.keyZ, control: true);
      }
      expect(m.code.doc!.text, 'foo\nfoo\nfoo\n');
      expect(m.code.doc!.dirty, false);
      await press(tester, LogicalKeyboardKey.keyY, control: true);
      expect(m.code.doc!.text, 'ab\nab\nfoo\n');
      await press(tester, LogicalKeyboardKey.keyL, control: true, shift: true);
      expect(dump(m)['cursor_count'], 2);
    },
    variant: const TargetPlatformVariant({
      TargetPlatform.linux,
      TargetPlatform.windows,
    }),
  );

  testWidgets('copy, cut and paste, one line for each cursor', (tester) async {
    String? clip;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (c) async {
        if (c.method == 'Clipboard.setData') {
          clip = (c.arguments as Map)['text'] as String;
        }
        return c.method == 'Clipboard.getData' ? {'text': clip} : null;
      },
    );
    final m = await editing(tester, 'one x\ntwo x\n');
    // Nothing chosen: the clipboard keeps what it has.
    await press(tester, LogicalKeyboardKey.keyC, control: true);
    expect(clip, isNull);
    written(tester).place([const Cursor(0, 3), const Cursor(6, 9)]);
    await press(tester, LogicalKeyboardKey.keyX, control: true);
    expect((clip, m.code.doc!.text), ('one\ntwo', ' x\n x\n'));
    await press(tester, LogicalKeyboardKey.end);
    await press(tester, LogicalKeyboardKey.keyV, control: true);
    expect(m.code.doc!.text, ' xone\n xtwo\n');
  });

  testWidgets('an input method makes a letter of several', (tester) async {
    final m = await editing(tester, 'a\nb\n');
    written(tester).place([const Cursor.on(1), const Cursor.on(3)]);
    await tester.pump();
    says(tester, 'k', making: 1);
    says(tester, 'か', making: 1);
    says(tester, 'かn', making: 2);
    await tester.pump();
    expect(m.code.doc!.text, 'aかn\nbかn\n');
    // The keys are its own now.
    expect(state(tester).composing, true);
    await press(tester, LogicalKeyboardKey.enter);
    await press(tester, LogicalKeyboardKey.arrowLeft);
    expect(m.code.doc!.text, 'aかn\nbかn\n');
    says(tester, '漢', making: 1);
    says(tester, '漢');
    await tester.pump();
    expect(m.code.doc!.text, 'a漢\nb漢\n');
    await press(tester, LogicalKeyboardKey.enter);
    expect(m.code.doc!.text, 'a漢\n\nb漢\n\n');
    // Emoji come as two halves of one.
    says(tester, '👍');
    says(tester, '👎');
    expect(m.code.doc!.text, 'a漢\n👎\nb漢\n👎\n');
  });

  testWidgets('what the system says late is not written over other text', (
    tester,
  ) async {
    final m = await editing(tester, 'abc\ndef\n');
    final before = state(tester).currentTextEditingValue.text;
    says(tester, 'x');
    await press(tester, LogicalKeyboardKey.arrowDown);
    // Typed before the arrow, heard after it.
    state(tester).updateEditingValue(
      TextEditingValue(
        text: '${before}xy',
        selection: const TextSelection.collapsed(offset: 3),
      ),
    );
    expect(m.code.doc!.text, 'xabc\ndyef\n');
    // One that takes something back would take from the wrong place.
    state(tester).updateEditingValue(TextEditingValue(text: before));
    expect(m.code.doc!.text, 'xabc\ndyef\n');
    await write(tester, 'zz');
    expect(m.code.doc!.text, 'xabc\ndyzzef\n');
  });

  testWidgets('typing on for long stays right', (tester) async {
    final m = await editing(tester, '');
    final all = 'some words, again and again. ' * 12;
    await write(tester, all);
    expect(m.code.doc!.text, all);
    await press(tester, LogicalKeyboardKey.backspace);
    await write(tester, '!');
    expect(m.code.doc!.text, '${all.substring(0, all.length - 1)}!');
  });

  testWidgets('the mouse: one, two and three presses, dragging, and Alt', (
    tester,
  ) async {
    final m = await editing(tester, 'one two\nthree four\nfive\n');
    final b = written(tester);
    var now = Duration.zero;
    Future<void> click(Offset at, {int times = 1}) async {
      for (var i = 0; i < times; i++) {
        final g = await tester.createGesture(kind: PointerDeviceKind.mouse);
        await g.down(at, timeStamp: now += const Duration(milliseconds: 40));
        await g.up(timeStamp: now);
      }
      now += const Duration(seconds: 1);
      await tester.pumpAndSettle();
    }

    await click(spot(tester, 1, 3));
    expect(b.cursors, [const Cursor.on(11)]);
    await click(spot(tester, 1, 3), times: 2);
    expect(b.chosen, 'three');
    await click(spot(tester, 1, 3), times: 3);
    expect(b.chosen, 'three four\n');
    await tester.sendKeyDownEvent(LogicalKeyboardKey.alt);
    await click(spot(tester, 0, 1));
    await tester.sendKeyUpEvent(LogicalKeyboardKey.alt);
    expect(dump(m)['cursor_count'], 2);
    final g = await tester.startGesture(
      spot(tester, 0, 4),
      kind: PointerDeviceKind.mouse,
    );
    await g.moveTo(spot(tester, 1, 2));
    await tester.pump();
    expect(b.chosen, 'two\nth');
    await g.moveTo(spot(tester, 0, 1));
    expect(b.main, const Cursor(4, 1));
    await g.up();
    await tester.sendKeyDownEvent(LogicalKeyboardKey.shift);
    await click(spot(tester, 2, 1));
    await tester.sendKeyUpEvent(LogicalKeyboardKey.shift);
    expect(b.chosen, 'two\nthree four\nf');
    // Below the last line is the end.
    await click(spot(tester, 3, 0) + const Offset(200, 100));
    expect(b.main, Cursor.on(b.text.length));
  });

  testWidgets('a press in the text takes the keyboard from a text box', (
    tester,
  ) async {
    final m = await editing(tester, 'one\ntwo\n');
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    await typeIn(tester, 'find-text', 'o');
    expect(editorHasFocus(tester), false);
    await tester.tapAt(spot(tester, 1, 3), kind: PointerDeviceKind.mouse);
    await tester.pumpAndSettle();
    expect(editorHasFocus(tester), true);
    await write(tester, '!');
    expect(m.code.doc!.text, 'one\ntwo!\n');
  }, variant: TargetPlatformVariant.desktop());

  testWidgets('Ctrl+F also when nothing has the keyboard', (tester) async {
    final m = await editing(tester, 'one\n');
    state(tester).focus.unfocus();
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    expect(dump(m)['find'], isNotNull);
    await tester.testTextInput.receiveAction(TextInputAction.done);
    // Also where something else has it, as the bar on top.
    await tap(tester, 'find-close');
    state(tester).focus.unfocus();
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.tab);
    expect(editorHasFocus(tester), false);
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    expect(dump(m)['find'], isNotNull);
    // Once, where something has it.
    final wish = m.code.editors.finder.wish;
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    expect(m.code.editors.finder.wish, wish + 1);
  });

  testWidgets('what someone else wrote is never run over, also while other '
      'files are still read', (tester) async {
    final src = SlowSource(files: {'a.rs': 'one\n', 'b.rs': 'b\n'});
    big(tester);
    final m = appOf(code: src, screen: Screen.code);
    await open(tester, m);
    for (final f in ['a.rs', 'b.rs']) {
      final o = m.code.open(f);
      await tester.pump(const Duration(milliseconds: 60));
      await o;
    }
    m.code.show('a.rs');
    await tester.pumpAndSettle();
    state(tester).focus.requestFocus();
    await tester.pumpAndSettle();
    src.texts['a.rs'] = 'one\nTHEIRS\n';
    final r = m.refreshQuietly();
    await tester.pump(const Duration(milliseconds: 60));
    await tester.pump();
    expect(written(tester).text, 'one\nTHEIRS\n');
    await write(tester, 'x');
    await tester.pump(const Duration(milliseconds: 100));
    await r;
    await m.code.save();
    await tester.pumpAndSettle();
    expect(src.texts['a.rs'], 'xone\nTHEIRS\n');
  });

  testWidgets('written between their change and the next frame: it asks', (
    tester,
  ) async {
    final m = await editing(tester, 'one\n');
    final d = m.code.doc!;
    // What the app does when it hears of it, but nothing was drawn yet.
    d
      ..text = 'one\nTHEIRS\n'
      ..saved = 'one\nTHEIRS\n';
    says(tester, 'x');
    expect((d.moved, d.text), (true, 'xone\n'));
    await tester.pumpAndSettle();
    expect(find.textContaining('changed by someone else'), findsOneWidget);
  });

  testWidgets('a file with Windows line ends keeps them, whoever writes', (
    tester,
  ) async {
    final src = FakeCodeSource(
      files: {'a.txt': 'a\r\nb\r\n', 'mixed.txt': 'a\r\nb\nc'},
    );
    big(tester);
    final m = appOf(code: src, screen: Screen.code);
    await open(tester, m);
    await m.code.open('a.txt');
    await tester.pumpAndSettle();
    await typeIn(tester, 'editor', 'a\r\nb\r\nc\r\n');
    expect(written(tester).text, 'a\nb\nc\n');
    await m.code.save();
    expect(src.texts['a.txt'], 'a\r\nb\r\nc\r\n');
    // From two kinds to one on the disk, and that taken back here.
    await m.code.open('mixed.txt');
    await tester.pumpAndSettle();
    src.texts['mixed.txt'] = 'a\r\nb\r\nc';
    await m.refresh();
    await tester.pumpAndSettle();
    written(tester).undo();
    await tester.pumpAndSettle();
    await write(tester, 'x');
    await m.code.save();
    expect(src.texts['mixed.txt'], isNot(contains('\r\r')));
  });

  testWidgets('dragging on over a text that got shorter', (tester) async {
    await editing(tester, 'one two three four five');
    final b = written(tester);
    final g = await tester.startGesture(
      spot(tester, 0, 23),
      kind: PointerDeviceKind.mouse,
    );
    await g.moveTo(spot(tester, 0, 2));
    await tester.pump();
    await press(tester, LogicalKeyboardKey.backspace);
    expect(b.text, 'on');
    await g.moveTo(spot(tester, 0, 1));
    await tester.pump();
    await g.up();
    await write(tester, 'x');
    expect(b.text, 'onx');
  });

  for (final byMouse in [true, false]) {
    testWidgets('Replace all, then Ctrl+Z as it says '
        '(${byMouse ? 'mouse' : 'keys'})', (tester) async {
      final m = await editing(tester, 'one\ntwo\none\n');
      await press(tester, LogicalKeyboardKey.keyH, control: true);
      await typeIn(tester, 'find-text', 'one');
      await typeIn(tester, 'replace-text', '1');
      if (byMouse) {
        await tester.tap(id('replace-all'), kind: PointerDeviceKind.mouse);
      } else {
        await press(tester, LogicalKeyboardKey.tab);
        await press(tester, LogicalKeyboardKey.tab);
        await press(tester, LogicalKeyboardKey.enter);
      }
      await tester.pumpAndSettle();
      expect(m.code.doc!.text, '1\ntwo\n1\n');
      expect(find.textContaining('Ctrl+Z brings'), findsOneWidget);
      await press(tester, LogicalKeyboardKey.keyZ, control: true);
      expect(m.code.doc!.text, 'one\ntwo\none\n');
    }, variant: TargetPlatformVariant.only(TargetPlatform.windows));
  }

  testWidgets('buttons of Find leave the keyboard where it is of use', (
    tester,
  ) async {
    final m = await editing(tester, 'one\ntwo\none\n');
    Future<void> mouse(String what) async {
      await tester.tap(id(what), kind: PointerDeviceKind.mouse);
      await tester.pumpAndSettle();
    }

    await press(tester, LogicalKeyboardKey.keyF, control: true);
    await typeIn(tester, 'find-text', 'one');
    await mouse('find-case');
    await press(tester, LogicalKeyboardKey.escape);
    expect(dump(m)['find'], isNull);
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    await mouse('find-next');
    expect(editorHasFocus(tester), true);
    // First what is chosen, then Find.
    await press(tester, LogicalKeyboardKey.escape);
    expect((written(tester).chosen, dump(m)['find'] == null), (null, false));
    await press(tester, LogicalKeyboardKey.escape);
    expect(dump(m)['find'], isNull);
  }, variant: TargetPlatformVariant.only(TargetPlatform.windows));

  testWidgets('a slow input method: one step back', (tester) async {
    final m = await editing(tester, '');
    Future<void> wait() => tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1050)),
    );
    says(tester, 'k', making: 1);
    await wait();
    says(tester, 'か', making: 1);
    await wait();
    says(tester, '化');
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.keyZ, control: true);
    expect(m.code.doc!.text, '');
  });

  testWidgets('the cursor, what is chosen, found and still being made show', (
    tester,
  ) async {
    await editing(tester, 'abcdefgh\nabcdefgh\nzz\n', path: 'a.txt');
    final b = written(tester);
    final r = tester.renderObject<RenderBox>(find.byType(LinesOfCode));
    Rect at(int line, int column) =>
        (r as dynamic).rectOf(b.startOf(line) + column) as Rect;
    final t = Tokens.light;
    b.place([const Cursor(1, 4)]);
    await tester.pump();
    var see = await painted(tester);
    // Between two letters, high up where neither has ink.
    final mid = at(0, 2), out = at(0, 6);
    expect(see(mid.left + 2, mid.top + 1), isNot(t.panel));
    expect(see(out.left + 2, out.top + 1), t.panel);
    final caret = at(0, 4);
    expect(see(caret.left - 0.5, caret.top + 3), t.focus);
    // It goes out and comes back.
    await tester.pump(const Duration(milliseconds: 500));
    see = await painted(tester);
    expect(see(caret.left - 0.5, caret.top + 3), isNot(t.focus));

    await press(tester, LogicalKeyboardKey.keyF, control: true);
    await typeIn(tester, 'find-text', 'zz');
    see = await painted(tester);
    final z = at(2, 0);
    expect(see(z.left + 8, z.top + 3), isNot(t.panel));
    // Its edge is stronger than its inside.
    double dark(Color c) => c.computeLuminance();
    expect(
      dark(see(z.left + 8, z.top + 0.6)),
      lessThan(dark(see(z.left + 8, z.top + 3)) - 0.1),
    );

    await tap(tester, 'find-close');
    b.placeAt(b.startOf(1));
    await tester.pump();
    says(tester, 'ka', making: 2);
    await tester.pump();
    see = await painted(tester);
    final made = at(1, 1), after = at(1, 4);
    expect(see(made.left, made.bottom - 1.5), t.ink);
    expect(see(after.left, after.bottom - 1.5), t.panel);
  });

  testWidgets('what is chosen of text from right to left is what is tinted', (
    tester,
  ) async {
    await editing(tester, 'abc אבגד\n', path: 'a.txt');
    final b = written(tester);
    final r = tester.renderObject<RenderBox>(find.byType(LinesOfCode));
    final top = ((r as dynamic).rectOf(0) as Rect).top + 1;
    final from = ((r as dynamic).rectOf(0) as Rect).left;
    Future<List<int>> tinted(int a, int z) async {
      b.place([Cursor(a, z)]);
      await tester.pumpAndSettle(const Duration(seconds: 1));
      final see = await painted(tester);
      return [
        for (var i = 0; i < 8; i++)
          if (see(from + 13 * i + 6, top) != Tokens.light.panel) i,
      ];
    }

    expect(await tinted(0, 3), [0, 1, 2]);
    // On the screen the first of them is the last.
    expect(await tinted(4, 6), [6, 7]);
    expect(await tinted(1, 5), [1, 2, 3, 7]);
  });

  testWidgets('room for lines that were added, and the same place again', (
    tester,
  ) async {
    final m = await editing(tester, 'x\n');
    written(tester).setText('x\n' * 500);
    await tester.pumpAndSettle();
    final p = tester
        .stateList<ScrollableState>(
          find.descendant(
            of: find.byType(CodeEditor),
            matching: find.byType(Scrollable),
          ),
        )
        .last
        .position;
    expect(p.maxScrollExtent, greaterThan(5000));
    for (var i = 0; i < 2; i++) {
      await m.code.open('a.rs', at: 300);
      await tester.pumpAndSettle();
      final b = written(tester);
      expect(b.lineAt(b.main.at), 299);
      // Not at the very edge: what is around it shows as well.
      expect(p.pixels, lessThan(299 * 20 - 60));
      expect(p.pixels, greaterThan(299 * 20 - p.viewportDimension + 60));
      b.placeAt(0);
      await tester.pumpAndSettle();
    }
    // On the bar a press scrolls, and the cursor stays.
    final box = tester.getRect(find.byType(LinesOfCode));
    await tester.tapAt(
      box.centerRight - const Offset(3, 0),
      kind: PointerDeviceKind.mouse,
    );
    await tester.pumpAndSettle();
    expect(written(tester).main.at, 0);
    // A page is what is in sight.
    state(tester).focus.requestFocus();
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.pageDown);
    final b = written(tester);
    expect(b.lineAt(b.main.at), p.viewportDimension ~/ 20 - 1);
  });

  testWidgets('the system ends the input: the keyboard is let go of', (
    tester,
  ) async {
    await editing(tester, 'x');
    state(tester).connectionClosed();
    await tester.pumpAndSettle();
    expect(editorHasFocus(tester), false);
    await tester.tapAt(spot(tester, 0, 1), kind: PointerDeviceKind.mouse);
    await tester.pumpAndSettle();
    await write(tester, 'y');
    expect(written(tester).text, 'xy');
  });

  testWidgets('dragging past the edge goes on down the file', (tester) async {
    await editing(tester, 'x\n' * 400);
    final box = tester.getRect(find.byType(LinesOfCode));
    final g = await tester.startGesture(
      box.topLeft + const Offset(80, 10),
      kind: PointerDeviceKind.mouse,
    );
    await g.moveTo(box.bottomLeft + const Offset(80, 30));
    for (var i = 0; i < 20; i++) {
      await tester.pump(const Duration(milliseconds: 40));
    }
    final b = written(tester);
    expect(b.lineAt(b.main.at), greaterThan(box.height ~/ 20 + 10));
    await g.up();
    await tester.pumpAndSettle();
  });

  testWidgets('the cursor is brought into sight, down and across', (
    tester,
  ) async {
    final text = '${'line\n' * 300}${'long ' * 200}\n${'line\n' * 300}';
    await editing(tester, text);
    final b = written(tester);
    Rect screen() => tester.getRect(find.byType(LinesOfCode));
    void seen() {
      final n = b.lineAt(b.main.at);
      final at = spot(tester, n, b.main.at - b.startOf(n));
      expect(screen().contains(at), true, reason: '$at in ${screen()}');
    }

    await press(tester, LogicalKeyboardKey.end, control: true);
    seen();
    b.placeAt(b.endOf(300));
    await tester.pumpAndSettle();
    seen();
    await press(tester, LogicalKeyboardKey.home);
    seen();
    expect(b.across, 0);
    await press(tester, LogicalKeyboardKey.home, control: true);
    seen();
    await press(tester, LogicalKeyboardKey.pageDown);
    seen();
    expect(b.lineAt(b.main.at), greaterThan(5));
  });

  testWidgets('another file and back: cursor, place and way back stay', (
    tester,
  ) async {
    final m = await editing(tester, 'x\n' * 300);
    await press(tester, LogicalKeyboardKey.end, control: true);
    await write(tester, 'new');
    final down = written(tester).down;
    expect(down, greaterThan(1000));
    await m.code.open('other.txt');
    await tester.pumpAndSettle();
    expect(written(tester).text, 'other\n');
    m.code.show('a.rs');
    await tester.pumpAndSettle();
    expect(written(tester).down, down);
    expect(written(tester).main.at, 603);
    state(tester).focus.requestFocus();
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.keyZ, control: true);
    expect(m.code.doc!.text, 'x\n' * 300);
    // Closed and opened again, it is as the disk has it.
    m.code.close();
    await m.code.open('a.rs');
    await tester.pumpAndSettle();
    expect(written(tester).canUndo, false);
  });

  testWidgets('Find: from the keyboard, round and back to the text', (
    tester,
  ) async {
    final events = <String>[];
    final m = await editing(tester, 'one\ntwo\none\n', onEvent: events.add);
    written(tester).place([const Cursor(0, 3)]);
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    // What was chosen is looked for.
    expect((dump(m)['find']! as Map)['said'], '1 of 2');
    expect(editorHasFocus(tester), false);
    // Enter, as the system hands it to a text box.
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect((dump(m)['find']! as Map)['current'], 2);
    await press(tester, LogicalKeyboardKey.enter, shift: true);
    expect((dump(m)['find']! as Map)['current'], 1);
    await typeIn(tester, 'find-text', 'TWO');
    expect(find.text('1 found'), findsOneWidget);
    await tap(tester, 'find-case');
    expect(find.text('Not in this file'), findsOneWidget);
    sameAsDump(tester, m);
    await tap(tester, 'find-case');
    await tap(tester, 'find-replace');
    await typeIn(tester, 'replace-text', 'secret-2');
    sameAsDump(tester, m);
    await tap(tester, 'replace-all');
    expect(m.code.doc!.text, 'one\nsecret-2\none\n');
    expect(find.textContaining('Replaced 1.'), findsOneWidget);
    await typeIn(tester, 'find-text', 'one');
    await tap(tester, 'find-cursors');
    expect(editorHasFocus(tester), true);
    await write(tester, '1');
    expect(m.code.doc!.text, '1\nsecret-2\n1\n');
    await press(tester, LogicalKeyboardKey.f3);
    await tap(tester, 'find-close');
    expect((dump(m)['find'], editorHasFocus(tester)), (null, true));
    sameAsDump(tester, m);
    // Neither holds what is in the file.
    expect(
      events.join() + jsonEncode(m.dumpState()),
      isNot(contains('secret')),
    );
    // Escape closes it too.
    await tap(tester, 'find-here');
    await press(tester, LogicalKeyboardKey.escape);
    expect((dump(m)['find'], editorHasFocus(tester)), (null, true));
  });

  testWidgets('the dump says where the cursors are, and agents move them', (
    tester,
  ) async {
    final m = await editing(tester, 'ab\ncdé\n');
    final node = find.semantics.byPredicate((n) => n.identifier == 'editor');
    tester.semantics.setSelection(node, base: 3, extent: 5);
    await tester.pumpAndSettle();
    expect(dump(m)['cursors'], [
      {'line': 2, 'column': 3, 'from_line': 2, 'from_column': 1},
    ]);
    final data = node.evaluate().single.getSemanticsData();
    expect(data.value, 'ab\ncdé\n');
    expect(
      data.textSelection,
      const TextSelection(baseOffset: 3, extentOffset: 5),
    );
    expect(data.flagsCollection.isTextField, true);
    expect(data.hasAction(SemanticsAction.setText), true);
  });

  testWidgets('of a long file a screen reader gets what is in sight', (
    tester,
  ) async {
    final line = 'let word = 1;\n';
    final m = await editing(tester, line * 6000);
    await press(tester, LogicalKeyboardKey.end, control: true);
    final node = find.semantics.byPredicate((n) => n.identifier == 'editor');
    final data = node.evaluate().single.getSemanticsData();
    expect(data.value.length, lessThan(3000));
    expect(data.textSelection!.extentOffset, data.value.length);
    final before = m.code.doc!.text.length;
    tester.semantics.setText(node, 'short\n');
    await tester.pumpAndSettle();
    expect(
      m.code.doc!.text.length,
      before - data.value.length + 'short\n'.length,
    );
    expect(m.code.doc!.text, startsWith(line));
  });

  testWidgets('only the lines in sight are laid out', (tester) async {
    await editing(tester, 'fn a() {}\n' * 100000);
    final t = Stopwatch()..start();
    await write(tester, 'abcdefghij');
    // Ten letters in a file of a megabyte, in a debug build: laid out as a
    // whole this took many times as long.
    expect(t.elapsed, lessThan(const Duration(seconds: 5)));
    await press(tester, LogicalKeyboardKey.end, control: true);
    expect(written(tester).lineAt(written(tester).main.at), 100000);
  });

  testWidgets('a steady cursor: an idle window asks for no more frames', (
    tester,
  ) async {
    await editing(tester, 'x');
    await tester.pump(const Duration(seconds: 15));
    await tester.pump();
    expect(tester.binding.hasScheduledFrame, false);
    for (var i = 0; i < 5; i++) {
      await tester.pump(const Duration(milliseconds: 500));
      expect(tester.binding.hasScheduledFrame, false);
    }
  });

  testWidgets('a text read again from the disk: what the system still holds '
      'takes nothing from it', (tester) async {
    final m = await editing(tester, 'abc\n');
    await write(tester, 'xyz');
    // Taken back, or changed on the disk: the text is another one, and
    // nobody pressed a key.
    m.code.doc!.text = 'other\n';
    m.code.notifyListeners();
    await tester.pumpAndSettle();
    expect(written(tester).text, 'other\n');
    await write(tester, 'q');
    expect(m.code.doc!.text, hasLength('other\n'.length + 1));
    says(tester, 'q', making: 1);
    m.code.doc!.text = 'third\n';
    m.code.notifyListeners();
    await tester.pumpAndSettle();
    expect(state(tester).composing, false);
    await write(tester, 'r');
    expect(m.code.doc!.text.replaceFirst('r', '', 3), 'third\n');
  });

  testWidgets('what the system hands over in other ways', (tester) async {
    final m = await editing(tester, '');
    void raw(String text) => state(tester).updateEditingValue(
      TextEditingValue(
        text: text,
        selection: TextSelection.collapsed(offset: text.length),
      ),
    );
    String now() => state(tester).currentTextEditingValue.text;
    // Windows line ends, then more behind them.
    raw('${now()}a\r\nb');
    raw('${now()}c');
    expect(m.code.doc!.text, 'a\nbc');
    // A letter in front of the sign.
    await press(tester, LogicalKeyboardKey.end, control: true);
    raw('d${now()}');
    expect(m.code.doc!.text, 'a\nbcd');
    // All of it taken away, with the sign.
    raw('');
    expect(m.code.doc!.text, 'a\nbc');
    // One that only holds a letter that looks like a sign of long ago.
    raw('\uE900');
    expect(m.code.doc!.text, 'a\nbc');
  });

  testWidgets('what the system holds never grows long', (tester) async {
    await editing(tester, '');
    for (var i = 0; i < 260; i++) {
      await write(tester, 'k');
    }
    expect(state(tester).currentTextEditingValue.text.length, lessThan(100));
    expect(written(tester).text, 'k' * 260);
  });

  testWidgets('an input method is told where the cursor is', (tester) async {
    await editing(tester, 'abc\ndef\n');
    Rect? told;
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.textInput,
      (c) async {
        if (c.method == 'TextInput.setCaretRect') {
          final a = c.arguments as Map;
          told = Rect.fromLTWH(
            a['x'] as double,
            a['y'] as double,
            a['width'] as double,
            a['height'] as double,
          );
        }
        return null;
      },
    );
    written(tester).placeAt(6);
    await tester.pumpAndSettle();
    final box = tester.renderObject<RenderBox>(find.byType(LinesOfCode));
    expect(box.localToGlobal(told!.center), spot(tester, 1, 2));
  });

  testWidgets('copying leaves the text', (tester) async {
    tester.binding.defaultBinaryMessenger.setMockMethodCallHandler(
      SystemChannels.platform,
      (_) async => null,
    );
    final m = await editing(tester, 'one\n');
    written(tester).place([const Cursor(0, 3)]);
    await press(tester, LogicalKeyboardKey.keyC, control: true);
    expect(m.code.doc!.text, 'one\n');
  });

  testWidgets('of many cursors the dump says the first and how many', (
    tester,
  ) async {
    final m = await editing(tester, 'a ' * 80);
    written(tester)
      ..place([const Cursor(0, 1)])
      ..addAll();
    await tester.pumpAndSettle();
    expect(dump(m)['cursor_count'], 80);
    expect(dump(m)['cursors'], hasLength(50));
  });

  testWidgets('Find looks again when the text is another one', (tester) async {
    final m = await editing(tester, 'one one\n');
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    await typeIn(tester, 'find-text', 'one');
    expect(find.text('2 found'), findsOneWidget);
    m.code.doc!.text = 'one\n';
    m.code.notifyListeners();
    await tester.pumpAndSettle();
    expect(find.text('1 found'), findsOneWidget);
    // Ctrl+F again goes back to its box.
    state(tester).focus.requestFocus();
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    expect(editorHasFocus(tester), false);
  });

  testWidgets('a packed line: reached to its end, and only what is in sight is '
      'laid out', (tester) async {
    final m = await editing(tester, 'top\n${'ab"é"\t,' * 40000}end\n');
    final b = written(tester);
    final box = tester.renderObject<RenderBox>(find.byType(LinesOfCode));
    int kept() => (box as dynamic).kept as int;
    b.placeAt(4);
    await press(tester, LogicalKeyboardKey.end);
    final at = spot(tester, 1, b.main.at - b.startOf(1));
    expect(tester.getRect(find.byType(LinesOfCode)).contains(at), true);
    expect(b.main.at, b.endOf(1));
    // Pressed there, that is where it writes.
    final g = await tester.startGesture(
      spot(tester, 1, 279998) - const Offset(1, 0),
      kind: PointerDeviceKind.mouse,
    );
    await g.up();
    await tester.pumpAndSettle();
    expect(b.main.at, b.startOf(1) + 279998);
    await write(tester, '!');
    expect(m.code.doc!.text, endsWith('!,\tend\n'.replaceAll(',\t', '\t,')));
    // A screen reader gets the part in sight.
    final data = find.semantics
        .byPredicate((n) => n.identifier == 'editor')
        .evaluate()
        .single
        .getSemanticsData();
    expect(data.value.length, lessThan(5000));
    expect(data.value, contains('!'));
    // Found everywhere in it: only a few are drawn.
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    await typeIn(tester, 'find-text', 'ab');
    await tester.pumpAndSettle();
    expect(kept(), lessThan(20));
    // The bar across goes as far as the line does.
    final wide = tester
        .stateList<ScrollableState>(
          find.descendant(
            of: find.byType(CodeEditor),
            matching: find.byType(Scrollable),
          ),
        )
        .first
        .position;
    wide.jumpTo(wide.maxScrollExtent);
    await tester.pump();
    final end = spot(tester, 1, b.endOf(1) - b.startOf(1));
    final sees = tester.getRect(find.byType(LinesOfCode));
    expect(end.dx, inInclusiveRange(sees.left, sees.right));
    expect(end.dx, greaterThan(sees.right - 300));
  });

  testWidgets('what Find took from the file is not in the dump', (
    tester,
  ) async {
    final m = await editing(tester, 'hidden\n');
    Object? said() => (dump(m)['find']! as Map)['text'];
    written(tester).place([const Cursor(0, 6)]);
    await press(tester, LogicalKeyboardKey.keyF, control: true);
    expect(m.code.editors.finder.wanted.what, 'hidden');
    expect(said(), isNull);
    await tap(tester, 'find-case');
    expect(said(), isNull);
    await typeIn(tester, 'find-text', 'mine');
    expect(said(), 'mine');
  });

  testWidgets('another file, and the keyboard goes on in it', (tester) async {
    final m = await editing(tester, 'one\n');
    await write(tester, 'x');
    await m.code.open('other.txt');
    await tester.pumpAndSettle();
    expect(editorHasFocus(tester), true);
    expect(tester.testTextInput.hasAnyClients, true);
    // The keys of the editor, and letters from the system.
    await press(tester, LogicalKeyboardKey.enter);
    tester.testTextInput.updateEditingValue(
      TextEditingValue(
        text: '${state(tester).currentTextEditingValue.text}y',
        selection: const TextSelection.collapsed(offset: 2),
      ),
    );
    await tester.pumpAndSettle();
    expect(m.code.doc!.text, '\nyother\n');
    await tester.tapAt(spot(tester, 1, 1), kind: PointerDeviceKind.mouse);
    await tester.pumpAndSettle();
    await press(tester, LogicalKeyboardKey.enter);
    expect(m.code.doc!.text, '\ny\nother\n');
  });

  testWidgets('a file that is not on screen keeps to itself', (tester) async {
    final m = await editing(tester, 'one\n');
    final b = written(tester);
    await m.code.open('other.txt');
    await tester.pumpAndSettle();
    b.write('x');
    await tester.pumpAndSettle();
    expect(m.code.doc!.text, 'other\n');
    expect(written(tester).text, 'other\n');
  });

  testWidgets('colours far down come, if not at once', (tester) async {
    await editing(tester, '${'fn a() {}\n' * 400000}/* end');
    await press(tester, LogicalKeyboardKey.end, control: true);
    expect(written(tester).partsOf(400000, most: Duration.zero), [
      (0, 6, 'remark'),
    ]);
  });

  testWidgets('what was laid out is let go of', (tester) async {
    await editing(
      tester,
      [for (var i = 0; i < 3000; i++) 'line $i'].join('\n'),
    );
    for (var i = 0; i < 40; i++) {
      await press(tester, LogicalKeyboardKey.pageDown);
    }
    final box = tester.renderObject<RenderBox>(find.byType(LinesOfCode));
    expect((box as dynamic).kept, inInclusiveRange(40, 400));
  });

  test('a row: tabs, what cannot be seen, and very long ones', () {
    CodeRow row(String s) => CodeRow(
      s,
      const [],
      const TextStyle(fontSize: 10),
      const StrutStyle(fontSize: 10),
      Tokens.light,
    );
    // In tests every letter is as wide as it is high.
    final tab = row('a\tb');
    expect([for (var i = 0; i < 4; i++) tab.xOf(i)], [0, 10, 40, 50]);
    expect(
      [
        for (final x in [0.0, 9.0, 14.0, 36.0, 44.0, 99.0]) tab.offsetAt(x),
      ],
      [0, 1, 1, 2, 2, 3],
    );
    // Text that would show in another order says so.
    final turned = row('a\u202Eb');
    expect(turned.xOf(2), 10 + 80);
    expect(turned.offsetAt(500), 3);
    final pairs = row('x${'👍' * 1200}');
    expect(pairs.offsetAt(pairs.xOf(1001) + 1), 1001);
    for (final r in [tab, turned, pairs]) {
      r.dispose();
    }
  });

  test('a very long line: where its pieces are', () {
    LongLine of(String s, {double? letter = 10, List<String>? asked}) =>
        LongLine.of(
          s,
          0,
          s.length,
          letter: letter,
          ofLetter: (_) => 20,
          widthOf: (a, b) {
            asked?.add(s.substring(a, b));
            return (b - a) * 5;
          },
        );
    final plain = of('x' * 2500);
    expect(plain.from, [0, 1000, 2000, 2500]);
    expect(plain.left, [0, 10000, 20000, 25000]);
    expect(plain.width, 25000);
    expect(
      [
        for (final x in [0, 999, 1000, 2500, 9999]) plain.pieceOf(x),
      ],
      [
        0, 0, 1, 2, 2, //
      ],
    );
    expect(plain.pieceAt(-5), 0);
    expect(plain.pieceAt(10000), 1);
    // A tab fills up; a wide letter is as wide as it is.
    expect(of('ab\t漢').width, 40 + 20);
    expect(of('漢\tb').width, 20 + 30 + 10);
    // Letters that join are asked for, and only their piece is.
    final asked = <String>[];
    expect(of('${'x' * 1000}e\u0301', asked: asked).width, 10010);
    expect(asked, ['e\u0301']);
    // So is everything in a font with letters of different widths.
    expect(of('ii', letter: null).width, 10);
    // Never between the halves of a letter.
    expect(of('x${'👍' * 1200}').from, [0, 999, 1999, 2401]);
  });
}
