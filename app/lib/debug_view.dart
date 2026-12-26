// A program that stops where someone wants it to, on the screen: the keys,
// what is beside the lines of the editor, and where it stands.
import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'code_model.dart';
import 'debug_model.dart';
import 'diff.dart';
import 'editor.dart';
import 'fields.dart';
import 'parts.dart';
import 'theme.dart';

/// F9 stops at the line with the cursor. While a program is debugged, F5
/// goes on, Shift+F5 ends it, F6 pauses, F10 steps over, F11 into and
/// Shift+F11 out.
Map<ShortcutActivator, VoidCallback> debugKeys(
  Debugging of, {
  required bool inText,
}) => {
  if (inText) const SingleActivator(LogicalKeyboardKey.f9): of.toggle,
  if (of.on) ...{
    const SingleActivator(LogicalKeyboardKey.f5): () => of.move('go'),
    const SingleActivator(LogicalKeyboardKey.f5, shift: true): of.stop,
    const SingleActivator(LogicalKeyboardKey.f6): () => of.move('pause'),
    const SingleActivator(LogicalKeyboardKey.f10): () => of.move('over'),
    const SingleActivator(LogicalKeyboardKey.f11): () => of.move('into'),
    const SingleActivator(LogicalKeyboardKey.f11, shift: true): () =>
        of.move('out'),
  },
};

/// What stands beside the lines of the file [path].
Beside besideOf(Debugging of, String path, {required bool locked}) => Beside(
  dots: {
    for (final s in of.stops[path] ?? const <Stopper>[])
      s.line: s.ok == false
          ? Dot.never
          : s.when.trim().isEmpty
          ? Dot.stop
          : Dot.only,
  },
  at: of.lineIn(path),
  top: of.atTop,
  press: (line) => locked ? null : of.toggle((path, line)),
);

/// In place of what commands print.
class DebugView extends StatelessWidget {
  const DebugView({super.key, required this.code});
  final CodeModel code;
  Debugging get of => code.debug;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: of,
    builder: (context, _) {
      final t = Tokens.of(context);
      final values = _Values(of: of, tokens: t);
      final where = _Where(of: of, code: code, tokens: t);
      final said = _Said(of: of, tokens: t);
      return LayoutBuilder(
        builder: (context, all) => Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            // What was said can be long, and the panel low.
            ConstrainedBox(
              constraints: BoxConstraints(maxHeight: all.maxHeight * 0.6),
              child: SingleChildScrollView(
                child: _Top(of: of, code: code, tokens: t),
              ),
            ),
            Expanded(
              child: LayoutBuilder(
                builder: (context, box) {
                  if (box.maxWidth < 720) {
                    return ListView(
                      children: [
                        SizedBox(height: 180, child: values),
                        SizedBox(height: 160, child: where),
                        SizedBox(height: 160, child: said),
                      ],
                    );
                  }
                  final line = BoxDecoration(
                    border: Border(left: BorderSide(color: t.line)),
                  );
                  return Row(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    children: [
                      Expanded(flex: 4, child: values),
                      Expanded(
                        flex: 3,
                        child: DecoratedBox(decoration: line, child: where),
                      ),
                      Expanded(
                        flex: 4,
                        child: DecoratedBox(decoration: line, child: said),
                      ),
                    ],
                  );
                },
              ),
            ),
          ],
        ),
      );
    },
  );
}

class _Top extends StatelessWidget {
  const _Top({required this.of, required this.code, required this.tokens});
  final Debugging of;
  final CodeModel code;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final here = of.here, stop = of.stopHere;
    Widget text(String s, {bool bad = false}) => Padding(
      padding: const EdgeInsets.symmetric(horizontal: 4, vertical: 2),
      child: Semantics(
        liveRegion: true,
        child: Text(
          s.split('\n').map(plain).join('\n'),
          maxLines: 6,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(color: bad ? t.review : t.ink, fontSize: 13),
        ),
      ),
    );
    return Padding(
      padding: const EdgeInsets.fromLTRB(8, 4, 8, 6),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Wrap(
            spacing: 4,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              if (of.state == 'running')
                Btn(
                  'Pause',
                  id: 'debug-pause',
                  onPressed: () => of.move('pause'),
                ),
              if (of.stopped)
                for (final (how, name) in const [
                  ('go', 'Go on'),
                  ('over', 'Step over'),
                  ('into', 'Step into'),
                  ('out', 'Step out'),
                ])
                  Btn(
                    name,
                    id: 'debug-$how',
                    main: how == 'go',
                    onPressed: () => of.move(how),
                  ),
              if (of.on) Btn('End it', id: 'debug-stop', onPressed: of.stop),
              if (here != null)
                Semantics(
                  toggled: stop != null,
                  child: Btn(
                    stop == null ? 'Stop here' : 'Do not stop here',
                    label: Debugging.hereWords(here.$2, stop),
                    id: 'stop-here',
                    onPressed: of.toggle,
                  ),
                ),
              if (stop != null)
                ConstrainedBox(
                  constraints: const BoxConstraints(maxWidth: 170),
                  child: Field(
                    id: 'stop-if',
                    label: 'Only when',
                    hint: 'Only when n > 3',
                    showLabel: false,
                    code: true,
                    text: stop.when,
                    onChanged: of.when,
                    onSubmit: of.whenDone,
                  ),
                ),
              if (of.words.isNotEmpty) text(of.words),
            ],
          ),
          if (of.text.isNotEmpty) text(of.text, bad: true),
          if (of.said case final s?) text(s, bad: true),
          if (!of.on && of.state == null)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Wrap(
                spacing: 4,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(
                    of.offers.isEmpty
                        ? 'Write a command above, such as cargo run or '
                              'python app.py, and press Debug.'
                        : 'Write a command above and press Debug, or start',
                    style: TextStyle(color: t.muted, fontSize: 13),
                  ),
                ],
              ),
            ),
          if (!of.on && of.offers.isNotEmpty)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Wrap(
                spacing: 4,
                runSpacing: 4,
                children: [
                  for (final (i, c) in of.offers.indexed)
                    Btn(
                      'Debug ${plain(c)}',
                      id: 'debug-this:$i',
                      onPressed: () => of.start(c),
                    ),
                ],
              ),
            ),
        ],
      ),
    );
  }
}

class _Row extends StatelessWidget {
  const _Row({
    required this.id,
    required this.press,
    required this.child,
    required this.tokens,
    this.on = false,
    this.open,
    this.indent = 0,
  });
  final String id;
  final VoidCallback press;
  final Widget child;
  final Tokens tokens;
  final bool on;
  final bool? open;
  final double indent;

  @override
  Widget build(BuildContext context) => Semantics(
    identifier: id,
    button: true,
    selected: on,
    expanded: open,
    child: Pressable(
      radius: 0,
      onPressed: press,
      child: Container(
        color: on ? tokens.focus.withValues(alpha: 0.10) : null,
        padding: EdgeInsets.fromLTRB(8 + indent, 2, 8, 2),
        child: child,
      ),
    ),
  );
}

/// What variables hold, and what is watched.
class _Values extends StatelessWidget {
  const _Values({required this.of, required this.tokens});
  final Debugging of;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final rows = of.values;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Expanded(
          child: rows.isEmpty
              ? Empty('Variables show here when it stops.', t)
              : ListView.builder(
                  itemCount: rows.length,
                  itemBuilder: (context, i) => _value(rows[i], t),
                ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(8, 4, 8, 8),
          child: Row(
            children: [
              Expanded(
                child: Field(
                  id: 'watch',
                  label: 'Watch',
                  hint: 'Watch, such as items.len()',
                  showLabel: false,
                  code: true,
                  text: of.watch,
                  onChanged: of.setWatch,
                  onSubmit: of.addWatch,
                ),
              ),
              const SizedBox(width: 4),
              Btn(
                'Add',
                id: 'add-watch',
                onPressed: of.watch.trim().isEmpty ? null : of.addWatch,
              ),
            ],
          ),
        ),
      ],
    );
  }

  Widget _value(ValueRow row, Tokens t) {
    final (id, depth, h) = row;
    final code = TextStyle(fontFamily: mono, fontSize: 13, color: t.ink);
    final muted = code.copyWith(color: t.muted);
    if (id.endsWith('+')) {
      return _Row(
        id: Debugging.valueId(id),
        press: () => of.press(id),
        tokens: t,
        indent: depth * 14,
        child: Text('more…', style: muted),
      );
    }
    final watch = depth == 0 && id.startsWith('w');
    final text = Text.rich(
      TextSpan(
        style: code,
        children: [
          TextSpan(
            text: plain(h.name),
            style: h.scope
                ? const TextStyle(fontWeight: FontWeight.w600)
                : null,
          ),
          if (h.value.isNotEmpty) ...[
            TextSpan(text: ' = ', style: muted),
            TextSpan(
              text: h.open && h.ref == 0
                  ? h.value.split('\n').map(plain).join('\n')
                  : plain(h.value),
            ),
          ],
          if (h.type.isNotEmpty && !h.scope)
            TextSpan(text: '  ${plain(h.type)}', style: muted),
          if (h.error case final e?)
            TextSpan(
              text: '  ${plain(e)}',
              style: muted.copyWith(color: t.review),
            ),
        ],
      ),
      maxLines: h.open && h.ref == 0 ? 40 : 1,
      overflow: TextOverflow.ellipsis,
    );
    final line = _Row(
      id: Debugging.valueId(id),
      press: () => of.press(id),
      tokens: t,
      open: h.ref == 0 ? null : h.open,
      indent: depth * 14,
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          SizedBox(
            width: 14,
            child: h.ref == 0
                ? null
                : ExcludeSemantics(
                    child: Text(h.open ? '▾' : '▸', style: muted),
                  ),
          ),
          Expanded(child: text),
        ],
      ),
    );
    if (!watch) return line;
    final i = int.parse(id.substring(1));
    return Row(
      children: [
        Expanded(child: line),
        Btn(
          'Drop',
          id: 'drop-watch:$i',
          label: 'Do not watch ${plain(h.name)}',
          onPressed: () => of.dropWatch(i),
        ),
        const SizedBox(width: 8),
      ],
    );
  }
}

/// The calls it is in, and the lines where it is to stop.
class _Where extends StatelessWidget {
  const _Where({required this.of, required this.code, required this.tokens});
  final Debugging of;
  final CodeModel code;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final muted = TextStyle(color: t.muted, fontSize: 12, fontFamily: mono);
    final all = of.all;
    Widget title(String s) => Padding(
      padding: const EdgeInsets.fromLTRB(8, 6, 8, 2),
      child: Semantics(
        header: true,
        child: Text(
          s,
          style: const TextStyle(fontWeight: FontWeight.w600, fontSize: 13),
        ),
      ),
    );
    return SingleChildScrollView(
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          if (of.threads.length > 1)
            Padding(
              padding: const EdgeInsets.fromLTRB(8, 4, 8, 0),
              child: Wrap(
                spacing: 4,
                runSpacing: 4,
                children: [
                  for (final (id, name) in of.threads)
                    Btn(
                      name.isEmpty ? '$id' : plain(name),
                      id: 'thread:$id',
                      label: 'Thread $id ${plain(name)}',
                      on: id == of.thread,
                      radio: true,
                      onPressed: () => of.choose(id),
                    ),
                ],
              ),
            ),
          if (of.frames.isNotEmpty) title('Calls'),
          for (final (i, f) in of.frames.indexed)
            _InSight(
              key: ObjectKey(f),
              on: i == of.frame,
              child: _Row(
                id: 'frame:$i',
                on: i == of.frame,
                tokens: t,
                press: () => of.look(i),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(
                      plain(f.name),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontFamily: mono,
                        fontSize: 13,
                        color: f.outside || f.path == null ? t.muted : t.ink,
                        fontWeight: i == of.frame ? FontWeight.w700 : null,
                      ),
                    ),
                    Text(
                      plain(f.outside ? '${f.file}:${f.line}' : f.at),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: muted,
                    ),
                  ],
                ),
              ),
            ),
          if (of.moreFrames)
            Padding(
              padding: const EdgeInsets.all(8),
              child: Text('There are more calls.', style: muted),
            ),
          title('Stops at'),
          if (all.isEmpty)
            Padding(
              padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
              child: Text(
                'Press beside the number of a line, or F9.',
                style: TextStyle(color: t.muted, fontSize: 13),
              ),
            ),
          for (final (p, s) in all)
            Row(
              children: [
                Expanded(
                  child: _Row(
                    id: Debugging.stopId(p, s.line),
                    tokens: t,
                    press: () => unawaited(code.open(p, at: s.line)),
                    child: Text(
                      [
                        '${plain(p)}:${s.line}',
                        if (s.when.trim().isNotEmpty) 'if ${plain(s.when)}',
                        if (s.ok == false)
                          '(not here${s.why == null ? '' : ': ${plain(s.why!)}'})',
                      ].join(' '),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(
                        fontFamily: mono,
                        fontSize: 13,
                        color: s.ok == false ? t.muted : t.ink,
                      ),
                    ),
                  ),
                ),
                Btn(
                  'Drop',
                  id: Debugging.dropId(p, s.line),
                  label: 'Do not stop at ${plain(p)}, line ${s.line}',
                  onPressed: () => of.drop(p, s.line),
                ),
                const SizedBox(width: 8),
              ],
            ),
        ],
      ),
    );
  }
}

/// Brings its row into sight, in its own list only, when that is chosen.
class _InSight extends StatefulWidget {
  const _InSight({super.key, required this.on, required this.child});
  final bool on;
  final Widget child;

  @override
  State<_InSight> createState() => _InSightState();
}

class _InSightState extends State<_InSight> {
  @override
  void initState() {
    super.initState();
    _show();
  }

  @override
  void didUpdateWidget(_InSight old) {
    super.didUpdateWidget(old);
    if (!old.on) _show();
  }

  void _show() {
    if (!widget.on) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final box = mounted ? context.findRenderObject() : null;
      if (box == null) return;
      final list = Scrollable.of(context).position;
      for (final how in const [
        ScrollPositionAlignmentPolicy.keepVisibleAtEnd,
        ScrollPositionAlignmentPolicy.keepVisibleAtStart,
      ]) {
        list.ensureVisible(box, alignmentPolicy: how);
      }
    });
  }

  @override
  Widget build(BuildContext context) => widget.child;
}

/// What the program printed.
class _Said extends StatefulWidget {
  const _Said({required this.of, required this.tokens});
  final Debugging of;
  final Tokens tokens;

  @override
  State<_Said> createState() => _SaidState();
}

class _SaidState extends State<_Said> {
  final _scroll = ScrollController();
  String _of = '';
  List<String> _lines = const [];

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  void _take() {
    final now = widget.of.output;
    if (identical(now, _of)) return;
    final end =
        !_scroll.hasClients ||
        _scroll.offset >= _scroll.position.maxScrollExtent - 24;
    _of = now;
    _lines = now.isEmpty ? const [] : now.trimRight().split('\n');
    if (!end) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (_scroll.hasClients) {
        _scroll.jumpTo(_scroll.position.maxScrollExtent);
      }
    });
  }

  @override
  Widget build(BuildContext context) {
    _take();
    final t = widget.tokens;
    if (_lines.isEmpty) {
      return Empty(
        widget.of.state == null
            ? 'What the program prints shows here.'
            : 'It printed nothing yet.',
        t,
      );
    }
    return RawScrollbar(
      controller: _scroll,
      thumbColor: t.muted.withValues(alpha: 0.5),
      child: ListView.builder(
        controller: _scroll,
        padding: const EdgeInsets.fromLTRB(12, 4, 12, 8),
        itemCount: _lines.length,
        itemBuilder: (context, i) => Text(
          _lines[i],
          style: TextStyle(fontFamily: mono, fontSize: 13, height: 1.4),
        ),
      ),
    );
  }
}
