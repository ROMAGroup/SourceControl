// The Code screen: files, the editor, and what the project's commands print.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'agents_screen.dart';
import 'code_model.dart';
import 'code_source.dart';
import 'editor.dart';
import 'parts.dart';
import 'theme.dart';

class CodeScreen extends StatelessWidget {
  const CodeScreen({super.key, required this.model, this.tabs});
  final CodeModel model;
  final Widget? tabs;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final n = model.files.length;
      final e = model.edited.length;
      final files = _Files(model: model, tokens: t);
      final editor = _Editor(model: model, tokens: t);
      final output = _Output(model: model, tokens: t);
      return CallbackShortcuts(
        bindings: {
          const SingleActivator(LogicalKeyboardKey.keyS, control: true):
              model.save,
          const SingleActivator(LogicalKeyboardKey.keyS, meta: true):
              model.save,
        },
        child: Frame(
          model: model,
          tabs: tabs,
          where: model.loadedAt == null
              ? 'Not loaded'
              : '${countOf(n, 'file', 'files')}, $e changed',
          child: LayoutBuilder(
            builder: (context, box) {
              final gap = box.maxWidth < 640 ? 8.0 : 16.0;
              if (box.maxWidth < 900) {
                return ListView(
                  padding: EdgeInsets.all(gap),
                  children: [
                    SizedBox(height: 260, child: files),
                    SizedBox(height: gap),
                    SizedBox(height: 420, child: editor),
                    SizedBox(height: gap),
                    SizedBox(height: 360, child: output),
                  ],
                );
              }
              return Padding(
                padding: EdgeInsets.all(gap),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    SizedBox(width: 280, child: files),
                    SizedBox(width: gap),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Expanded(flex: 3, child: editor),
                          SizedBox(height: gap),
                          Expanded(flex: 2, child: output),
                        ],
                      ),
                    ),
                  ],
                ),
              );
            },
          ),
        ),
      );
    },
  );
}

/// A panel that fills its space.
class _Box extends StatelessWidget {
  const _Box({required this.tokens, required this.children});
  final Tokens tokens;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) => Container(
    decoration: BoxDecoration(
      color: tokens.panel,
      border: Border.all(color: tokens.line),
      borderRadius: BorderRadius.circular(8),
    ),
    clipBehavior: Clip.antiAlias,
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: children,
    ),
  );
}

class _Files extends StatelessWidget {
  const _Files({required this.model, required this.tokens});
  final CodeModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final m = model;
    final hits = m.hits;
    final rows = hits == null ? m.rows : const <FileRow>[];
    return _Box(
      tokens: t,
      children: [
        Padding(
          padding: const EdgeInsets.all(8),
          child: Field(
            id: 'find',
            label: 'Find files or text',
            showLabel: false,
            text: m.find,
            onChanged: m.setFind,
            onSubmit: m.search,
          ),
        ),
        if (m.find.trim().isNotEmpty)
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 8),
            child: Wrap(
              spacing: 4,
              runSpacing: 4,
              children: [
                Btn('Search in files', id: 'search', onPressed: m.search),
                Btn('Clear', id: 'clear-find', onPressed: m.clearFind),
                if (m.canCreate)
                  Btn(
                    'New file',
                    id: 'create',
                    label: 'New file ${m.find.trim()}',
                    onPressed: m.create,
                  ),
              ],
            ),
          ),
        Expanded(
          child: m.loadedAt == null
              ? Empty('Press Refresh to read this project.', t)
              : hits != null && hits.isEmpty
              ? Empty('That text is in no file.', t)
              : hits == null && rows.isEmpty
              ? Empty(
                  m.find.trim().isEmpty
                      ? 'No files yet. Type a name above to make one.'
                      : 'No file is called that. Search in files looks for '
                            'the text.',
                  t,
                )
              : ListView.builder(
                  itemCount: hits?.length ?? rows.length,
                  itemBuilder: (context, i) =>
                      hits == null ? _file(rows[i]) : _hit(hits[i]),
                ),
        ),
      ],
    );
  }

  Widget _row({
    required String id,
    required bool on,
    required VoidCallback press,
    required Widget child,
    bool? open,
    double indent = 0,
  }) => Semantics(
    identifier: id,
    button: true,
    selected: on,
    expanded: open,
    child: Pressable(
      radius: 0,
      onPressed: press,
      child: Container(
        color: on ? tokens.focus.withValues(alpha: 0.10) : null,
        padding: EdgeInsets.fromLTRB(8 + indent, 3, 8, 3),
        child: child,
      ),
    ),
  );

  Widget _file(FileRow r) {
    final on = !r.folder && model.current == r.path;
    final how = model.edited[r.path];
    final some =
        r.folder &&
        r.open == false &&
        model.edited.keys.any((p) => p.startsWith('${r.path}/'));
    return _row(
      id: r.folder ? CodeModel.folderId(r.path) : CodeModel.fileId(r.path),
      on: on,
      open: r.open,
      indent: r.depth * 14,
      press: () => r.folder ? model.toggle(r.path) : model.open(r.path),
      child: Row(
        children: [
          SizedBox(
            width: 16,
            child: r.folder
                ? ExcludeSemantics(
                    child: Align(
                      alignment: Alignment.centerLeft,
                      child: CustomPaint(
                        size: const Size(8, 8),
                        painter: _Arrow(down: r.open!, color: tokens.muted),
                      ),
                    ),
                  )
                : null,
          ),
          Expanded(
            child: Text(
              // Found by its path, so show the path.
              model.find.trim().isEmpty ? r.name : r.path,
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: TextStyle(
                fontFamily: mono,
                fontSize: 13,
                fontWeight: on ? FontWeight.w700 : null,
              ),
            ),
          ),
          if (how != null || some)
            Padding(
              padding: const EdgeInsets.only(left: 6),
              child: Text(
                how ?? 'changes',
                style: TextStyle(color: tokens.muted, fontSize: 12),
              ),
            ),
        ],
      ),
    );
  }

  Widget _hit(Hit h) => _row(
    id: CodeModel.hitId(h),
    on: false,
    press: () => model.open(h.path, at: h.line),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        Text(
          '${h.path}:${h.line}',
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: TextStyle(color: tokens.muted, fontSize: 12, fontFamily: mono),
        ),
        Text(
          h.text.trim(),
          maxLines: 1,
          overflow: TextOverflow.ellipsis,
          style: const TextStyle(fontFamily: mono, fontSize: 13),
        ),
      ],
    ),
  );
}

/// Points right when closed, down when open.
class _Arrow extends CustomPainter {
  const _Arrow({required this.down, required this.color});
  final bool down;
  final Color color;

  @override
  void paint(Canvas canvas, Size size) {
    final w = size.width, h = size.height;
    final p = Path();
    if (down) {
      p
        ..moveTo(0, h * 0.25)
        ..lineTo(w / 2, h * 0.75)
        ..lineTo(w, h * 0.25);
    } else {
      p
        ..moveTo(w * 0.25, 0)
        ..lineTo(w * 0.75, h / 2)
        ..lineTo(w * 0.25, h);
    }
    canvas.drawPath(
      p,
      Paint()
        ..color = color
        ..style = PaintingStyle.stroke
        ..strokeWidth = 1.5,
    );
  }

  @override
  bool shouldRepaint(_Arrow old) => old.down != down || old.color != color;
}

class _Editor extends StatelessWidget {
  const _Editor({required this.model, required this.tokens});
  final CodeModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final m = model;
    final d = m.doc;
    return _Box(
      tokens: t,
      children: [
        if (m.docs.isNotEmpty)
          Container(
            decoration: BoxDecoration(
              border: Border(bottom: BorderSide(color: t.line)),
            ),
            padding: const EdgeInsets.all(4),
            child: Wrap(
              spacing: 2,
              children: [
                for (final x in m.docs.values)
                  Semantics(
                    identifier: CodeModel.openId(x.path),
                    label: x.dirty ? '${x.path}, not saved' : x.path,
                    excludeSemantics: true,
                    button: true,
                    selected: x.path == m.current,
                    onTap: () => m.show(x.path),
                    child: Pressable(
                      onPressed: () => m.show(x.path),
                      child: Padding(
                        padding: const EdgeInsets.symmetric(
                          horizontal: 8,
                          vertical: 3,
                        ),
                        child: Text(
                          '${x.path.split('/').last}'
                          '${x.dirty ? ' (not saved)' : ''}',
                          style: TextStyle(
                            fontFamily: mono,
                            fontSize: 13,
                            color: x.path == m.current ? t.ink : t.muted,
                            fontWeight: x.path == m.current
                                ? FontWeight.w700
                                : null,
                          ),
                        ),
                      ),
                    ),
                  ),
              ],
            ),
          ),
        if (d == null)
          Padding(
            padding: const EdgeInsets.only(top: 12),
            child: Empty('Choose a file to read or change it.', t),
          )
        else ...[
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 6, 8, 6),
            child: Wrap(
              spacing: 4,
              runSpacing: 4,
              crossAxisAlignment: WrapCrossAlignment.center,
              children: [
                Padding(
                  padding: const EdgeInsets.only(right: 8),
                  child: Text(
                    d.path,
                    style: TextStyle(
                      color: t.muted,
                      fontFamily: mono,
                      fontSize: 12,
                    ),
                  ),
                ),
                Btn(
                  'Save',
                  id: 'save',
                  main: true,
                  onPressed: d.dirty && !d.moved ? m.save : null,
                ),
                Btn(
                  'Undo all',
                  id: 'revert',
                  onPressed: d.dirty || d.moved ? m.revert : null,
                ),
                if (d.moved)
                  Btn('Save anyway', id: 'overwrite', onPressed: m.overwrite),
                Btn('Close', id: 'close', onPressed: d.dirty ? null : m.close),
                Btn(
                  m.sureDelete ? 'Press again to delete' : 'Delete',
                  id: 'delete',
                  onPressed: d.hash == 'new' ? null : m.delete,
                ),
              ],
            ),
          ),
          if (d.moved)
            Padding(
              padding: const EdgeInsets.fromLTRB(12, 0, 12, 8),
              child: Text(
                'This file was changed by someone else. Undo all takes their '
                'version; Save anyway keeps yours.',
                style: TextStyle(color: t.ink),
              ),
            ),
          Expanded(
            child: CodeEditor(
              key: ValueKey(d.path),
              path: d.path,
              text: d.text,
              onChanged: m.type,
              line: m.line,
            ),
          ),
        ],
      ],
    );
  }
}

class _Output extends StatefulWidget {
  const _Output({required this.model, required this.tokens});
  final CodeModel model;
  final Tokens tokens;

  @override
  State<_Output> createState() => _OutputState();
}

class _OutputState extends State<_Output> {
  final _scroll = ScrollController();
  String _of = '';
  int _length = 0;
  List<String> _lines = const [];

  @override
  void dispose() {
    _scroll.dispose();
    super.dispose();
  }

  /// Splits only when there is more, and stays at the end when it is there.
  void _take() {
    final m = widget.model;
    final id = m.job?.id ?? '';
    if (id == _of && m.output.length == _length) return;
    final end =
        id != _of ||
        !_scroll.hasClients ||
        _scroll.offset >= _scroll.position.maxScrollExtent - 24;
    _of = id;
    _length = m.output.length;
    _lines = m.output.trimRight().split('\n');
    if (_lines.length == 1 && _lines.single.isEmpty) _lines = const [];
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
    final m = widget.model;
    final j = m.job;
    final places = m.places;
    return _Box(
      tokens: t,
      children: [
        Padding(
          padding: const EdgeInsets.all(8),
          child: Wrap(
            spacing: 4,
            runSpacing: 4,
            crossAxisAlignment: WrapCrossAlignment.center,
            children: [
              for (final b in m.buttons)
                Btn(
                  _name(b),
                  id: CodeModel.taskId(b),
                  label: b,
                  onPressed: () => m.runTask(b),
                ),
              ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 320),
                child: Field(
                  id: 'command',
                  label: 'Command',
                  showLabel: false,
                  code: true,
                  text: m.command,
                  onChanged: m.setCommand,
                  onSubmit: m.runCommand,
                ),
              ),
              Btn(
                'Run',
                id: 'run',
                onPressed: m.command.trim().isEmpty ? null : m.runCommand,
              ),
              if (m.running) Btn('Stop', id: 'stop', onPressed: m.stop),
            ],
          ),
        ),
        if (m.jobs.isNotEmpty)
          SizedBox(
            height: 30,
            child: ListView(
              scrollDirection: Axis.horizontal,
              padding: const EdgeInsets.symmetric(horizontal: 8),
              children: [for (final x in m.jobs) _job(x, t, j?.id == x.id)],
            ),
          ),
        if (j != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 6, 12, 6),
            child: Text(
              '\$ ${j.command}',
              maxLines: 1,
              overflow: TextOverflow.ellipsis,
              style: const TextStyle(fontFamily: mono, fontSize: 13),
            ),
          ),
        if (places.isNotEmpty)
          Padding(
            padding: const EdgeInsets.fromLTRB(8, 0, 8, 6),
            child: Wrap(
              spacing: 4,
              runSpacing: 4,
              children: [
                for (final p in places)
                  Btn(
                    '${p.path.split('/').last}:${p.line}',
                    id: p.id,
                    label: '${p.path}, line ${p.line}',
                    onPressed: () => m.open(p.path, at: p.line),
                  ),
              ],
            ),
          ),
        Expanded(
          child: j == null
              ? Empty(
                  m.buttons.isEmpty
                      ? 'Run a command here, or say on Environment how this '
                            'project is built and tested.'
                      : 'Build or test the project, or run a command.',
                  t,
                )
              : _lines.isEmpty
              ? Empty(
                  j.running ? 'It printed nothing yet.' : 'It printed nothing.',
                  t,
                )
              : RawScrollbar(
                  controller: _scroll,
                  thumbColor: t.muted.withValues(alpha: 0.5),
                  child: ListView.builder(
                    controller: _scroll,
                    padding: const EdgeInsets.fromLTRB(12, 0, 12, 8),
                    itemCount: _lines.length,
                    itemBuilder: (context, i) => Text(
                      _lines[i],
                      style: const TextStyle(
                        fontFamily: mono,
                        fontSize: 13,
                        height: 1.4,
                      ),
                    ),
                  ),
                ),
        ),
      ],
    );
  }

  static String _name(String task) => switch (task) {
    'setup' => 'Set up',
    'build' => 'Build',
    'test' => 'Test',
    _ => task,
  };

  Widget _job(Job x, Tokens t, bool on) {
    final bad = const {'failed', 'timed-out'}.contains(x.state);
    return Semantics(
      identifier: CodeModel.jobId(x.id),
      button: true,
      selected: on,
      child: Pressable(
        onPressed: () => widget.model.showJob(x),
        child: Padding(
          padding: const EdgeInsets.symmetric(horizontal: 8, vertical: 3),
          child: Text.rich(
            TextSpan(
              children: [
                TextSpan(
                  text: '${x.agent == null ? '' : '${x.agent}: '}${x.name} ',
                ),
                TextSpan(
                  text: jobWords(x.state),
                  style: TextStyle(
                    color: bad
                        ? t.error
                        : x.state == 'passed'
                        ? t.good
                        : t.muted,
                  ),
                ),
              ],
            ),
            style: TextStyle(
              fontSize: 13,
              fontWeight: on ? FontWeight.w700 : null,
              decoration: on ? TextDecoration.underline : null,
            ),
          ),
        ),
      ),
    );
  }
}
