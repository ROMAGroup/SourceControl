// The Agents and Imports screens, and the frame around every screen.
import 'package:flutter/widgets.dart';

import 'agents_model.dart';
import 'agents_source.dart';
import 'parts.dart';
import 'theme.dart';

class Frame extends StatelessWidget {
  const Frame({
    super.key,
    required this.model,
    required this.where,
    required this.child,
    this.tabs,
  });
  final ScreenModel model;
  final String where;
  final Widget child;
  final Widget? tabs;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return ColoredBox(
      color: t.ground,
      child: DefaultTextStyle(
        style: TextStyle(
          color: t.ink,
          fontSize: 14,
          fontFeatures: const [FontFeature.tabularFigures()],
        ),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Rail(
              tokens: t,
              id: 'where',
              where: where,
              label: where,
              loading: model.loading,
              onRefresh: model.refresh,
              tabs: tabs,
            ),
            if (model.error case final e?) ErrorBar(e, tokens: t),
            Expanded(child: child),
          ],
        ),
      ),
    );
  }
}

/// How many of [n], in words.
String countOf(int n, String one, String many) =>
    n == 0 ? 'No $many' : '$n ${n == 1 ? one : many}';

class AgentsScreen extends StatelessWidget {
  const AgentsScreen({super.key, required this.model, this.tabs});
  final AgentsModel model;
  final Widget? tabs;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final run = model.run;
      return Frame(
        model: model,
        tabs: tabs,
        where: model.loadedAt == null
            ? 'Not loaded'
            : countOf(model.runs.length, 'agent run', 'agent runs'),
        child: TwoPanes(
          first: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              _StartPanel(model: model, tokens: t),
              const SizedBox(height: 16),
              _RunsPanel(model: model, tokens: t),
            ],
          ),
          second: run == null
              ? Panel(
                  title: 'Run',
                  tokens: t,
                  children: [Empty('Choose a run to see what it did.', t)],
                )
              : _RunPanel(model: model, run: run, tokens: t),
        ),
      );
    },
  );
}

class _StartPanel extends StatefulWidget {
  const _StartPanel({required this.model, required this.tokens});
  final AgentsModel model;
  final Tokens tokens;

  @override
  State<_StartPanel> createState() => _StartPanelState();
}

class _StartPanelState extends State<_StartPanel> {
  late final _text = TextEditingController(text: widget.model.task);
  final _focus = FocusNode();

  @override
  void initState() {
    super.initState();
    _text.addListener(() => widget.model.setTask(_text.text));
    _focus.addListener(() => setState(() {}));
  }

  @override
  void didUpdateWidget(_StartPanel old) {
    super.didUpdateWidget(old);
    // The model cleared it, or gave it back after a failed start. After
    // this frame: the controller tells its listeners at once.
    if (_text.text != widget.model.task) {
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (mounted && _text.text != widget.model.task) {
          _text.text = widget.model.task;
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
    final t = widget.tokens;
    final m = widget.model;
    return Panel(
      title: 'Give an agent a task',
      tokens: t,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              Text(
                'It works by itself in its own copy, without private files: '
                'it sets up, builds, tests and mends until everything '
                'passes. Its work waits on a branch until you merge it. '
                'Environment says what an agent may do.',
                style: TextStyle(color: t.muted),
              ),
              const SizedBox(height: 10),
              Semantics(
                identifier: 'task',
                label: 'What should the agent do?',
                child: GestureDetector(
                  excludeFromSemantics: true,
                  onTap: _focus.requestFocus,
                  child: Container(
                    constraints: const BoxConstraints(minHeight: 72),
                    padding: const EdgeInsets.all(10),
                    decoration: BoxDecoration(
                      border: Border.all(
                        color: _focus.hasFocus ? t.focus : t.line,
                        width: 2,
                      ),
                      borderRadius: BorderRadius.circular(6),
                    ),
                    child: EditableText(
                      controller: _text,
                      focusNode: _focus,
                      style: TextStyle(color: t.ink, fontSize: 14),
                      cursorColor: t.focus,
                      backgroundCursorColor: t.muted,
                      selectionColor: t.focus.withValues(alpha: 0.25),
                      maxLines: null,
                    ),
                  ),
                ),
              ),
              const SizedBox(height: 10),
              if (m.loadedAt != null && m.installed.isEmpty)
                Text(
                  'No agent program is installed. Install Claude Code, Codex '
                  'or Gemini CLI, then press Refresh.',
                  style: TextStyle(color: t.muted),
                )
              else
                Wrap(
                  spacing: 8,
                  runSpacing: 8,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    for (final h in m.installed)
                      Semantics(
                        identifier: AgentsModel.harnessId(h.name),
                        button: true,
                        inMutuallyExclusiveGroup: true,
                        checked: m.harness == h.name,
                        child: Pressable(
                          onPressed: () => m.choose(h.name),
                          child: _Chip(
                            m.harness == h.name ? '✓ ${h.name}' : h.name,
                            on: m.harness == h.name,
                            tokens: t,
                          ),
                        ),
                      ),
                    Semantics(
                      identifier: 'start',
                      button: true,
                      enabled: m.canStart,
                      child: Pressable(
                        onPressed: m.canStart ? m.start : null,
                        child: Container(
                          padding: const EdgeInsets.symmetric(
                            horizontal: 14,
                            vertical: 6,
                          ),
                          decoration: BoxDecoration(
                            color: m.canStart ? t.ink : null,
                            border: Border.all(
                              color: m.canStart ? t.ink : t.line,
                            ),
                            borderRadius: BorderRadius.circular(6),
                          ),
                          child: Text(
                            'Start',
                            style: TextStyle(
                              color: m.canStart ? t.panel : t.muted,
                            ),
                          ),
                        ),
                      ),
                    ),
                    if (m.working > 0)
                      Text(
                        '${m.working} working',
                        style: TextStyle(color: t.muted),
                      ),
                  ],
                ),
            ],
          ),
        ),
      ],
    );
  }
}

class _Chip extends StatelessWidget {
  const _Chip(this.text, {required this.on, required this.tokens});
  final String text;
  final bool on;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.symmetric(horizontal: 12, vertical: 6),
    decoration: BoxDecoration(
      border: Border.all(color: on ? tokens.focus : tokens.line),
      borderRadius: BorderRadius.circular(6),
    ),
    child: Text(
      text,
      style: TextStyle(fontWeight: on ? FontWeight.w600 : null),
    ),
  );
}

class _RunsPanel extends StatelessWidget {
  const _RunsPanel({required this.model, required this.tokens});
  final AgentsModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Panel(
    title: 'Runs',
    tokens: tokens,
    children: [
      if (model.loadedAt == null)
        Empty('Press Refresh to read this repository.', tokens)
      else if (model.runs.isEmpty)
        Empty('No agent has worked here yet.', tokens),
      for (final r in model.runs)
        Semantics(
          identifier: AgentsModel.runId(r.id),
          selected: model.selected == r.id,
          button: true,
          child: Pressable(
            radius: 0,
            onPressed: () => model.select(model.selected == r.id ? null : r.id),
            child: Container(
              color: model.selected == r.id
                  ? tokens.focus.withValues(alpha: 0.10)
                  : null,
              padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
              child: Row(
                children: [
                  Expanded(
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Text(
                          r.task,
                          maxLines: 2,
                          overflow: TextOverflow.ellipsis,
                          style: TextStyle(
                            fontWeight: model.selected == r.id
                                ? FontWeight.w700
                                : null,
                          ),
                        ),
                        Text(
                          '${r.harness} · ${countOf(r.changed, 'file', 'files')} changed',
                          style: TextStyle(color: tokens.muted, fontSize: 12),
                        ),
                      ],
                    ),
                  ),
                  const SizedBox(width: 12),
                  Badge(
                    outcomeWords(r.outcome),
                    r.needsYou ? tokens.error : tokens.muted,
                  ),
                ],
              ),
            ),
          ),
        ),
      const SizedBox(height: 8),
    ],
  );
}

class _RunPanel extends StatelessWidget {
  const _RunPanel({
    required this.model,
    required this.run,
    required this.tokens,
  });
  final AgentsModel model;
  final AgentRun run;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final reached = model.reached;
    final muted = TextStyle(color: tokens.muted);
    final data = TextStyle(fontFamily: mono, fontSize: 13, color: tokens.ink);
    Widget head(String s) => Padding(
      padding: const EdgeInsets.only(top: 14, bottom: 4),
      child: Text(s, style: const TextStyle(fontWeight: FontWeight.w600)),
    );
    return Panel(
      title: 'Run',
      tokens: tokens,
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(run.task),
              Text(
                '${outcomeWords(run.outcome)} · ${run.harness}'
                '${run.shell ? ' · could run commands' : ''}'
                '${run.private ? ' · had the private files' : ''}'
                '${run.sentBack == 0 ? '' : ' · mended ${countOf(run.sentBack, 'time', 'times')}'}'
                '${run.merged ? ' · merged' : ''}',
                style: muted,
              ),
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Wrap(
                  spacing: 4,
                  runSpacing: 4,
                  children: [
                    if (run.running && !run.open)
                      Btn('Stop', id: 'stop-run', onPressed: model.stop),
                    if (run.canMerge)
                      Btn(
                        'Merge',
                        id: 'merge-run',
                        main: true,
                        onPressed: model.merge,
                      ),
                    if (run.changed > 0 && model.diff == null)
                      Btn(
                        'Show the lines',
                        id: 'show-diff',
                        onPressed: model.showDiff,
                      ),
                  ],
                ),
              ),
              if (run.notes.isNotEmpty) ...[
                head('Look at this first'),
                for (final n in run.notes) Text(n),
              ],
              if (run.checks.isNotEmpty) ...[
                head('Checked'),
                for (final c in run.checks)
                  Text(
                    '${c.name} ${c.passed ? 'passed' : 'failed'} in '
                    '${c.seconds.toStringAsFixed(1)} s',
                    style: TextStyle(color: c.passed ? null : tokens.error),
                  ),
              ],
              if (run.why case final w?) ...[head('Why'), Text(w)],
              if (run.summary.isNotEmpty) ...[
                head('What the agent says'),
                Text(run.summary),
              ],
              if (run.files.isNotEmpty) ...[
                head('Changed'),
                for (final f in run.files) Text(f, style: data),
                if (run.moreFiles > 0)
                  Text('and ${run.moreFiles} more', style: muted),
                head('To take it'),
                Text('sc diff ${_short(run.base)} ${run.branch}', style: data),
                Text('sc merge ${run.branch}', style: data),
              ],
              if (model.diff case final d?) ...[
                head('Lines'),
                _Lines(d, tokens),
              ],
              if (run.leftOut.isNotEmpty) ...[
                head('Not on the branch'),
                Text(
                  'Private here, never stored, or not a plain file. '
                  '`sc agent show ${run.id}` says where its copy is.',
                  style: muted,
                ),
                for (final f in run.leftOut) Text(f, style: data),
                if (run.moreLeftOut > 0)
                  Text('and ${run.moreLeftOut} more', style: muted),
              ],
              head('Reached outside'),
              if (reached.isEmpty) Text('Nothing', style: muted),
              for (final e in reached.reversed)
                Text(
                  '${e.outcome == 'ok' ? '' : '${e.outcome}: '}${e.target}'
                  '${e.why == null ? '' : ' (${e.why})'}',
                  style: data,
                ),
            ],
          ),
        ),
      ],
    );
  }
}

/// A diff: what came and went, tinted, and marked with + and - too.
class _Lines extends StatelessWidget {
  const _Lines(this.diff, this.tokens);
  final String diff;
  final Tokens tokens;
  static const _most = 1000;

  @override
  Widget build(BuildContext context) {
    final all = diff.trimRight().split('\n');
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        for (final l in all.take(_most))
          Container(
            // The names of the files are not lines of them.
            color: l.startsWith('+++ ') || l.startsWith('--- ')
                ? null
                : l.startsWith('+')
                ? tokens.good.withValues(alpha: 0.12)
                : l.startsWith('-')
                ? tokens.error.withValues(alpha: 0.10)
                : null,
            child: Text(
              l,
              style: const TextStyle(fontFamily: mono, fontSize: 12),
            ),
          ),
        if (all.length > _most)
          Text(
            'and ${all.length - _most} more lines',
            style: TextStyle(color: tokens.muted),
          ),
      ],
    );
  }
}

String _short(String id) => id.length < 12 ? id : id.substring(0, 12);

class ImportsScreen extends StatelessWidget {
  const ImportsScreen({super.key, required this.model, this.tabs});
  final ImportsModel model;
  final Widget? tabs;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final all = model.imports;
      return Frame(
        model: model,
        tabs: tabs,
        where: all == null
            ? 'Not loaded'
            : countOf(all.length, 'import', 'imports'),
        child: LayoutBuilder(
          builder: (context, box) => ListView(
            padding: EdgeInsets.all(box.maxWidth < 640 ? 16 : 24),
            children: [
              Panel(
                title: 'Brought in from elsewhere',
                tokens: t,
                children: [
                  if (all == null)
                    Empty('Press Refresh to read this repository.', t)
                  else if (all.isEmpty)
                    Empty(
                      'Nothing yet. `sc github get OWNER/NAME` brings files in '
                      'and keeps their licence.',
                      t,
                    )
                  else
                    Empty(
                      '`sc origins update` brings in newer versions and keeps '
                      'your edits.',
                      t,
                    ),
                  for (final i in all ?? const <Import>[]) _ImportRow(i, t),
                  const SizedBox(height: 8),
                ],
              ),
            ],
          ),
        ),
      );
    },
  );
}

class _ImportRow extends StatelessWidget {
  const _ImportRow(this.i, this.t);
  final Import i;
  final Tokens t;

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(color: t.muted, fontSize: 12);
    return Semantics(
      identifier: ImportsModel.importId(i.record),
      container: true,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    i.place,
                    overflow: TextOverflow.ellipsis,
                    style: const TextStyle(fontFamily: mono, fontSize: 13),
                  ),
                ),
                const SizedBox(width: 12),
                Badge(
                  i.license ?? 'No licence found',
                  i.concern == null ? t.muted : t.error,
                ),
              ],
            ),
            Text(
              'from ${i.url}',
              overflow: TextOverflow.ellipsis,
              style: small,
            ),
            Text(
              '${countOf(i.files, 'file', 'files')}'
              '${i.edited == 0 ? '' : ', ${i.edited} edited here'}'
              '${i.missing == 0 ? '' : ', ${i.missing} missing'}',
              style: small,
            ),
            if (i.concern case final c?)
              Padding(
                padding: const EdgeInsets.only(top: 4),
                child: Text('Before you ship it: $c'),
              ),
          ],
        ),
      ),
    );
  }
}
