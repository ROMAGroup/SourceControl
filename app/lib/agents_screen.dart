// The Agents and Imports screens.
import 'package:flutter/widgets.dart';

import 'agents_model.dart';
import 'agents_source.dart';
import 'fields.dart';
import 'model.dart';
import 'panels.dart';
import 'parts.dart';
import 'theme.dart';

class AgentsScreen extends StatelessWidget {
  const AgentsScreen({super.key, required this.model});
  final AgentsModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final run = model.run;
      return TwoPanes(
        first: [
          _StartPanel(model: model, tokens: t),
          TwoPanes.gap,
          _RunsPanel(model: model, tokens: t),
        ],
        second: [
          if (run == null)
            Panel(
              title: 'Run',
              tokens: t,
              children: [Empty('Choose a run to see what it did.', t)],
            )
          else
            _RunPanel(model: model, run: run, tokens: t),
        ],
      );
    },
  );
}

class _StartPanel extends StatelessWidget {
  const _StartPanel({required this.model, required this.tokens});
  final AgentsModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final m = model;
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
              Field(
                id: 'task',
                label: 'What should the agent do?',
                showLabel: false,
                lines: 8,
                text: m.task,
                onChanged: m.setTask,
                onSubmit: m.start,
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
                      Btn(
                        h.name,
                        id: AgentsModel.harnessId(h.name),
                        radio: true,
                        on: m.harness == h.name,
                        onPressed: () => m.choose(h.name),
                      ),
                    Btn(
                      'Start',
                      id: 'start',
                      main: true,
                      onPressed: m.canStart ? m.start : null,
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
        Empty(readHint(model), tokens)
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
                        onPressed: model.busy ? null : model.merge,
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
            child: Text(l, style: TextStyle(fontFamily: mono, fontSize: 12)),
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
  const ImportsScreen({super.key, required this.model});
  final ImportsModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final t = Tokens.of(context);
      final all = model.imports;
      return LayoutBuilder(
        builder: (context, box) => CustomScrollView(
          slivers: [
            SliverPadding(
              padding: EdgeInsets.all(box.maxWidth < 640 ? 12 : 16),
              sliver: Panel(
                title: 'Brought in from elsewhere',
                tokens: t,
                children: [
                  if (all == null)
                    Empty(readHint(model), t)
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
                ],
              ),
            ),
          ],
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
                    style: TextStyle(fontFamily: mono, fontSize: 13),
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
