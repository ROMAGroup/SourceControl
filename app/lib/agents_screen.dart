// The Agents and Imports screens.
import 'package:flutter/widgets.dart';

import 'agents_model.dart';
import 'agents_source.dart';
import 'diff.dart';
import 'fields.dart';
import 'file_view.dart';
import 'frame.dart';
import 'model.dart';
import 'parts.dart';
import 'theme.dart';
import 'work_view.dart';

class AgentsScreen extends StatelessWidget {
  const AgentsScreen({super.key, required this.model});
  final AgentsModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return Panes(
      lists: Stacked(
        first: _Start(model: model, tokens: t),
        second: _Runs(model: model, tokens: t),
      ),
      isOpen: model.isOpen,
      what: '${model.selected} ${model.openFile}',
      open: ({required wide, required back}) =>
          _Run(model: model, tokens: t, wide: wide, back: back),
    );
  }
}

class _Start extends StatelessWidget {
  const _Start({required this.model, required this.tokens});
  final AgentsModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final m = model;
    final none = m.loadedAt != null && m.installed.isEmpty;
    return Box(
      tokens: t,
      fill: false,
      title: 'Give an agent a task',
      children: [
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(12, 0, 12, 12),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Padding(
                  padding: const EdgeInsets.symmetric(horizontal: 4),
                  child: Text(
                    none
                        ? 'No agent program is installed. Install Claude '
                              'Code, Codex or Gemini CLI, then press Refresh.'
                        : 'It works by itself in its own copy: it sets up, '
                              'builds, tests and mends until everything '
                              'passes. It does not see private files, nor what '
                              'you have not committed. Its work waits on a '
                              'branch until you merge it. Environment says '
                              'what an agent may do.',
                    style: TextStyle(color: t.muted),
                  ),
                ),
                const SizedBox(height: 8),
                Field(
                  id: 'task',
                  label: AgentsModel.taskLabel,
                  showLabel: false,
                  lines: 6,
                  text: m.task,
                  onChanged: m.setTask,
                  onSubmit: m.start,
                ),
                if (!none) ...[
                  const SizedBox(height: 8),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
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
                        onPressed: m.ready ? m.start : null,
                      ),
                      if (m.working > 0)
                        Text(
                          '${m.working} working',
                          style: TextStyle(color: t.muted),
                        ),
                      if (m.waiting.isNotEmpty)
                        Text(
                          '${countOf(m.waiting.length, 'task that did not start waits', 'tasks that did not start wait')} '
                          'for the box',
                          style: TextStyle(color: t.muted),
                        ),
                    ],
                  ),
                ],
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// A run that needs someone is red only when it went wrong.
Color _tint(AgentRun r, Tokens t) => switch (r.outcome) {
  'done' || 'no-changes' when r.needsYou => t.review,
  'done' => t.good,
  'running' => t.focus,
  _ => r.needsYou ? t.error : t.muted,
};

class _Runs extends StatelessWidget {
  const _Runs({required this.model, required this.tokens});
  final AgentsModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final now = m.now();
    return Box(
      tokens: tokens,
      title: 'Runs',
      about: m.runs.isEmpty ? null : '${m.runs.length}',
      children: [
        if (m.loadedAt == null)
          Empty(readHint(m), tokens)
        else if (m.runs.isEmpty)
          Empty('No agent has worked here yet.', tokens),
        Expanded(
          child: ListView.builder(
            itemCount: m.runs.length,
            itemBuilder: (context, i) => _row(m.runs[i], now),
          ),
        ),
      ],
    );
  }

  Widget _row(AgentRun r, DateTime now) {
    final on = model.selected == r.id;
    return Semantics(
      identifier: AgentsModel.runId(r.id),
      selected: on,
      button: true,
      child: Pressable(
        radius: 0,
        onPressed: () => model.pressRow(
          AgentsModel.runId(r.id),
          () => model.select(on ? null : r.id),
        ),
        child: Container(
          color: on ? tokens.focus.withValues(alpha: 0.12) : null,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
          child: Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(
                      oneLine(r.task),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontWeight: on ? FontWeight.w700 : null),
                    ),
                    Text(
                      '${plain(r.harness)} · '
                      // Until it ends nobody has counted.
                      '${r.works ? '' : '${countOf(r.changed, 'file', 'files')} changed · '}'
                      '${ago(r.started, now)}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: tokens.muted, fontSize: 12),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Badge(r.ending, _tint(r, tokens)),
            ],
          ),
        ),
      ),
    );
  }
}

/// What an agent or its program says, set apart so that its words are not
/// taken for this app's.
class _Theirs extends StatelessWidget {
  const _Theirs(this.text, {required this.tokens});
  final String text;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Container(
    padding: const EdgeInsets.only(left: 10),
    decoration: BoxDecoration(
      border: Border(left: BorderSide(color: tokens.line, width: 3)),
    ),
    child: Text(paragraphs(text)),
  );
}

/// One run: what it was asked, how it went, its work, and what it reached.
class _Run extends StatelessWidget {
  const _Run({
    required this.model,
    required this.tokens,
    required this.wide,
    required this.back,
  });
  final AgentsModel model;
  final Tokens tokens;
  final bool wide;
  final FocusNode back;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final t = tokens;
    final run = m.run;
    Widget button(String text) =>
        Btn(text, id: 'back', focus: back, onPressed: m.back);
    if (run == null) {
      return Box(
        tokens: t,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 14),
            child: Empty('Choose a run to see what it did, and merge it.', t),
          ),
        ],
      );
    }
    if (m.openFile != null) {
      return WorkFile(
        model: m,
        tokens: t,
        back: button(wide ? 'Back to the run' : 'Back'),
      );
    }
    final muted = TextStyle(color: t.muted);
    final data = TextStyle(fontFamily: mono, fontSize: 13, color: t.ink);
    Widget head(String s) => Padding(
      padding: const EdgeInsets.only(top: 14, bottom: 4),
      child: Semantics(
        header: true,
        child: Text(s, style: const TextStyle(fontWeight: FontWeight.w600)),
      ),
    );
    Widget part(List<Widget> children) => SliverToBoxAdapter(
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 16),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: children,
        ),
      ),
    );
    return Box(
      tokens: t,
      children: [
        OpenTitle(run.ending, back: button(wide ? 'Close' : 'Back')),
        Expanded(
          child: Reading(
            label: 'What this run did',
            builder: (scroll) => CustomScrollView(
              controller: scroll,
              slivers: [
                part([
                  // Here and not in the title: a task can be pages long, and
                  // all of it can be read.
                  Text(
                    paragraphs(run.task),
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    '${plain(run.harness)} · '
                    '${when(run.started)}'
                    '${run.commands ? ' · ${run.works ? 'can' : 'could'} run commands' : ''}'
                    '${run.wholeComputer ? ' that reach this whole computer' : ''}'
                    '${run.private ? ' · ${run.works ? 'has' : 'had'} the private files' : ''}'
                    '${run.sentBack == 0 ? '' : ' · sent back ${countOf(run.sentBack, 'time', 'times')}'}'
                    '${run.merged ? ' · merged' : ''}',
                    style: muted,
                  ),
                  Text(plain(run.id), style: muted),
                  if (run.canStop) ...[
                    const SizedBox(height: 8),
                    Btn(
                      'Stop',
                      id: 'stop-run',
                      label: 'Stop this run',
                      onPressed: m.held ? null : m.stop,
                    ),
                  ],
                  if (run.notes.isNotEmpty) ...[
                    head('Look at this first'),
                    for (final n in run.notes) Text(paragraphs(n)),
                  ],
                  // A note says it too once the work was looked at.
                  if (run.noCommands case final w?
                      when !run.notes.any((n) => n.contains(w))) ...[
                    head('SourceControl builds and tests nothing for it'),
                    Text(paragraphs(w)),
                  ],
                  if (run.checks.isNotEmpty) ...[
                    head('Checked'),
                    for (final c in run.checks)
                      Text(
                        oneLine(c.words),
                        style: TextStyle(color: c.passed ? null : t.error),
                      ),
                  ],
                  if (run.why?.trim() case final w?
                      when w.isNotEmpty && w != run.summary.trim()) ...[
                    head('Why'),
                    _Theirs(w, tokens: t),
                  ],
                  if (run.summary.isNotEmpty) ...[
                    head('What the agent says'),
                    _Theirs(run.summary, tokens: t),
                  ],
                  if (run.changed > 0) ...[
                    const SizedBox(height: 14),
                    MergeLine(model: m, tokens: t),
                    const SizedBox(height: 8),
                    // Its branch is gone: the names `sc` kept are all there is.
                    if (m.cannot != null && m.files == null) ...[
                      for (final f in run.files) Text(plain(f), style: data),
                      if (run.moreFiles > 0)
                        Text('and ${run.moreFiles} more', style: muted),
                    ],
                  ],
                ]),
                ...workFiles(context, m, t),
                part([
                  if (run.leftOut.isNotEmpty) ...[
                    head('Not on the branch'),
                    Text(
                      'Private here, never stored, or not a plain file. '
                      '`sc agent show ${plain(run.id)}` says where its copy is.',
                      style: muted,
                    ),
                    for (final f in run.leftOut) Text(plain(f), style: data),
                    if (run.moreLeftOut > 0)
                      Text('and ${run.moreLeftOut} more', style: muted),
                  ],
                  head('Reached outside'),
                  if (m.unreached)
                    Text(
                      m.reached == null
                          ? 'Could not be read.'
                          : 'Could not be read. This is from before:',
                      style: muted,
                    ),
                  ...switch (m.reached) {
                    null => [if (!m.unreached) Text('Reading…', style: muted)],
                    [] => [
                      Text(run.works ? 'Nothing yet' : 'Nothing', style: muted),
                    ],
                    final all => [
                      for (final e in all.reversed)
                        Padding(
                          // Each may take several lines.
                          padding: const EdgeInsets.only(bottom: 6),
                          child: Text.rich(
                            TextSpan(
                              children: [
                                TextSpan(
                                  text: oneLine(
                                    '${e.problem.isEmpty ? '' : '${e.problem}: '}'
                                    '${e.target}',
                                  ),
                                  style: data,
                                ),
                                if (e.why case final w?)
                                  TextSpan(
                                    text: oneLine(' ($w)'),
                                    style: muted,
                                  ),
                              ],
                            ),
                          ),
                        ),
                    ],
                  },
                  // While it works, only its end is looked for.
                  if (run.works && m.reached != null)
                    Text('Press Refresh for the latest.', style: muted),
                  const SizedBox(height: 16),
                ]),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

class ImportsScreen extends StatelessWidget {
  const ImportsScreen({super.key, required this.model});
  final ImportsModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final m = model;
    final all = m.imports ?? const <Import>[];
    return Padding(
      padding: EdgeInsets.all(MediaQuery.sizeOf(context).width < 640 ? 12 : 16),
      child: Tall(
        child: Box(
          tokens: t,
          title: 'Brought in from elsewhere',
          about: all.isEmpty ? null : '${all.length}',
          action: !m.canLook
              ? null
              : Btn(
                  'Look for newer files',
                  id: 'look',
                  onPressed: m.held ? null : m.lookForNewer,
                ),
          children: [
            if (m.imports == null)
              Empty(readHint(m), t)
            else if (all.isEmpty)
              Empty(
                'Nothing yet. `sc github get OWNER/NAME` brings files in and '
                'keeps their licence.',
                t,
              ),
            Expanded(
              child: Reading(
                label: 'Imports',
                builder: (scroll) => ListView.builder(
                  controller: scroll,
                  itemCount: all.length,
                  itemBuilder: (context, i) => _ImportRow(m, all[i], t),
                ),
              ),
            ),
          ],
        ),
      ),
    );
  }
}

class _ImportRow extends StatelessWidget {
  const _ImportRow(this.m, this.i, this.t);
  final ImportsModel m;
  final Import i;
  final Tokens t;

  @override
  Widget build(BuildContext context) {
    final small = TextStyle(color: t.muted, fontSize: 12);
    final newer = m.newer?[i.record];
    final license = plain(i.license ?? 'No licence found');
    return Container(
      decoration: BoxDecoration(
        border: Border(top: BorderSide(color: t.line)),
      ),
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 8),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Semantics(
            identifier: ImportsModel.importId(i.record),
            container: true,
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Row(
                  children: [
                    Expanded(
                      child: PathText(
                        i.place,
                        style: TextStyle(fontFamily: mono, fontSize: 13),
                      ),
                    ),
                    const SizedBox(width: 12),
                    Badge(
                      i.error != null ? 'Cannot be read' : license,
                      i.error != null
                          ? t.error
                          : i.concern == null
                          ? t.muted
                          : t.review,
                    ),
                  ],
                ),
                const SizedBox(height: 2),
                if (i.error case final e?)
                  Text('Its record says nothing: ${oneLine(e)}')
                else ...[
                  Text(
                    'from ${plain(i.url)}',
                    // Who made it stands far down an address.
                    maxLines: 8,
                    overflow: TextOverflow.ellipsis,
                    style: small,
                  ),
                  Text(
                    '${countOf(i.files, 'file', 'files')}'
                    '${i.edited == 0 ? '' : ', ${i.edited} edited here'}'
                    '${i.missing == 0 ? '' : ', ${i.missing} missing'}',
                    style: small,
                  ),
                  // The badge may have cut it.
                  if (i.license != null &&
                      MediaQuery.textScalerOf(context)
                              .scale(license.length.toDouble()) >
                          18)
                    Text('Licence: $license', style: small),
                ],
                if (i.concern case final c?)
                  Padding(
                    padding: const EdgeInsets.only(top: 4),
                    child: Text('Before you ship it: ${oneLine(c)}'),
                  ),
              ],
            ),
          ),
          // One that cannot be read has said so above.
          if (newer?.error case final e? when i.error == null)
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                'Could not look for newer files: ${oneLine(e)}',
                style: TextStyle(color: t.error),
              ),
            ),
          if (m.canUpdate(i))
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Wrap(
                spacing: 10,
                runSpacing: 4,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Btn(
                    'Update',
                    id: ImportsModel.updateId(i.record),
                    label: oneLine('Update ${i.place}'),
                    onPressed: m.held ? null : () => m.update(i),
                  ),
                  Text(
                    newer!.any
                        ? '${countOf(newer.changes, 'newer file', 'newer files')}. '
                              'Your edits are kept.'
                        : 'No newer files: only its record changes.',
                  ),
                  // Known before it is pressed.
                  if (newer.conflicts.isNotEmpty)
                    Text(
                      ImportsModel.needsYou(
                        newer.conflicts.map(plain).toList(),
                      ),
                      style: TextStyle(color: t.review),
                    ),
                ],
              ),
            ),
          for (final w in newer?.warnings ?? const <String>[])
            Padding(
              padding: const EdgeInsets.only(top: 4),
              child: Text(
                'Worth a look: ${oneLine(w)}.',
                style: TextStyle(color: t.review),
              ),
            ),
        ],
      ),
    );
  }
}
