// The Landing screen: how main stands, what is being tested, who is in line,
// and what came back and why. Every control has a Semantics identifier that
// matches its id in LandingModel.dumpState().
import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'fields.dart';
import 'file_view.dart';
import 'frame.dart';
import 'landing_model.dart';
import 'landing_source.dart';
import 'model.dart';
import 'parts.dart';
import 'theme.dart';

/// `#1 to #4, #7`.
String numbers(List<int> ids) {
  final out = <String>[];
  for (var i = 0; i < ids.length; i++) {
    final from = i;
    while (i + 1 < ids.length && ids[i + 1] == ids[i] + 1) {
      i++;
    }
    out.add(switch (i - from) {
      0 => '#${ids[from]}',
      1 => '#${ids[from]}, #${ids[i]}',
      _ => '#${ids[from]} to #${ids[i]}',
    });
  }
  return out.join(', ');
}

/// "for 2 min".
String lasting(int since, DateTime now) {
  final d = now.difference(DateTime.fromMillisecondsSinceEpoch(since * 1000));
  if (d.inMinutes < 1) return 'for less than a minute';
  if (d.inHours < 1) return 'for ${d.inMinutes} min';
  return 'for ${d.inHours} h ${d.inMinutes % 60} min';
}

class LandingScreen extends StatelessWidget {
  const LandingScreen({super.key, required this.model});
  final LandingModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    return Panes(
      lists: Stacked(
        first: _Branch(model: model, tokens: t),
        second: _Lists(model: model, tokens: t),
      ),
      isOpen: model.isOpen,
      what: '${model.selected}',
      open: ({required wide, required back}) =>
          _Open(model: model, tokens: t, wide: wide, back: back),
    );
  }
}

/// How the branch stands, what is being tested, and putting this one in line.
class _Branch extends StatelessWidget {
  const _Branch({required this.model, required this.tokens});
  final LandingModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final m = model;
    final q = m.queue;
    final muted = TextStyle(color: t.muted);
    if (q == null) {
      return Box(
        tokens: t,
        fill: false,
        title: 'Landing',
        children: [Empty(readHint(m), t)],
      );
    }
    if (q.cannot case final why?) {
      return Box(
        tokens: t,
        fill: false,
        title: 'Landing on ${q.onto}',
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 14),
            child: Text('Nothing can land here yet: ${plain(why)}'),
          ),
        ],
      );
    }
    final tip = q.tip == null ? 'it' : ChangesModel.short(q.tip!);
    final now = m.now();
    return Box(
      tokens: t,
      fill: false,
      title: q.onto,
      // Away from the button that is pressed all day.
      action: m.canResume
          ? Btn(
              'Go on landing',
              id: 'resume',
              onPressed: m.held ? null : m.resume,
            )
          : m.canAskStop && !m.stopping
          ? Btn(
              'Stop landing…',
              id: 'stop',
              onPressed: () => m.askStop(open: true),
            )
          : null,
      children: [
        Flexible(
          child: SingleChildScrollView(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 14),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Wrap(
                  spacing: 10,
                  runSpacing: 4,
                  crossAxisAlignment: WrapCrossAlignment.center,
                  children: [
                    Badge(
                      switch (q.health) {
                        'works' => 'Works',
                        'broken' => 'Broken',
                        _ => 'Not tested',
                      },
                      switch (q.health) {
                        'works' => t.good,
                        'broken' => t.error,
                        _ => t.muted,
                      },
                    ),
                    Text(switch (q.health) {
                      'works' => 'The files at $tip passed every check.',
                      'broken' =>
                        '$tip fails its own check '
                            '"${plain(q.brokenCheck ?? '')}". Changes that '
                            'repair it can still land.',
                      _ => 'The queue has not tested $tip.',
                    }),
                  ],
                ),
                const SizedBox(height: 6),
                if (q.pausedWhy case final why?)
                  Text(
                    'Landing is stopped by ${plain(q.pausedBy!)}: '
                    '${plain(why)}',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  )
                else if (!q.running && q.ended != null)
                  Text(
                    'The lander ended: ${plain(q.ended!)}. Mend that on its '
                    'computer, then start it again with `sc queue run`.',
                    style: const TextStyle(fontWeight: FontWeight.w600),
                  )
                else if (!q.running)
                  Text(
                    'Nothing is working through the line. Start that with '
                    '`sc queue run`, on a computer that can stay on.',
                    style: muted,
                  )
                else if (q.trying.isEmpty)
                  Text(
                    m.waiting.isEmpty
                        ? 'Ready: the next change is tested as soon as it is '
                              'in line.'
                        : 'Between two tests.',
                    style: muted,
                  ),
                if (q.running && q.wholeComputer)
                  const Text(
                    'It runs the tests without a sandbox: whoever can put a '
                    'branch in line can do all on that computer that its '
                    'owner can.',
                    style: TextStyle(fontWeight: FontWeight.w600),
                  ),
                if (q.running && q.writesOnly)
                  const Text(
                    'Its sandbox stops writes, but not on drives without '
                    'Windows’ rights or on other computers. It does not stop '
                    'reads: whoever can put a branch in line can read all '
                    'that its owner can, keys too, and send it anywhere.',
                    style: TextStyle(fontWeight: FontWeight.w600),
                  ),
                for (final x in q.trying)
                  Text(
                    'Testing '
                    '${x.entries.isEmpty ? '${q.onto} by itself' : numbers(x.entries)}'
                    '${x.check.isEmpty ? '' : ': ${plain(x.check)}'}, '
                    '${lasting(x.since, now)}',
                  ),
                if (m.stopping && m.canAskStop) ...[
                  const SizedBox(height: 10),
                  Field(
                    id: 'reason',
                    label: LandingModel.reasonLabel,
                    text: m.reason,
                    onChanged: m.setReason,
                    onSubmit: m.stop,
                  ),
                  const SizedBox(height: 6),
                  Wrap(
                    spacing: 6,
                    runSpacing: 6,
                    children: [
                      Btn(
                        'Stop landing',
                        id: 'stop-now',
                        onPressed: m.canStop ? m.stop : null,
                      ),
                      Btn(
                        'Cancel',
                        id: 'stop-cancel',
                        onPressed: () => m.askStop(open: false),
                      ),
                    ],
                  ),
                ],
                const SizedBox(height: 10),
                if (m.canAdd)
                  Btn(
                    m.addLabel,
                    id: 'add',
                    main: true,
                    onPressed: m.held ? null : m.add,
                  ),
                if (m.addWhy case final why?) Text(why, style: muted),
                if (m.staysHere case final s?)
                  Padding(
                    padding: const EdgeInsets.only(top: 6),
                    child: Text(s, style: muted),
                  ),
              ],
            ),
          ),
        ),
      ],
    );
  }
}

/// What came back, who is in line, and what is over, in one list that builds
/// only the rows near the screen.
class _Lists extends StatelessWidget {
  const _Lists({required this.model, required this.tokens});
  final LandingModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) {
    final m = model;
    final t = tokens;
    if (m.queue == null) {
      return Box(tokens: t, title: 'In line', children: const []);
    }
    final now = m.now();
    Widget head(String title, int n) => SliverToBoxAdapter(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 14, 16, 4),
        child: Row(
          children: [
            Semantics(
              header: true,
              child: Text(
                title,
                style: const TextStyle(
                  fontSize: 16,
                  fontWeight: FontWeight.w600,
                ),
              ),
            ),
            const SizedBox(width: 8),
            if (n > 0) Text('$n', style: TextStyle(color: t.muted)),
          ],
        ),
      ),
    );
    Widget rows(List<Entry> of, {bool numbered = false}) => SliverList.builder(
      itemCount: of.length,
      itemBuilder: (context, i) =>
          _row(of[i], now, place: numbered ? i + 1 : null),
    );
    final (back, line, done) = (m.cameBack, m.waiting, m.done);
    return Box(
      tokens: t,
      children: [
        Expanded(
          child: CustomScrollView(
            slivers: [
              if (back.isNotEmpty) ...[
                head('Came back', back.length),
                rows(back),
              ],
              head('In line', line.length),
              if (line.isEmpty)
                SliverToBoxAdapter(
                  child: Empty(
                    'Nothing. A branch put in line shows up here.',
                    t,
                  ),
                ),
              rows(line, numbered: true),
              if (done.isNotEmpty) ...[head('Done', done.length), rows(done)],
              if (m.queue!.more case final n when n > 0)
                SliverToBoxAdapter(
                  child: Empty(
                    '${countOf(n, 'other is', 'others are')} not listed here.',
                    t,
                  ),
                ),
              const SliverToBoxAdapter(child: SizedBox(height: 10)),
            ],
          ),
        ),
      ],
    );
  }

  Widget _row(Entry e, DateTime now, {int? place}) {
    final on = model.selected == e.id;
    return Semantics(
      identifier: LandingModel.entryId(e.id),
      selected: on,
      button: true,
      child: Pressable(
        radius: 0,
        onPressed: () => model.pressRow(
          LandingModel.entryId(e.id),
          () => model.select(on ? null : e.id),
        ),
        child: Container(
          color: on ? tokens.focus.withValues(alpha: 0.12) : null,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
          child: Row(
            children: [
              if (place != null)
                SizedBox(
                  width: 28,
                  child: Text('$place', style: TextStyle(color: tokens.muted)),
                ),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    Text(
                      plain(e.name),
                      maxLines: 2,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(fontWeight: on ? FontWeight.w700 : null),
                    ),
                    Text(
                      '#${e.id} · ${plain(e.by)} · '
                      '${ago(e.finished ?? e.added, now)}',
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: TextStyle(color: tokens.muted, fontSize: 12),
                    ),
                  ],
                ),
              ),
              const SizedBox(width: 8),
              Badge(model.stands(e), _tint(e, tokens)),
            ],
          ),
        ),
      ),
    );
  }
}

Color _tint(Entry e, Tokens t) => switch (e.state) {
  'landed' => t.good,
  'sent-back' => t.error,
  'waiting' when e.blockedKind != null => t.review,
  _ => t.muted,
};

/// One change: what it is, how it stands, why, and what can be done.
class _Open extends StatelessWidget {
  const _Open({
    required this.model,
    required this.tokens,
    required this.wide,
    required this.back,
  });
  final LandingModel model;
  final Tokens tokens;
  final bool wide;
  final FocusNode back;

  @override
  Widget build(BuildContext context) {
    final t = tokens;
    final m = model;
    final e = m.entry;
    if (e == null) {
      return Box(
        tokens: t,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 14),
            child: Empty('Choose a change to see how it stands and why.', t),
          ),
        ],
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
    final said = m.whyBack(e);
    return Box(
      tokens: t,
      children: [
        OpenTitle(
          '#${e.id} ${plain(e.name)}',
          back: Btn(
            wide ? 'Close' : 'Back',
            id: 'back',
            focus: back,
            onPressed: m.back,
          ),
        ),
        Expanded(
          child: Reading(
            label: 'How this change stands',
            builder: (scroll) => SingleChildScrollView(
              controller: scroll,
              padding: const EdgeInsets.fromLTRB(16, 0, 16, 16),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '${m.stands(e)} · ${plain(e.by)} · ${when(e.added)}',
                    style: muted,
                  ),
                  Text(
                    '${e.branch} at ${ChangesModel.short(e.commit)}',
                    style: data,
                  ),
                  if (e.note.isNotEmpty) ...[head('Note'), Text(plain(e.note))],
                  if (e.landedAs case final c?) ...[
                    head('Landed'),
                    Text(
                      'as ${ChangesModel.short(c)}, '
                      '${when(e.finished ?? e.added)}',
                    ),
                  ],
                  if (e.waiting && e.blockedWhy != null) ...[
                    head('What it waits for'),
                    Text(m.waitsFor(e) ?? plain(e.blockedWhy!)),
                  ],
                  if (e.waiting && e.needs.isNotEmpty) ...[
                    head('A person looks at'),
                    for (final f in e.needs) PathText(f, style: data),
                  ],
                  if (m.waitsFor(e) != null) ...[
                    const SizedBox(height: 8),
                    Text(plain(e.blockedWhy!), style: muted),
                  ],
                  if (e.why case final w?) ...[
                    head('Why it came back'),
                    Text(said ?? plain(w)),
                  ],
                  if (m.bringNot case final not?) ...[
                    head('What to do'),
                    Text(not),
                  ],
                  if (m.canBring) ...[
                    head('What to do'),
                    const Text(
                      'See the same on this computer, mend it, commit, and put '
                      'it in line again.',
                    ),
                    const SizedBox(height: 8),
                    Btn(
                      m.bringLabel,
                      id: 'bring',
                      // Here already, putting it in line again comes first.
                      main: m.branch != e.branch,
                      onPressed: m.held ? null : m.bring,
                    ),
                  ],
                  if (e.files.isNotEmpty) ...[
                    head('Changed on both sides'),
                    for (final f in e.files) PathText(f, style: data),
                  ],
                  if (e.check case final c?) ...[
                    head('The end of what "${plain(c)}" printed'),
                    if (e.output case final o?)
                      Container(
                        width: double.infinity,
                        padding: const EdgeInsets.all(10),
                        decoration: BoxDecoration(
                          color: t.ground,
                          border: Border.all(color: t.line),
                          borderRadius: BorderRadius.circular(6),
                        ),
                        child: Text(
                          o.trim().split('\n').map(plain).join('\n'),
                          style: data.copyWith(fontSize: 12),
                        ),
                      )
                    else
                      Text(
                        'Not shown: it ran beside private files, printed '
                        'nothing, or printed what looks like a secret.',
                        style: muted,
                      ),
                  ],
                  if (e.flaky.isNotEmpty) ...[
                    head('Not reliable'),
                    for (final c in e.flaky)
                      Text(
                        '"${plain(c)}" failed, then passed on the same files.',
                      ),
                  ],
                  if (m.canRemove) ...[
                    const SizedBox(height: 16),
                    if (m.removing)
                      Padding(
                        padding: const EdgeInsets.only(bottom: 6),
                        child: Text(
                          'Take out the change of ${plain(e.by)}? It then '
                          'starts at the end when it is put in line again.',
                        ),
                      ),
                    Wrap(
                      spacing: 6,
                      runSpacing: 6,
                      children: [
                        if (m.canFirst)
                          Btn(
                            'Put first',
                            id: 'first',
                            onPressed: m.held ? null : m.putFirst,
                          ),
                        if (!m.removing)
                          Btn(
                            'Take out of the line…',
                            id: 'remove',
                            onPressed: () => m.askRemove(ask: true),
                          )
                        else ...[
                          Btn(
                            'Take it out',
                            id: 'remove-now',
                            onPressed: m.held ? null : m.remove,
                          ),
                          Btn(
                            'Leave it in',
                            id: 'remove-cancel',
                            onPressed: () => m.askRemove(ask: false),
                          ),
                        ],
                      ],
                    ),
                  ],
                ],
              ),
            ),
          ),
        ),
      ],
    );
  }
}
