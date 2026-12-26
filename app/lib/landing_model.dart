// State and actions of the Landing screen: what is in line for main, what
// is being tested, and what came back and why. Apart from widgets.
import 'dart:async';

import 'package:flutter/foundation.dart';

import 'diff.dart';
import 'landing_source.dart';
import 'model.dart';
import 'sc_source.dart';

class LandingModel extends ScreenModel {
  LandingModel(this.source, {this.agent = false, super.clock, super.onEvent});
  final LandingSource source;

  /// An agent uses the app: what only a person may do is not offered.
  final bool agent;

  Queue? queue;

  /// The branch worked on here, and its commit.
  String? branch, head;

  /// Changed files that are in no commit yet, so they would not come along.
  int uncommitted = 0;
  int? selected;

  /// The form that stops the line is open; [reason] is what it says so far.
  bool stopping = false;
  String reason = '';

  /// The branch being merged here, until that is settled.
  String? merging;

  /// Asked once more whether the chosen one is to be taken out.
  bool removing = false;

  /// Called when this is another branch now, or has other files.
  void Function()? onMoved;

  /// Called when a merge stopped to ask.
  void Function()? onClash;

  static String entryId(int id) => 'queue:$id';
  static const reasonLabel = 'Why? Everyone sees this.';

  // ---- reading ----

  @override
  Future<void> read() async => _take(await source.queue(), await source.here());

  void _take(Queue q, Here h) {
    final line = _line(queue);
    queue = q;
    branch = h.branch;
    head = h.head;
    merging = h.merging;
    uncommitted = h.uncommitted;
    // What was under the pointer may be gone.
    if (entry == null && selected != null) {
      selected = null;
      moved();
    }
    if (!canRemove && removing) {
      removing = false;
      moved();
    }
    if (_line(q) != line) moved();
  }

  /// Which rows there are, in what order, and the buttons above them.
  static String _line(Queue? q) => q == null
      ? ''
      : [
          q.cannot == null,
          q.running,
          q.pausedWhy == null,
          for (final e in q.waiting) e.id,
          for (final e in q.recent) '${e.id} ${e.state}',
        ].join(' ');

  /// How often the queue is read while something moves in it, and how many
  /// of those turns are left out while nothing does.
  static const every = Duration(seconds: 3);
  static const quietTurns = 3;
  Timer? _timer;
  int _skip = 0;
  bool _ticking = false;

  /// The error on screen came from watching, so watching may take it away.
  bool _lost = false;

  /// The screen is showing, so what moves in the queue is worth looking at,
  /// as long as something draws it.
  bool get showing => _showing;
  bool _showing = false;
  set showing(bool on) {
    _showing = on;
    _keepWatch();
  }

  void _keepWatch() {
    final on = _showing && hasListeners && !disposed;
    if (on == (_timer != null)) return;
    _timer?.cancel();
    _timer = on ? Timer.periodic(every, (_) => unawaited(tick())) : null;
  }

  @override
  void addListener(VoidCallback listener) {
    super.addListener(listener);
    _keepWatch();
  }

  @override
  void removeListener(VoidCallback listener) {
    super.removeListener(listener);
    if (!disposed) _keepWatch();
  }

  @override
  void dispose() {
    _timer?.cancel();
    _timer = null;
    super.dispose();
  }

  /// One quiet look. Tells nobody when nothing changed. What another action
  /// said went wrong stays until the person presses Refresh.
  Future<void> tick() async {
    final q = queue;
    if (_ticking || loading || busy || (error != null && !_lost)) return;
    final moves =
        q != null && q.running && (q.trying.isNotEmpty || q.waiting.isNotEmpty);
    if (!moves && _skip < quietTurns) {
      _skip++;
      return;
    }
    if (q == null && !_lost) return;
    _skip = 0;
    _ticking = true;
    try {
      final now = await source.queue();
      if (loading || busy || disposed) return;
      if (now.raw == queue?.raw && !_lost) return;
      // Only now: it reads every file here. What is done in another program
      // is seen when the person comes back to the window.
      final h = await source.here();
      if (loading || busy || disposed) return;
      _take(now, h);
      // Said when it was put there; now it landed, or came back.
      if (mine == null && notice == _inLine(branch ?? '')) notice = null;
      loadedAt = this.now();
      over(Went.reading);
      _lost = false;
      changed();
      emit('state', {...counts(), 'error': false});
    } on ScError catch (e) {
      if (_lost || loading || busy || disposed) return;
      failed(e, Went.reading);
      _lost = true;
      changed();
    } finally {
      _ticking = false;
    }
  }

  @override
  Future<void> reload({bool quietly = false}) {
    _lost = false;
    return super.reload(quietly: quietly);
  }

  @override
  Map<String, Object?> counts() => {
    'waiting': [for (final e in queue?.waiting ?? const <Entry>[]) e.id],
    'testing': [for (final t in queue?.trying ?? const <Trying>[]) t.entries],
    'came_back': [for (final e in cameBack) e.id],
    'health': queue?.health,
  };

  // ---- the lists ----

  List<Entry> get waiting => queue?.waiting ?? const [];

  /// Sent back, and nobody put a newer one of that branch in line since.
  List<Entry> get cameBack => _split().$1;

  /// All else that is over.
  List<Entry> get done => _split().$2;

  (List<Entry>, List<Entry>) _split() {
    final seen = {for (final e in waiting) e.branch};
    final back = <Entry>[], done = <Entry>[];
    // Latest first, so the first of a branch is how it stands.
    for (final e in queue?.recent ?? const <Entry>[]) {
      final latest = seen.add(e.branch);
      (latest && e.state == 'sent-back' ? back : done).add(e);
    }
    return (back, done);
  }

  List<Entry> get all => [...cameBack, ...waiting, ...done];
  Entry? get entry => all.where((e) => e.id == selected).firstOrNull;
  @override
  bool get isOpen => selected != null;

  bool testing(int id) =>
      queue?.trying.any((t) => t.entries.contains(id)) ?? false;

  /// How an entry stands, in a word or two.
  String stands(Entry e) => switch (e.state) {
    'landed' => 'Landed',
    'sent-back' => 'Came back',
    'removed' => 'Taken out',
    _ when testing(e.id) => 'Testing',
    _ => switch (e.blockedKind) {
      null => e.failed > 0 ? 'Trying again' : 'In line',
      'needs-approval' => 'Needs approval',
      'needs-person' => 'Needs a person',
      'needs-key' => 'Needs a key',
      'locked' => 'Locked',
      _ => 'Waits',
    },
  };

  /// `#3 Fix the menu`, or the number alone when it is no longer listed.
  String named(int id) {
    final other = all.where((x) => x.id == id).firstOrNull;
    return other == null ? '#$id' : '#$id ${other.name}';
  }

  /// Why [e] came back, in a sentence for someone who has not seen a queue.
  /// Null: `sc`'s own words say it best.
  String? whyBack(Entry e) {
    final onto = queue?.onto ?? 'main';
    return switch ((e.whyKind, e.clash)) {
      ('check-failed', final c?) when c.isNotEmpty =>
        'It works by itself, but not together with '
            '${c.map(named).join(', ')}, which landed first.',
      ('check-failed', final _?) =>
        'It fails by itself too, with nothing that landed since it began.',
      ('check-failed', _) when e.check != null =>
        '$onto fails its check "${e.check}" with it, and passes without it.',
      ('check-killed', _) =>
        'The computer ended the check "${e.check ?? ''}", as it does when '
            'memory runs out. Put it in line again as it is.',
      ('not-allowed', _) =>
        'Whoever put it in line is not named for that in the rules of $onto, '
            'so nothing of it was run. Someone who is can put it in line.',
      ('conflict', _) =>
        'It changes the same places as something that landed first.',
      _ => null,
    };
  }

  /// What [e] waits for in one sentence, where it is known here. What `sc`
  /// says of it, with how many still have to approve, stands below that.
  String? waitsFor(Entry e) => e.blockedKind == 'needs-approval'
      ? 'Only a person may let this in: someone who wrote none of it looks at '
            'it, then runs `sc approve ${ChangesModel.short(e.commit)}` with their own '
            'approver key.'
      : null;

  // ---- this branch ----

  /// This branch's place in line, if it has one.
  Entry? get mine => waiting.where((e) => e.branch == branch).firstOrNull;

  /// Whether putting this branch in line would do anything.
  bool get canAdd {
    final q = queue;
    if (q == null || q.cannot != null || head == null || branch == q.onto) {
      return false;
    }
    if (head == q.tip ||
        q.recent.any((e) => e.state == 'landed' && e.commit == head)) {
      return false;
    }
    return mine?.commit != head;
  }

  String get addLabel => mine == null
      ? 'Put $branch in line'
      : 'Land the newest commit of $branch instead';

  /// How this branch stands, when there is nothing to put in line.
  String? get addWhy {
    final q = queue;
    if (q == null || q.cannot != null || canAdd) return null;
    if (head == null) return 'Nothing is committed here yet.';
    if (branch == q.onto) {
      return 'You are on $branch. Work lands from a branch of its own: make '
          'one on the Branches screen.';
    }
    if (head == q.tip) return '$branch has nothing yet that ${q.onto} lacks.';
    return mine != null
        ? '$branch is in line, ${_place(waiting.indexOf(mine!))}.'
        : '$branch has landed as it is now.';
  }

  static String _inLine(String branch) => '$branch is in line.';

  static String _place(int before) =>
      before == 0 ? 'next' : 'with $before before it';

  /// What of the work here would stay here.
  String? get staysHere => uncommitted == 0 || (!canAdd && mine == null)
      ? null
      : '${countOf(uncommitted, 'changed file is', 'changed files are')} not '
            'committed, so ${uncommitted == 1 ? 'it stays' : 'they stay'} here.';

  // ---- actions ----

  bool get canFirst =>
      !agent && (entry?.waiting ?? false) && waiting.first.id != selected;
  bool get canRemove => entry?.waiting ?? false;

  /// Stopping is for a line that moves.
  bool get canAskStop =>
      !agent && queue?.pausedWhy == null && (queue?.running ?? false);
  bool get canStop => !held && reason.trim().isNotEmpty;
  bool get canResume => !agent && queue?.pausedWhy != null;

  /// The one that is open came back: its branch can be opened here with the
  /// newest main in it, to see the same and mend it.
  bool get canBring => _isBack && merging == null;
  bool get _isBack => cameBack.any((e) => e.id == selected);

  /// Why that is not offered now.
  String? get bringNot => _isBack && merging != null
      ? 'First finish merging $merging, or leave that merge, on the Changes '
            'screen. Then it can be opened here.'
      : null;
  String get bringLabel => branch == entry?.branch
      ? 'Merge ${queue?.onto} into it here'
      : 'Open it here with ${queue?.onto} merged in';

  /// Done or refused, something comes or goes where a button was.
  @override
  Future<bool> perform(
    String id,
    Future<void> Function() act, [
    Map<String, Object?> data = const {},
  ]) async {
    try {
      return await super.perform(id, act, data);
    } finally {
      moved();
    }
  }

  /// This is still the branch, and the commit, that is shown.
  Future<void> _stillHere(String done) async {
    final h = await source.here();
    if (h.branch == branch && h.head == head && h.merging == merging) return;
    throw ScError(
      'status',
      0,
      '${h.branch} is another one, or has changed, since you last looked, so '
          'nothing was $done. Look again.',
    );
  }

  /// [e] is still in line, and still that commit of its branch.
  Future<void> _stillWaits(Entry e, String done) async {
    final now = (await source.queue()).waiting;
    if (now.any((x) => x.id == e.id && x.commit == e.commit)) return;
    throw ScError(
      'queue',
      0,
      '#${e.id} is no longer in line as you saw it, so nothing was $done. '
          'Look again.',
    );
  }

  Future<void> add() async {
    final b = branch;
    if (!canAdd || held || b == null || tooSoon('add')) return;
    if (await perform('add', () async {
      await _stillHere('put in line');
      await source.add(b);
    }, {'branch': b})) {
      notice = _inLine(b);
      selected = mine?.id;
      changed();
    }
  }

  void askRemove({required bool ask}) {
    final id = ask ? 'remove' : 'remove-cancel';
    if (tooSoon(id)) return;
    emit('action', {'id': id});
    removing = ask;
    moved();
    changed();
  }

  Future<void> remove() async {
    final e = entry;
    if (!canRemove || held || e == null || tooSoon('remove-now')) return;
    if (await perform('remove-now', () async {
      await _stillWaits(e, 'taken out');
      await source.remove(e.id);
    }, {'entry': e.id})) {
      removing = false;
      notice =
          '#${e.id} ${e.name} is out of the line. Its branch is as it was.';
      changed();
    }
  }

  Future<void> putFirst() async {
    final e = entry;
    if (!canFirst || held || e == null || tooSoon('first')) return;
    await perform('first', () async {
      await _stillWaits(e, 'moved');
      await source.putFirst(e.id);
    }, {'entry': e.id});
  }

  /// Opens or closes the form that stops the line.
  void askStop({required bool open}) {
    final id = open ? 'stop' : 'stop-cancel';
    if (tooSoon(id)) return;
    emit('action', {'id': id});
    stopping = open;
    moved();
    if (!open) reason = '';
    changed();
  }

  void setReason(String text) {
    if (text == reason) return;
    reason = text;
    changed();
  }

  Future<void> stop() async {
    if (!canStop || tooSoon('stop-now')) return;
    if (await perform('stop-now', () => source.pause(reason.trim()))) {
      stopping = false;
      reason = '';
      changed();
    }
  }

  Future<void> resume() async {
    if (!canResume || held || tooSoon('resume')) return;
    await perform('resume', source.resume);
  }

  Future<void> bring() async {
    final e = entry, onto = queue?.onto;
    if (!canBring || held || e == null || onto == null) return;
    if (tooSoon('bring')) return;
    var clean = true;
    final ok = await perform('bring', () async {
      await _stillHere('opened');
      clean = await source.bring(onto, e.branch);
    }, {'branch': e.branch});
    // It may have gone to the branch before something was refused.
    onMoved?.call();
    if (!ok) return;
    if (clean) {
      notice =
          'You are on ${e.branch}, with the newest $onto in it. Mend it, '
          'commit, and put it in line again.';
      changed();
    } else {
      onClash?.call();
    }
  }

  void select(int? id) {
    emit('action', {'id': id == null ? 'clear-selection' : entryId(id)});
    selected = id;
    removing = false;
    // In a narrow window what opens is where the list was.
    moved();
    changed();
  }

  @override
  void back() {
    emit('action', {'id': 'back'});
    moved();
    selected = null;
    removing = false;
    changed();
  }

  // ---- for agents ----

  @override
  List<Control> controls() => [
    ...frameControls(),
    if (queue != null) ...[
      if (canResume)
        Control('resume', 'button', 'Go on landing', enabled: !held),
      if (stopping && canAskStop) ...[
        const Control('reason', 'textfield', reasonLabel),
        Control('stop-now', 'button', 'Stop landing', enabled: canStop),
        const Control('stop-cancel', 'button', 'Cancel'),
      ] else if (canAskStop)
        const Control('stop', 'button', 'Stop landing…'),
      if (canAdd) Control('add', 'button', addLabel, enabled: !held),
      for (final e in all)
        Control(
          entryId(e.id),
          'row',
          oneLine('${stands(e)}: #${e.id} ${e.name}, by ${e.by}'),
        ),
    ],
    if (isOpen) const Control('back', 'button', 'Back'),
    if (canBring) Control('bring', 'button', bringLabel, enabled: !held),
    if (canFirst) Control('first', 'button', 'Put first', enabled: !held),
    if (canRemove && !removing)
      const Control('remove', 'button', 'Take out of the line…'),
    if (removing) ...[
      Control('remove-now', 'button', 'Take it out', enabled: !held),
      const Control('remove-cancel', 'button', 'Leave it in'),
    ],
  ];

  Map<String, Object?> _entry(Entry e) => {
    'id': entryId(e.id),
    'entry': e.id,
    'title': e.title,
    'branch': e.branch,
    'commit': e.commit,
    'by': e.by,
    'added': e.added,
    'finished': e.finished,
    'note': e.note,
    'state': e.state,
    'stands': stands(e),
    'needs_you': e.needsYou,
    'failed': e.failed,
    'blocked': e.blockedKind,
    'blocked_why': e.blockedWhy,
    'needs': e.needs,
    'flaky': e.flaky,
    'landed_as': e.landedAs,
    'sent_back': e.whyKind,
    'why': e.why,
    'check': e.check,
    'output': e.output,
    'files': e.files,
    'clash': e.clash,
  };

  @override
  Map<String, Object?> dumpState() => {
    ...common('landing'),
    'branch': branch,
    'head': head,
    'merging': merging,
    'uncommitted': uncommitted,
    'onto': queue?.onto,
    'tip': queue?.tip,
    'cannot': queue?.cannot,
    'health': queue?.health,
    'broken_check': queue?.brokenCheck,
    'lander_running': queue?.running,
    'lander_ended': queue?.ended,
    'whole_computer': queue?.wholeComputer,
    'writes_only': queue?.writesOnly,
    'stopped_by': queue?.pausedBy,
    'stopped_why': queue?.pausedWhy,
    'stopping': stopping,
    'reason': reason,
    'removing': removing,
    'selected': selected,
    'testing': [
      for (final t in queue?.trying ?? const <Trying>[])
        {'entries': t.entries, 'check': t.check, 'since': t.since},
    ],
    'came_back': [for (final e in cameBack) _entry(e)],
    'waiting': [for (final e in waiting) _entry(e)],
    'done': [for (final e in done) _entry(e)],
    'more': queue?.more,
  };
}
