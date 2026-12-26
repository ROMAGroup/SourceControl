// The Landing screen, driven the way an agent does: by semantics id, checked
// in the state dump. The last test lands a branch with a real `sc`.
import 'dart:convert';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';
import 'package:sc_app/landing_model.dart';
import 'package:sc_app/landing_screen.dart';
import 'package:sc_app/landing_source.dart';
import 'package:sc_app/main.dart';
import 'package:sc_app/parts.dart';
import 'package:sc_app/sc_source.dart';

import 'helpers.dart' show at, dumped, modelsOf, onScreen, repoOf, slowly;

// Shaped like `sc queue --json`.
const queueJson = '''{
"schema":"sc.queue/1","onto":"main","tip":"d8820ab9093cca67c6ad65a0","health":"works",
"running":true,"trying":[{"entries":[8,9],"check":"tests","since":1797993300}],
"waiting":[
 {"id":8,"branch":"pause-menu","commit":"aaaaaaaaaaaa1111","onto":"main","by":{"agent":"claude","person":"ann"},"added":1797993282,"turn":1,"tries":1,"state":"waiting","note":"for the demo"},
 {"id":9,"branch":"tidy","commit":"bbbbbbbbbbbb1111","onto":"main","by":{"agent":"codex"},"added":1797993283,"turn":2,"tries":1,"state":"waiting","failed":1},
 {"id":5,"branch":"edit-test","commit":"74eb4fc33489bedb","onto":"main","by":{"agent":"claude"},"added":1797993282,"turn":4,"tries":2,"state":"waiting",
  "blocked":{"kind":"needs-approval","why":"74eb4fc33489 weakens a test; it needs 1 approval(s)"},"needs":["tests/planted.rs"]}],
"recent":[
 {"id":6,"branch":"bot-gap","commit":"860a1398dab6f3b4","onto":"main","by":{"agent":"claude"},"added":1797993282,"turn":7,"tries":2,"state":"sent-back","failed":2,"finished":1797993418,
  "why":{"kind":"check-failed","summary":"With it, main fails tests.","check":"tests","output":"\\nbot never got out\\n","clash":{"landed_as":"d8820ab9093c","entries":[7,3]}}},
 {"id":7,"title":"A faster bot","branch":"faster-bot","commit":"1cc2a5052452504e","onto":"main","by":{"person":"ann"},"added":1797993282,"turn":6,"tries":2,"state":"landed","finished":1797993404,"landed_as":"d8820ab9093cca67","tested":true,"flaky":["tests"]},
 {"id":4,"branch":"hud","commit":"9cb55fb1d96f5a3b","onto":"main","by":{"agent":"claude"},"added":1797993282,"turn":3,"tries":1,"state":"sent-back","finished":1797993321,
  "why":{"kind":"conflict","summary":"main changed the same lines.","files":["src/hud.rs"]}}]}''';

Queue parse([void Function(Map<String, Object?>)? edit]) {
  final j = jsonDecode(queueJson) as Map<String, Object?>;
  edit?.call(j);
  return Queue.fromJson(j);
}

FakeLandingSource queued({String branch = 'my-work', String? head = 'cccc'}) =>
    FakeLandingSource(queueValue: parse(), branch: branch, head: head);

void main() {
  /// The whole app on this screen, so tabs and ids are the real ones.
  Future<AppModel> open(
    WidgetTester tester,
    FakeLandingSource source, {
    Size size = const Size(1204, 900),
    bool agent = false,
    DateTime Function()? clock,
    void Function(String)? onEvent,
  }) async {
    tester.view.physicalSize = size;
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    final other = modelsOf(repoOf());
    final app = AppModel((
      code: other.code,
      changes: other.changes,
      branches: other.branches,
      agents: other.agents,
      environment: other.environment,
      imports: other.imports,
      private: other.private,
      landing: LandingModel(
        source,
        agent: agent,
        clock: clock ?? slowly(),
        onEvent: onEvent,
      ),
    ), screen: Screen.landing);
    await tester.pumpWidget(ScApp.all(app: app));
    await app.refresh();
    await tester.pumpAndSettle();
    return app;
  }

  Future<void> tap(WidgetTester tester, String id) async {
    await tester.tap(at(id));
    await tester.pumpAndSettle();
  }

  void leave(Queue q, FakeLandingSource source) => source.queueValue = q;

  testWidgets('a lander that its computer ended says why, and nobody is '
      'blamed for a killed check', (tester) async {
    final source = queued();
    leave(
      parse((j) {
        j['running'] = false;
        j['trying'] = <Object?>[];
        j['stopped'] = 'the disk is full, while #8 pause-menu was tested';
        final killed = (j['recent']! as List).first as Map<String, Object?>;
        killed['why'] = {
          'kind': 'check-killed',
          'summary': 'x',
          'check': 'tests',
        };
      }),
      source,
    );
    final app = await open(tester, source);
    expect(find.textContaining('the disk is full, while #8'), findsOneWidget);
    expect(find.textContaining('Nothing is working through'), findsNothing);
    expect(app.dumpState()['lander_ended'], contains('the disk is full'));
    await tap(tester, 'queue:6');
    expect(find.textContaining('memory runs out'), findsOneWidget);
  });

  testWidgets('one that nobody put in line who may says so', (tester) async {
    final source = queued();
    leave(
      parse((j) {
        final back = (j['recent']! as List).first as Map<String, Object?>;
        back['why'] = {'kind': 'not-allowed', 'summary': 'x'};
      }),
      source,
    );
    await open(tester, source);
    await tap(tester, 'queue:6');
    expect(find.textContaining('nothing of it was run'), findsOneWidget);
  });

  testWidgets('a lander without a sandbox is said to be one, while it works', (
    tester,
  ) async {
    final source = queued()
      ..queueValue = parse((j) => j['whole_computer'] = true);
    final app = await open(tester, source);
    expect(find.textContaining('without a sandbox'), findsOneWidget);
    expect(app.dumpState()['whole_computer'], isTrue);
    leave(
      parse(
        (j) => j
          ..['whole_computer'] = true
          ..['running'] = false,
      ),
      source,
    );
    await app.refresh();
    await tester.pumpAndSettle();
    expect(find.textContaining('without a sandbox'), findsNothing);
  });

  testWidgets('one whose sandbox stops only writes is said to be one', (
    tester,
  ) async {
    final source = queued()..queueValue = parse((j) => j['writes_only'] = true);
    final app = await open(tester, source);
    expect(find.textContaining('It does not stop reads'), findsOneWidget);
    expect(find.textContaining('without a sandbox'), findsNothing);
    expect(app.dumpState()['writes_only'], isTrue);
  });

  testWidgets('what a host left out is said', (tester) async {
    await open(tester, queued()..queueValue = parse((j) => j['more'] = 12));
    expect(find.text('12 others are not listed here.'), findsOneWidget);
  });

  testWidgets('nothing is done about something else than what is shown', (
    tester,
  ) async {
    final source = queued();
    final app = await open(tester, source);
    // Someone committed, or went to another branch.
    source.head = 'dddd';
    await tap(tester, 'add');
    expect(app.error, contains('nothing was put in line'));
    source.branch = 'other';
    await tap(tester, 'queue:6');
    await tap(tester, 'bring');
    expect(app.error, contains('nothing was opened'));
    // A newer commit took its place in line, or it landed.
    for (final id in ['first', 'remove']) {
      leave(parse(), source);
      await app.refresh();
      await tap(tester, 'queue:9');
      leave(
        parse((j) => ((j['waiting']! as List)[1] as Map)['commit'] = 'ffff'),
        source,
      );
      await tap(tester, id);
      if (id == 'remove') await tap(tester, 'remove-now');
      expect(app.error, contains('#9 is no longer in line as you saw it'));
      await tap(tester, 'back');
    }
    expect(source.done, isEmpty);
  });

  testWidgets('the second press of a double click is not for what came there', (
    tester,
  ) async {
    final source = queued();
    var time = DateTime.utc(2026, 12, 22, 6);
    final app = await open(tester, source, clock: () => time);
    time = time.add(const Duration(seconds: 2));
    await tap(tester, 'queue:9');
    await tap(tester, 'queue:9');
    expect(app.landing.selected, 9);
    time = time.add(const Duration(seconds: 2));
    app.landing.askRemove(ask: true);
    await app.landing.remove();
    expect(source.done, isEmpty);
    time = time.add(const Duration(seconds: 2));
    await app.landing.remove();
    expect(source.done, ['remove 9']);
  });

  testWidgets('while a merge is not settled, nothing else is opened here', (
    tester,
  ) async {
    final app = await open(tester, queued()..merging = 'jump');
    await tap(tester, 'queue:6');
    expect(at('bring'), findsNothing);
    expect(app.dumpState()['merging'], 'jump');
    expect(find.textContaining('First finish merging jump'), findsOneWidget);
  });

  for (final wide in [true, false]) {
    testWidgets('every state of the screen and its dump hold the same ids, '
        '${wide ? 'side by side' : 'covered'}', (tester) async {
      final handle = tester.ensureSemantics();
      final source = queued();
      final app = await open(
        tester,
        source,
        size: wide ? const Size(1204, 1100) : const Size(420, 1100),
      );
      void same(String when) {
        final ids = onScreen(tester);
        expect(dumped(app), containsAll(ids.tappable), reason: when);
        // In a narrow window what is open covers the lists.
        if (!wide && app.landing.isOpen) return;
        expect(
          ids.all.difference({'folder', 'branch', 'notice', 'error'}),
          dumped(app),
          reason: when,
        );
      }

      same('nothing chosen');
      for (final id in [8, 5, 6, 7, 4]) {
        await tap(tester, 'queue:$id');
        same('#$id chosen');
        if (app.landing.canRemove) {
          await tap(tester, 'remove');
          same('asking about #$id');
        }
        await tap(tester, 'back');
      }
      await tap(tester, 'stop');
      same('asking why');
      await tap(tester, 'stop-cancel');
      leave(
        parse(
          (j) => j['paused'] = {
            'why': 'demo',
            'by': {'person': 'ann'},
            'since': 1,
          },
        ),
        source,
      );
      await app.refresh();
      await tester.pumpAndSettle();
      same('stopped');
      expect(find.text('Landing is stopped by ann: demo'), findsOneWidget);
      handle.dispose();
    });
  }

  testWidgets('it says how each change stands, and why', (tester) async {
    final app = await open(tester, queued());
    expect(
      find.text('The files at d8820ab9093c passed every check.'),
      findsOneWidget,
    );
    final d = app.dumpState();
    List<Object?> all(String list, String what) => [
      for (final e in d[list]! as List) (e as Map)[what],
    ];
    expect(all('waiting', 'stands'), ['Testing', 'Testing', 'Needs approval']);
    // What came back stands by itself, above the line, not among what landed.
    expect(all('came_back', 'entry'), [6, 4]);
    expect(all('done', 'entry'), [7]);
    expect(
      tester.getTopLeft(at('queue:6')).dy,
      lessThan(tester.getTopLeft(at('queue:8')).dy),
    );
    expect(find.textContaining('claude for ann'), findsOneWidget);

    await tap(tester, 'queue:5');
    expect(
      find.textContaining('Only a person may let this in'),
      findsOneWidget,
    );
    // How many still have to approve is only in sc's own words.
    expect(find.textContaining('approval(s)'), findsOneWidget);
    expect(find.text('tests/planted.rs'), findsOneWidget);

    await tap(tester, 'queue:6');
    // The other one by name where it is still listed, once.
    expect(
      find.text(
        'It works by itself, but not together with #7 A faster bot, #3, '
        'which landed first.',
      ),
      findsOneWidget,
    );
    expect(find.text('bot never got out'), findsOneWidget);
    // What to do comes before what may be a long text.
    expect(
      tester.getTopLeft(at('bring')).dy,
      lessThan(tester.getTopLeft(find.text('bot never got out')).dy),
    );
    expect(at('remove'), findsNothing);

    await tap(tester, 'queue:7');
    expect(find.textContaining('as d8820ab9093c, '), findsOneWidget);
    expect(find.textContaining('then passed on the same'), findsOneWidget);

    await tap(tester, 'queue:4');
    expect(find.text('src/hud.rs'), findsOneWidget);
  });

  testWidgets('each reason is a sentence for someone new', (tester) async {
    final app = await open(tester, queued());
    String? why(void Function(Map<String, Object?> why) edit) {
      app.landing.queue = parse((j) {
        final e = (j['recent']! as List).first as Map<String, Object?>;
        edit(e['why']! as Map<String, Object?>);
      });
      return app.landing.whyBack(app.landing.cameBack.first);
    }

    expect(
      why((w) => w['clash'] = {'landed_as': null, 'entries': <int>[]}),
      startsWith('It fails by itself too'),
    );
    expect(
      why((w) => w.remove('clash')),
      'main fails its check "tests" with it, and passes without it.',
    );
    // What is not known here is said in sc's own words.
    expect(why((w) => w['kind'] = 'refused'), isNull);
  });

  testWidgets('a branch that is in line again did not come back', (
    tester,
  ) async {
    final source = queued()
      ..queueValue = parse(
        (j) => ((j['waiting']! as List).first as Map)['branch'] = 'bot-gap',
      );
    final app = await open(tester, source);
    expect([for (final e in app.landing.cameBack) e.id], [4]);
  });

  testWidgets('in a narrow window a change opens over the list, and Back '
      'returns to it', (tester) async {
    await open(tester, queued(), size: const Size(420, 760));
    await tap(tester, 'queue:6');
    expect(tester.getTopLeft(find.text('Why it came back')).dy, lessThan(760));
    expect(at('queue:8').hitTestable(), findsNothing);
    await tester.sendKeyEvent(LogicalKeyboardKey.escape);
    await tester.pumpAndSettle();
    expect(at('queue:6').hitTestable(), findsOneWidget);
  });

  testWidgets('letters that nobody sees are named, in names and output', (
    tester,
  ) async {
    final source = queued()
      ..queueValue = parse((j) {
        final e = (j['recent']! as List).first as Map<String, Object?>;
        e['branch'] = 'bot\u202egap';
        (e['why']! as Map)['output'] = 'one\nex\u200bit\n';
      });
    await open(tester, source);
    expect(find.text('bot<U+202E>gap'), findsOneWidget);
    await tap(tester, 'queue:6');
    expect(find.text('#6 bot<U+202E>gap'), findsOneWidget);
    expect(find.text('one\nex<U+200B>it'), findsOneWidget);
  });

  testWidgets('output that sc keeps back is said to be kept back', (
    tester,
  ) async {
    final source = queued()
      ..queueValue = parse((j) {
        final e = (j['recent']! as List).first as Map<String, Object?>;
        (e['why']! as Map<String, Object?>).remove('output');
      });
    await open(tester, source);
    await tap(tester, 'queue:6');
    expect(find.textContaining('Not shown: it ran beside'), findsOneWidget);
  });

  testWidgets('putting this branch in line, one first, and one out', (
    tester,
  ) async {
    final source = queued()..uncommitted = 1;
    final events = <String>[];
    final app = await open(tester, source, onEvent: events.add);
    expect(
      find.text('1 changed file is not committed, so it stays here.'),
      findsOneWidget,
    );
    await tap(tester, 'add');
    expect(source.done, ['add my-work']);

    // The one that is next already cannot go first.
    await tap(tester, 'queue:8');
    expect(at('first'), findsNothing);
    await tap(tester, 'queue:9');
    await tap(tester, 'first');
    // Taking one out is asked once more: it may be someone else's.
    await tap(tester, 'remove');
    expect(source.done, ['add my-work', 'first 9']);
    expect(
      find.textContaining('Take out the change of codex?'),
      findsOneWidget,
    );
    await tap(tester, 'remove-cancel');
    await tap(tester, 'remove');
    // Another one is chosen: the question is not about that.
    await tap(tester, 'queue:8');
    expect(app.landing.removing, isFalse);
    await tap(tester, 'queue:9');
    await tap(tester, 'remove');
    await tap(tester, 'remove-now');
    expect(source.done, ['add my-work', 'first 9', 'remove 9']);
    expect(app.error, isNull);
    final asked = {
      for (final e in events.map((l) => jsonDecode(l) as Map))
        if (e['event'] == 'action') e['id'],
    };
    expect(asked, containsAll(['add', 'queue:9', 'first', 'remove-now']));
  });

  testWidgets('one that came back is opened here with main in it', (
    tester,
  ) async {
    final source = queued();
    final app = await open(tester, source);
    await tap(tester, 'queue:6');
    expect(find.text('Open it here with main merged in'), findsOneWidget);
    await tap(tester, 'bring');
    expect(source.done, ['bring main to bot-gap']);
    expect(app.landing.notice, startsWith('You are on bot-gap'));
    expect(app.screen, Screen.landing);
    expect(find.text('Merge main into it here'), findsOneWidget);

    // They clash: what is left to decide is decided on Changes.
    source.clean = false;
    await tap(tester, 'bring');
    expect(app.screen, Screen.changes);
  });

  testWidgets('the button for this branch follows how it stands', (
    tester,
  ) async {
    final source = queued(branch: 'main');
    final app = await open(tester, source);
    final m = app.landing;
    Future<(bool, String?)> now(String branch, String? head) async {
      source
        ..branch = branch
        ..head = head;
      await app.refresh();
      await tester.pumpAndSettle();
      expect(at('add'), m.canAdd ? findsOneWidget : findsNothing);
      return (m.canAdd, m.addWhy);
    }

    expect((await now('main', 'cccc')).$1, isFalse);
    expect(m.addWhy, contains('Branches screen'));
    expect(await now('x', null), (false, 'Nothing is committed here yet.'));
    expect(await now('x', source.queueValue.tip), (
      false,
      'x has nothing yet that main lacks.',
    ));
    expect(await now('tidy', 'bbbbbbbbbbbb1111'), (
      false,
      'tidy is in line, with 1 before it.',
    ));
    expect(await now('tidy', 'newer'), (true, null));
    expect(m.addLabel, 'Land the newest commit of tidy instead');
    expect(await now('faster-bot', '1cc2a5052452504e'), (
      false,
      'faster-bot has landed as it is now.',
    ));
    // Came back: it may go in line again, `sc` has the last word.
    expect(await now('bot-gap', '860a1398dab6f3b4'), (true, null));
  });

  testWidgets('where nothing can land it says so, and offers nothing', (
    tester,
  ) async {
    final source = queued()
      ..queueValue = parse(
        (j) => j
          ..['cannot'] = 'there is no shared repository'
          ..['waiting'] = <Object?>[]
          ..['recent'] = <Object?>[]
          ..['trying'] = <Object?>[]
          ..['running'] = false,
      );
    await open(tester, source);
    expect(
      find.text('Nothing can land here yet: there is no shared repository'),
      findsOneWidget,
    );
    expect(find.textContaining('sc queue run'), findsNothing);
    for (final id in ['add', 'stop', 'resume']) {
      expect(at(id), findsNothing, reason: id);
    }
  });

  testWidgets('an agent is not offered what only a person may do', (
    tester,
  ) async {
    final source = queued();
    final app = await open(tester, source, agent: true);
    await tap(tester, 'queue:9');
    for (final id in ['first', 'stop']) {
      expect(at(id), findsNothing, reason: id);
      expect(dumped(app), isNot(contains(id)));
    }
    expect(at('remove'), findsOneWidget);
    leave(
      parse(
        (j) => j['paused'] = {
          'why': 'demo day',
          'by': {'person': 'ann'},
        },
      ),
      source,
    );
    await app.refresh();
    await tester.pumpAndSettle();
    expect(find.textContaining('demo day'), findsWidgets);
    expect(at('resume'), findsNothing);
    expect(dumped(app), isNot(contains('resume')));
  });

  testWidgets('stopping needs a reason and a line that moves', (tester) async {
    final source = queued();
    final app = await open(tester, source);
    await tap(tester, 'stop');
    await tap(tester, 'stop-now');
    expect(source.done, isEmpty);
    await tester.enterText(find.byType(EditableText), ' -demo today ');
    await tester.testTextInput.receiveAction(TextInputAction.done);
    await tester.pumpAndSettle();
    expect(source.done, ['pause -demo today']);
    final d = app.dumpState();
    expect((d['stopping'], d['reason']), (false, ''));

    leave(parse((j) => j['running'] = false), source);
    await app.refresh();
    await tester.pumpAndSettle();
    expect(at('stop'), findsNothing);
  });

  testWidgets('a refusal is shown, what was typed and read stays', (
    tester,
  ) async {
    final source = queued();
    final app = await open(tester, source);
    await tap(tester, 'stop');
    await tester.enterText(find.byType(EditableText), 'demo');
    await tester.pump();
    source.refuse = const ScError('queue', 1, 'sc: only a person may do that');
    await tap(tester, 'stop-now');
    final d = app.dumpState();
    expect(d['error'], 'sc: only a person may do that');
    expect((d['stopping'], d['reason']), (true, 'demo'));
    expect(d['waiting'], hasLength(3));
    // It stays until the person looks again; no quiet look wipes it.
    await tester.pump(LandingModel.every * 3);
    expect(app.error, isNotNull);
  });

  testWidgets('it follows the queue by itself, only while on screen', (
    tester,
  ) async {
    final source = queued();
    final events = <String>[];
    final app = await open(tester, source, onEvent: events.add);
    events.clear();
    var told = 0;
    app.landing.addListener(() => told++);

    var reads = source.reads;
    final looks = source.looks;
    await tester.pump(LandingModel.every);
    await tester.pump(LandingModel.every);
    expect(source.reads, reads + 2);
    expect(told + events.length, 0, reason: 'nothing changed');
    // Reading the files here again and again is slow in a large repository.
    expect(source.looks, looks);

    leave(parse((j) => j['trying'] = <Object?>[]), source);
    await tester.pump(LandingModel.every);
    await tester.pump();
    expect(told, 1);
    expect(events.single, contains('"testing":[]'));
    expect(find.text('Between two tests.'), findsOneWidget);

    // Nothing at work: it looks far less often.
    leave(parse((j) => j['running'] = false), source);
    await tester.pump(LandingModel.every);
    reads = source.reads;
    await tester.pump(LandingModel.every * LandingModel.quietTurns);
    expect(source.reads, reads);
    await tester.pump(LandingModel.every);
    expect(source.reads, reads + 1);
    await tester.pump();
    expect(
      find.textContaining('Start that with `sc queue run`'),
      findsOneWidget,
    );

    await app.show(Screen.imports);
    await tester.pumpAndSettle();
    reads = source.reads;
    await tester.pump(LandingModel.every * 20);
    expect(source.reads, reads);
  });

  testWidgets('"is in line" goes away when it landed', (tester) async {
    final source = queued();
    final app = await open(tester, source);
    final before = source.queueValue;
    await tap(tester, 'add');
    leave(
      parse((j) => ((j['waiting']! as List).last as Map)['branch'] = 'my-work'),
      source,
    );
    await tester.pump(LandingModel.every);
    expect(app.landing.notice, 'my-work is in line.');
    leave(before, source);
    await tester.pump(LandingModel.every);
    expect(app.landing.notice, isNull);
  });

  testWidgets('it finds a shared repository again that was gone', (
    tester,
  ) async {
    final source = queued();
    final app = await open(tester, source);
    source.error = const ScError('queue', 2, 'sc: the shared repository in X');
    await tester.pump(LandingModel.every);
    await tester.pump();
    expect(app.error, contains('the shared repository in X'));
    expect(app.landing.waiting, hasLength(3), reason: 'what was read stays');
    source.error = null;
    await tester.pump(LandingModel.every);
    await tester.pump();
    expect(app.error, isNull);
  });

  testWidgets('a change that leaves the list is no longer chosen', (
    tester,
  ) async {
    final source = queued();
    final app = await open(tester, source);
    await tap(tester, 'queue:9');
    leave(parse((j) => (j['waiting']! as List).removeAt(1)), source);
    await tester.pump(LandingModel.every);
    await tester.pump();
    expect(app.dumpState()['selected'], isNull);
    expect(find.textContaining('Choose a change'), findsOneWidget);
  });

  testWidgets('long words, a small window and a thousand in line', (
    tester,
  ) async {
    final long = 'a-very-long-branch-name/' * 20;
    final source = queued(branch: long)
      ..uncommitted = 12
      ..queueValue = parse((j) {
        final w = j['waiting']! as List;
        final e = w.last as Map<String, Object?>;
        (e['blocked']! as Map)['why'] = long;
        e['needs'] = [long];
        for (var i = 100; i < 1100; i++) {
          w.add({...e, 'id': i, 'branch': '$long$i'});
        }
        (((j['recent']! as List).first as Map)['why'] as Map)['output'] =
            '$long\n' * 40;
      });
    final app = await open(tester, source, size: const Size(320, 700));
    app.landing.askStop(open: true);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
    // Only the rows near the screen are there.
    expect(find.byType(Badge).evaluate().length, lessThan(40));
    for (final id in [5, 6]) {
      app.landing.select(id);
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    }
  });

  testWidgets('the keyboard puts this branch in line', (tester) async {
    final source = queued();
    final app = await open(tester, source);
    for (var i = 0; i < 20 && source.done.isEmpty; i++) {
      await tester.sendKeyEvent(LogicalKeyboardKey.tab);
      final on = FocusManager.instance.primaryFocus?.context;
      final btn = on?.findAncestorWidgetOfExactType<Btn>();
      if (btn?.id == 'add') await tester.sendKeyEvent(LogicalKeyboardKey.enter);
      await tester.pumpAndSettle();
    }
    expect(source.done, ['add my-work']);
    expect(app.error, isNull);
  });

  test('how long, in words', () {
    final now = DateTime.fromMillisecondsSinceEpoch(10000 * 1000);
    expect(lasting(9990, now), 'for less than a minute');
    expect(lasting(9870, now), 'for 2 min');
    expect(lasting(10000 - 3700, now), 'for 1 h 1 min');
  });

  test('many numbers are told as ranges', () {
    expect(numbers([1, 2, 3, 4, 7, 9, 10]), '#1 to #4, #7, #9, #10');
  });

  test(
    'lands a branch through a real sc',
    () async {
      final dir = Directory.systemTemp.createTempSync('sc-app-');
      addTearDown(() => dir.deleteSync(recursive: true));
      final repo = Directory('${dir.path}/repo')..createSync();
      final hub = '${dir.path}/hub';
      final sc = CliScSource(
        sc: Platform.environment['SC_BIN']!,
        repo: repo.path,
      );
      Future<void> run(List<String> a) async {
        final r = await Process.run(sc.sc, a, workingDirectory: repo.path);
        expect(r.exitCode, 0, reason: '$a: ${r.stdout}${r.stderr}');
      }

      void write(String name, String text) =>
          File('${repo.path}/$name').writeAsStringSync(text);
      await run(['init']);
      write('.sc-visibility', 'public **\n');
      write('.sc-governance', 'branch main\ncheck tests echo fine\n');
      await run(['commit', '-m', 'first', '--person', 'tester']);
      await run(['init', '--bare', hub]);
      await run(['remote', hub]);
      await run(['push', 'main']);
      expect((await CliLandingSource(sc).queue()).cannot, isNull);
      await run(['switch', '-c', 'mine']);
      write('new.txt', 'new\n');
      await run(['commit', '-m', 'new', '--person', 'tester']);

      final m = LandingModel(CliLandingSource(sc), clock: slowly());
      await m.refresh();
      expect(m.error, isNull);
      expect((m.branch, m.canAdd, m.queue!.running), ('mine', true, false));
      await m.add();
      expect(m.error, isNull);
      expect((m.queue!.waiting.single.branch, m.canAdd), ('mine', false));

      m.setReason('-- demo');
      await m.stop();
      expect((m.error, m.queue!.pausedWhy), (null, '-- demo'));
      await m.resume();
      expect((m.error, m.queue!.pausedWhy), (null, null));

      // Its check is the word above: it needs no sandbox, which not every
      // computer has.
      await run([
        ...['queue', 'run', '--once', '--whole-computer'],
        ...['--bench', '${dir.path}/bench'],
      ]);
      await m.refresh();
      final e = m.queue!.recent.single;
      expect(e.title, 'new');
      expect((e.state, m.queue!.health), ('landed', 'works'), reason: e.why);
      expect(m.queue!.tip, e.landedAs);
      expect(m.addWhy, 'mine has landed as it is now.');

      m.select(e.id);
      await m.remove();
      expect(m.error, isNull, reason: 'done ones cannot be taken out here');

      // Bringing `main` to a branch brings the newest one, which is not here.
      await run(['switch', 'main']);
      await run(['switch', '-c', 'two']);
      write('two.txt', 'two\n');
      await run(['commit', '-m', 'two', '--person', 'tester']);
      final landed = File('${repo.path}/new.txt');
      expect(landed.existsSync(), isFalse);
      expect(await CliLandingSource(sc).bring('main', 'two'), isTrue);
      expect(landed.existsSync(), isTrue);

      // A branch of somebody else, which is only in the shared one, is
      // brought here before it is shown.
      final other = Directory('${dir.path}/other');
      final theirs = CliScSource(sc: sc.sc, repo: other.path);
      await run(['clone', hub, other.path]);
      await run(['push', 'two']);
      expect((await theirs.branches()).tips, isNot(contains('two')));
      expect(await CliLandingSource(theirs).bring('main', 'two'), isTrue);
      expect((await theirs.status()).branch, 'two');
      expect(File('${other.path}/two.txt').existsSync(), isTrue);
    },
    skip: Platform.environment['SC_BIN'] == null
        ? 'set SC_BIN to run against a real sc'
        : false,
  );
}
