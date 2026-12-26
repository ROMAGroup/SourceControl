// The whole app: one screen at a time under one rail, with tabs in it.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'agents_screen.dart';
import 'app_model.dart';
import 'branches_screen.dart';
import 'changes_screen.dart';
import 'code_screen.dart';
import 'env_screen.dart';
import 'folders_screen.dart';
import 'frame.dart';
import 'landing_screen.dart';
import 'model.dart';
import 'parts.dart';
import 'private_screen.dart';
import 'sc_source.dart';
import 'theme.dart';

class AppScreens extends StatelessWidget {
  const AppScreens({super.key, required this.model});
  final AppModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) => ListenableBuilder(
      // Another repository has other parts.
      listenable: model.parts,
      builder: (context, _) => CallbackShortcuts(
        bindings: model.leaving
            ? const {}
            : {
                for (final (i, s) in Screen.values.indexed)
                  for (final mac in [false, true])
                    SingleActivator(_digits[i], control: !mac, meta: mac): () =>
                        model.show(s),
                for (final mac in [false, true])
                  SingleActivator(
                    LogicalKeyboardKey.keyO,
                    control: !mac,
                    meta: mac,
                  ): model.chooseFolder,
                if (model.screen == Screen.code && !model.choosing)
                  for (final mac in [false, true])
                    SingleActivator(
                      LogicalKeyboardKey.keyS,
                      control: !mac,
                      meta: mac,
                    ): model.code.save,
              },
        child: _Asked(
          model: model,
          child: _framed(
            model.now,
            model.changes.status,
            Tokens.of(context),
            folder: model.folder,
            onFolder: model.folders == null
                ? null
                : model.choosing
                ? (model.canKeep ? model.keepFolder : null)
                : model.canChoose
                ? model.chooseFolder
                : null,
            hasOthers: model.folders != null,
            choosing: model.choosing,
            tabs: model.choosing ? null : _Tabs(model: model),
            child: model.choosing
                ? FoldersScreen(model: model.folders!)
                : switch (model.screen) {
                    Screen.code => CodeScreen(model: model.code),
                    Screen.changes => ChangesScreen(model: model.changes),
                    Screen.branches => BranchesScreen(model: model.branches),
                    Screen.agents => AgentsScreen(model: model.agents),
                    Screen.landing => LandingScreen(model: model.landing),
                    Screen.environment => EnvScreen(model: model.environment),
                    Screen.imports => ImportsScreen(model: model.imports),
                    Screen.private => PrivateScreen(model: model.private),
                  },
          ),
        ),
      ),
    ),
  );

  static const _digits = [
    LogicalKeyboardKey.digit1,
    LogicalKeyboardKey.digit2,
    LogicalKeyboardKey.digit3,
    LogicalKeyboardKey.digit4,
    LogicalKeyboardKey.digit5,
    LogicalKeyboardKey.digit6,
    LogicalKeyboardKey.digit7,
    LogicalKeyboardKey.digit8,
  ];
}

/// [child], and over it the question what to do with files that are not saved
/// when the app is to close. Nothing under it can be used meanwhile.
class _Asked extends StatelessWidget {
  const _Asked({required this.model, required this.child});
  final AppModel model;
  final Widget child;

  @override
  Widget build(BuildContext context) => Stack(
    fit: StackFit.expand,
    children: [
      ExcludeSemantics(
        excluding: model.leaving,
        child: ExcludeFocus(excluding: model.leaving, child: child),
      ),
      if (model.leaving) _Leave(model: model),
    ],
  );
}

class _Leave extends StatelessWidget {
  const _Leave({required this.model});
  final AppModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final here = model.unsavedHere;
    final all = [
      ...here,
      for (final MapEntry(key: f, value: files)
          in model.unsavedElsewhere.entries)
        for (final p in files) '$p, in ${nameOf(f)}',
    ];
    const most = 6;
    final what = [
      model.safe
          ? 'What you typed is kept on this computer, and is there when you '
                'open the app again.'
          : 'What you typed could not be kept anywhere else. Closing now '
                'loses it.',
      if (here.isNotEmpty && !model.canSaveAll)
        'A file was changed by someone else too. Go back and choose which '
            'version to keep, to save all of it.',
    ].join(' ');
    return CallbackShortcuts(
      bindings: {const SingleActivator(LogicalKeyboardKey.escape): model.stay},
      child: FocusScope(
        autofocus: true,
        child: ColoredBox(
          // Over all of the window: it takes every press that is not for it.
          color: const Color(0x99000000),
          child: Center(
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(16),
              child: Semantics(
                container: true,
                explicitChildNodes: true,
                scopesRoute: true,
                namesRoute: true,
                label: 'Before closing',
                child: Container(
                  constraints: const BoxConstraints(maxWidth: 520),
                  padding: const EdgeInsets.all(20),
                  decoration: BoxDecoration(
                    color: t.panel,
                    border: Border.all(color: t.edge),
                    borderRadius: BorderRadius.circular(8),
                  ),
                  child: DefaultTextStyle(
                    style: TextStyle(color: t.ink, fontSize: 14),
                    child: Column(
                      mainAxisSize: MainAxisSize.min,
                      crossAxisAlignment: CrossAxisAlignment.stretch,
                      children: [
                        Semantics(
                          header: true,
                          child: Text(
                            all.isEmpty
                                ? model.safe
                                      ? 'What you typed is kept now'
                                      : 'Something you typed is not kept'
                                : all.length == 1
                                ? 'A file is not saved'
                                : '${all.length} files are not saved',
                            style: const TextStyle(
                              fontSize: 18,
                              fontWeight: FontWeight.w600,
                            ),
                          ),
                        ),
                        const SizedBox(height: 12),
                        for (final p in all.take(most))
                          Text(p, style: TextStyle(fontFamily: mono)),
                        if (all.length > most)
                          Text('and ${all.length - most} more'),
                        if (all.isNotEmpty) const SizedBox(height: 12),
                        Text(what),
                        const SizedBox(height: 16),
                        Wrap(
                          spacing: 8,
                          runSpacing: 8,
                          children: [
                            Btn(
                              'Save and close',
                              id: AppModel.saveAndLeaveId,
                              main: true,
                              onPressed: model.canSaveAll
                                  ? model.saveAndLeave
                                  : null,
                            ),
                            Btn(
                              model.leaveAnywayWords,
                              id: AppModel.leaveAnywayId,
                              onPressed: model.leaveAnyway,
                            ),
                            Btn(
                              'Go back',
                              id: AppModel.stayId,
                              onPressed: model.stay,
                            ),
                          ],
                        ),
                      ],
                    ),
                  ),
                ),
              ),
            ),
          ),
        ),
      ),
    );
  }
}

/// The Changes screen alone.
class ChangesAlone extends StatelessWidget {
  const ChangesAlone({super.key, required this.model});
  final ChangesModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) => _framed(
      model,
      model.status,
      Tokens.of(context),
      child: ChangesScreen(model: model),
    ),
  );
}

Widget _framed(
  ScreenModel m,
  Status? s,
  Tokens t, {
  String? folder,
  Widget? tabs,
  VoidCallback? onFolder,
  bool hasOthers = false,
  bool choosing = false,
  required Widget child,
}) => Frame(
  onFolder: onFolder,
  hasOthers: hasOthers,
  choosing: choosing,
  folder: folder ?? s?.root,
  branch: s == null
      ? null
      : s.merging != null
      ? '${s.branch}, merging'
      : s.branch,
  loading: m.loading && !m.quiet,
  error: m.error,
  onRefresh: m.refresh,
  onBack: choosing
      ? onFolder
      : m.isOpen
      ? m.back
      : null,
  tabs: tabs,
  bars: [
    if (m.notice case final n?)
      Bar(
        n,
        id: 'notice',
        tint: m.look ? t.review : t.good,
        actions: [Btn('Dismiss', id: 'dismiss', onPressed: m.dismiss)],
      ),
    if (m is ChangesModel && s?.merging != null) MergeBar(model: m, tokens: t),
  ],
  child: child,
);

class _Tabs extends StatelessWidget {
  const _Tabs({required this.model});
  final AppModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    const white = Color(0xFFFFFFFF);
    return Wrap(
      spacing: 4,
      children: [
        for (final s in Screen.values)
          Semantics(
            identifier: s.id,
            button: true,
            selected: model.screen == s,
            child: Pressable(
              onRail: true,
              onPressed: () => model.show(s),
              child: Container(
                padding: const EdgeInsets.fromLTRB(8, 3, 8, 3),
                // Weight and the line too: never colour alone.
                decoration: BoxDecoration(
                  border: Border(
                    bottom: BorderSide(
                      width: 2,
                      color: model.screen == s
                          ? white
                          : const Color(0x00000000),
                    ),
                  ),
                ),
                child: Text(
                  s.title,
                  style: TextStyle(
                    color: model.screen == s ? white : t.railText,
                    fontWeight: model.screen == s ? FontWeight.w600 : null,
                  ),
                ),
              ),
            ),
          ),
      ],
    );
  }
}
