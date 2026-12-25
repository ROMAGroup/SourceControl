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
        bindings: {
          for (final (i, s) in Screen.values.indexed)
            for (final mac in [false, true])
              SingleActivator(_digits[i], control: !mac, meta: mac): () =>
                  model.show(s),
          for (final mac in [false, true])
            SingleActivator(LogicalKeyboardKey.keyO, control: !mac, meta: mac):
                model.chooseFolder,
          if (model.screen == Screen.code && !model.choosing)
            for (final mac in [false, true])
              SingleActivator(
                LogicalKeyboardKey.keyS,
                control: !mac,
                meta: mac,
              ): model.code.save,
        },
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
                },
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
  ];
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
