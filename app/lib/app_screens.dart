// The switch between screens.
import 'package:flutter/widgets.dart';

import 'agents_screen.dart';
import 'app_model.dart';
import 'changes_screen.dart';
import 'code_screen.dart';
import 'env_screen.dart';
import 'theme.dart';

/// The whole app: one screen at a time, with tabs in the rail.
class AppScreens extends StatelessWidget {
  const AppScreens({super.key, required this.model});
  final AppModel model;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: model,
    builder: (context, _) {
      final tabs = _Tabs(model: model, tokens: Tokens.of(context));
      return switch (model.screen) {
        Screen.code => CodeScreen(model: model.code, tabs: tabs),
        Screen.changes => ChangesScreen(model: model.changes, tabs: tabs),
        Screen.agents => AgentsScreen(model: model.agents, tabs: tabs),
        Screen.environment => EnvScreen(model: model.environment, tabs: tabs),
        Screen.imports => ImportsScreen(model: model.imports, tabs: tabs),
      };
    },
  );
}

class _Tabs extends StatelessWidget {
  const _Tabs({required this.model, required this.tokens});
  final AppModel model;
  final Tokens tokens;

  @override
  Widget build(BuildContext context) => Wrap(
    spacing: 4,
    children: [
      for (final s in Screen.values)
        Semantics(
          identifier: s.id,
          button: true,
          selected: model.screen == s,
          child: Pressable(
            onPressed: () => model.show(s),
            child: Padding(
              padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 5),
              child: Text(
                s.title,
                // Weight and underline too: never colour alone.
                style: TextStyle(
                  color: model.screen == s
                      ? const Color(0xFFFFFFFF)
                      : tokens.railText,
                  fontWeight: model.screen == s ? FontWeight.w600 : null,
                  decoration: model.screen == s
                      ? TextDecoration.underline
                      : null,
                  decorationColor: const Color(0xFFFFFFFF),
                ),
              ),
            ),
          ),
        ),
    ],
  );
}
