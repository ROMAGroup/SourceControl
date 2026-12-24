// Every screen: what is on it is what an agent reads.
import 'package:flutter/widgets.dart' show CustomScrollView, Size;
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';

import 'agents_test.dart' as agents;
import 'code_test.dart' as code;
import 'common.dart';
import 'env_test.dart' as env;

void main() {
  testWidgets('panels stand side by side from 900 px, else in one list', (
    tester,
  ) async {
    for (final (width, lists) in [(899.0, 1), (900.0, 2)]) {
      big(tester, size: Size(width, 700));
      await open(tester, appOf(code: env.fake(), screen: Screen.environment));
      expect(find.byType(CustomScrollView), findsNWidgets(lists));
    }
  });

  for (final s in Screen.values) {
    testWidgets('${s.title}: the screen and the state dump hold the same ids', (
      tester,
    ) async {
      big(tester, size: const Size(1200, 3000));
      final handle = tester.ensureSemantics();
      final m = appOf(
        agents: agents.fake(),
        code: s == Screen.environment ? env.fake() : code.fake(),
        screen: s,
      );
      await open(tester, m);
      sameAsDump(tester, m);
      handle.dispose();
    });

    testWidgets('${s.title}: a narrow window does not overflow', (
      tester,
    ) async {
      big(tester, size: const Size(330, 700));
      final m = appOf(
        agents: agents.fake(),
        code: s == Screen.environment ? env.fake() : code.fake(),
        screen: s,
      );
      await open(tester, m);
      expect(tester.takeException(), isNull);
    });
  }
}
