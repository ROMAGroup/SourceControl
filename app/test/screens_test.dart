// Every screen: what is on it is what an agent reads.
import 'package:flutter/widgets.dart' show Size;
import 'package:flutter_test/flutter_test.dart';
import 'package:sc_app/app_model.dart';

import 'agents_test.dart' as agents;
import 'code_test.dart' as code;
import 'common.dart';
import 'env_test.dart' as env;

void main() {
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
