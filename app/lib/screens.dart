// The Changes screen under its rail.
import 'package:flutter/widgets.dart';

import 'changes_screen.dart';
import 'frame.dart';
import 'model.dart';
import 'parts.dart';
import 'sc_source.dart';
import 'theme.dart';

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

Widget _framed(ScreenModel m, Status? s, Tokens t, {required Widget child}) =>
    Frame(
      folder: s?.root,
      branch: s == null
          ? null
          : s.merging != null
          ? '${s.branch}, merging'
          : s.branch,
      loading: m.loading && !m.quiet,
      error: m.error,
      onRefresh: m.refresh,
      onBack: m.isOpen ? m.back : null,
      bars: [
        if (m.notice case final n?)
          Bar(
            n,
            id: 'notice',
            tint: m.look ? t.review : t.good,
            actions: [Btn('Dismiss', id: 'dismiss', onPressed: m.dismiss)],
          ),
        if (m is ChangesModel && s?.merging != null)
          MergeBar(model: m, tokens: t),
      ],
      child: child,
    );
