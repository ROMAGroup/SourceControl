// Chooses the repository to work in, or starts one.
import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'fields.dart';
import 'folders_model.dart';
import 'frame.dart';
import 'model.dart';
import 'parts.dart';
import 'theme.dart';

class FoldersScreen extends StatelessWidget {
  const FoldersScreen({super.key, required this.model});
  final FoldersModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final m = model;
    final known = m.known;
    final folders = m.folders ?? const <Folder>[];
    final gap = MediaQuery.sizeOf(context).width < 640 ? 12.0 : 16.0;
    final find = Box(
      tokens: t,
      title: 'Find a folder',
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
          child: FieldAndButton(
            field: Field(
              id: 'typed',
              label: FoldersModel.typedLabel,
              showLabel: false,
              text: m.typed,
              onChanged: m.type,
              onSubmit: m.goTyped,
            ),
            button: Btn(
              'Go',
              id: 'go',
              onPressed: m.typed.trim().isEmpty ? null : m.goTyped,
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 0, 16, 6),
          child: PathText(
            m.at.isEmpty ? 'This computer' : m.at,
            style: TextStyle(
              fontFamily: mono,
              fontSize: 13,
              fontWeight: FontWeight.w700,
            ),
          ),
        ),
        Padding(
          padding: const EdgeInsets.fromLTRB(12, 0, 12, 10),
          child: Wrap(
            spacing: 4,
            runSpacing: 4,
            children: [
              if (m.disk.above(m.at) != null)
                Btn('Up', id: 'up', onPressed: m.up),
              if (m.holder != null)
                Btn(m.openWords, id: 'open-here', onPressed: m.openHere)
              else if (m.canMake)
                Btn(
                  'Start a repository here',
                  id: 'make-here',
                  onPressed: m.held ? null : m.makeHere,
                ),
            ],
          ),
        ),
        if (m.isHome && m.holder == null)
          Empty(
            'This is your own folder. A repository is started in a folder '
            'inside it.',
            t,
          ),
        if (m.folders == null)
          Empty('Reading…', t)
        else if (folders.isEmpty && m.error == null)
          Empty('No folder in here.', t),
        Expanded(
          child: ListView.builder(
            itemCount: folders.length,
            itemBuilder: (context, i) => _row(
              FoldersModel.folderId(folders[i].path),
              nameOf(folders[i].path),
              null,
              folders[i].isRepo,
              () => m.choose(folders[i]),
              t,
            ),
          ),
        ),
      ],
    );
    return Padding(
      padding: EdgeInsets.all(gap),
      child: Tall(
        child: known.isEmpty
            ? find
            : Stacked(
                first: Box(
                  tokens: t,
                  fill: false,
                  title: 'Opened before',
                  children: [
                    Flexible(
                      child: ListView.builder(
                        shrinkWrap: true,
                        padding: const EdgeInsets.only(bottom: 6),
                        itemCount: known.length,
                        itemBuilder: (context, i) => _row(
                          FoldersModel.recentId(known[i]),
                          nameOf(known[i]),
                          known[i],
                          false,
                          () => m.openRecent(known[i]),
                          t,
                        ),
                      ),
                    ),
                  ],
                ),
                second: find,
              ),
      ),
    );
  }

  Widget _row(
    String id,
    String name,
    String? where,
    bool isRepo,
    VoidCallback onPressed,
    Tokens t,
  ) => Semantics(
    identifier: id,
    button: true,
    child: Pressable(
      radius: 0,
      onPressed: onPressed,
      child: Padding(
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
        child: Row(
          children: [
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Text(
                    plain(name),
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  if (where != null)
                    PathText(
                      where,
                      style: TextStyle(color: t.muted, fontSize: 12),
                    ),
                ],
              ),
            ),
            if (isRepo) ...[
              const SizedBox(width: 8),
              Badge('repository', t.good),
            ],
          ],
        ),
      ),
    ),
  );
}
