// Chooses the repository to work in, or starts one.
import 'package:flutter/widgets.dart';

import 'diff.dart';
import 'fields.dart';
import 'folders_model.dart';
import 'frame.dart';
import 'model.dart';
import 'parts.dart';
import 'theme.dart';
import 'unsaved.dart';

class FoldersScreen extends StatelessWidget {
  const FoldersScreen({super.key, required this.model});
  final FoldersModel model;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final m = model;
    if (m.reading != null) return _reading(context, t);
    final known = m.known;
    final folders = m.folders ?? const <Folder>[];
    const opened = 'Opened before';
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
        child: known.isEmpty && m.kept.isEmpty
            ? find
            : Stacked(
                first: Box(
                  tokens: t,
                  fill: false,
                  title: m.kept.isEmpty ? opened : 'Typed and not saved',
                  children: [
                    Flexible(
                      child: ListView(
                        shrinkWrap: true,
                        padding: const EdgeInsets.only(bottom: 6),
                        children: [
                          for (final k in m.kept) _kept(k, t),
                          if (m.kept.isNotEmpty && known.isNotEmpty)
                            const Padding(
                              padding: EdgeInsets.fromLTRB(16, 10, 16, 6),
                              child: Text(
                                opened,
                                style: TextStyle(fontWeight: FontWeight.w700),
                              ),
                            ),
                          for (final r in known)
                            _row(
                              FoldersModel.recentId(r),
                              nameOf(r),
                              r,
                              false,
                              () => m.openRecent(r),
                              t,
                            ),
                        ],
                      ),
                    ),
                  ],
                ),
                second: find,
              ),
      ),
    );
  }

  /// What was typed for a repository, to read and copy it.
  Widget _reading(BuildContext context, Tokens t) {
    final r = model.reading!, l = r.what;
    final starts = r.starts, rows = r.rows;
    Widget row(int n) {
      final (part: i, :line) = rows[n];
      if (line != null) {
        return Text(
          plain(line),
          style: TextStyle(fontFamily: mono, fontSize: 13),
        );
      }
      final p = r.parts[i];
      if (n > 0 && rows[n - 1].part == i) {
        final why = starts[i].isEmpty
            ? 'Not shown, as there is so much before it'
            : 'Only its start is shown';
        return Text(
          '$why. Copy gives all ${p.text.length} letters.',
          style: TextStyle(color: t.muted, fontSize: 13),
        );
      }
      return Padding(
        padding: EdgeInsets.only(top: i == 0 ? 0 : 16, bottom: 4),
        child: Row(
          children: [
            Expanded(
              child: PathText(
                p.name,
                style: const TextStyle(fontWeight: FontWeight.w700),
              ),
            ),
            const SizedBox(width: 8),
            Btn(
              'Copy',
              id: FoldersModel.copyId(i),
              label: 'Copy ${p.name}',
              onPressed: () => model.copyPart(i),
            ),
          ],
        ),
      );
    }

    final whose = l.folder == null ? 'a repository' : nameOf(l.folder!);
    final title = 'Typed for ${plain(whose)} and not saved';
    return Padding(
      padding: EdgeInsets.all(
        MediaQuery.sizeOf(context).width < 640 ? 12.0 : 16.0,
      ),
      child: Box(
        tokens: t,
        title: title,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(12, 0, 12, 8),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Btn(
                'Close this text',
                id: FoldersModel.readClose,
                onPressed: model.closeReading,
              ),
            ),
          ),
          Expanded(
            child: Reading(
              label: title,
              builder: (scroll) => ListView.builder(
                controller: scroll,
                padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
                itemCount: rows.length,
                itemBuilder: (context, i) => row(i),
              ),
            ),
          ),
        ],
      ),
    );
  }

  /// Something typed that waits for a repository, to open, read or delete.
  Widget _kept(({Left what, bool? there}) k, Tokens t) {
    final m = model, l = k.what;
    final sure = m.sureForget == l.id;
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        if (k.there ?? true)
          _row(
            FoldersModel.keptId(l),
            nameOf(l.folder!),
            l.folder,
            false,
            () => m.openKept(l),
            t,
          )
        else
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 5),
            child: Text(
              l.folder == null
                  ? 'Something that was typed'
                  : '${plain(l.folder!)}, which is not there any more',
            ),
          ),
        Padding(
          padding: const EdgeInsets.fromLTRB(14, 0, 12, 8),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'Not saved: ${plain(FoldersModel.waits(l))}',
                style: TextStyle(color: t.muted, fontSize: 13),
              ),
              Wrap(
                spacing: 4,
                children: [
                  Btn(
                    'Read it',
                    id: FoldersModel.readId(l),
                    label: 'Read what waits for ${l.folder ?? 'nobody'}',
                    onPressed: m.held ? null : () => m.readLeft(l),
                  ),
                  if (!sure)
                    Btn(
                      'Delete this text',
                      id: FoldersModel.forgetId(l),
                      label: 'Delete what waits for ${l.folder ?? 'nobody'}',
                      onPressed: m.held ? null : () => m.askForget(l),
                    )
                  else ...[
                    Btn(
                      'Delete for good',
                      id: FoldersModel.forgetYes,
                      onPressed: m.held ? null : m.forget,
                    ),
                    Btn(
                      'Keep it',
                      id: FoldersModel.forgetNo,
                      onPressed: m.leaveForget,
                    ),
                  ],
                ],
              ),
            ],
          ),
        ),
      ],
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
