// How every screen is laid out: the rail and bars on top; lists at the left
// and, beside or over them, what is open.
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';

import 'parts.dart';
import 'theme.dart';

/// Below this width what is open covers the lists instead of standing beside
/// them.
const twoColumns = 900.0;

/// The rail, what went wrong, [bars], and the screen itself. F5 and Ctrl+R
/// read again and Escape goes one step back, wherever the keyboard is.
class Frame extends StatelessWidget {
  const Frame({
    super.key,
    required this.child,
    required this.onRefresh,
    this.folder,
    this.branch,
    this.loading = false,
    this.error,
    this.onBack,
    this.tabs,
    this.onFolder,
    this.hasOthers = false,
    this.choosing = false,
    this.bars = const [],
  });
  final Widget child;

  /// The repository's folder and where in it you are.
  final String? folder, branch;
  final bool loading;
  final String? error;
  final VoidCallback onRefresh;

  /// Null when nothing is open.
  final VoidCallback? onBack;
  final Widget? tabs;

  /// Goes to the folders to choose another repository; while [choosing],
  /// back from there.
  final VoidCallback? onFolder;

  /// There are other repositories to open, if not right now.
  final bool hasOthers;
  final bool choosing;
  final List<Widget> bars;

  @override
  Widget build(BuildContext context) {
    final t = Tokens.of(context);
    final where = branch ?? 'Not loaded';
    return CallbackShortcuts(
      bindings: {
        const SingleActivator(LogicalKeyboardKey.f5): onRefresh,
        const SingleActivator(LogicalKeyboardKey.keyR, control: true):
            onRefresh,
        const SingleActivator(LogicalKeyboardKey.keyR, meta: true): onRefresh,
        const SingleActivator(LogicalKeyboardKey.escape): () => onBack?.call(),
      },
      // When what has the keyboard goes away, this keeps it, so the keys
      // above still work.
      child: FocusScope(
        autofocus: true,
        child: ColoredBox(
          color: t.ground,
          child: DefaultTextStyle(
            style: TextStyle(
              color: t.ink,
              fontSize: 14,
              fontFeatures: const [FontFeature.tabularFigures()],
            ),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Rail(
                  tokens: t,
                  id: 'branch',
                  folder: folder,
                  where: where,
                  label: 'Branch $where',
                  loading: loading,
                  onRefresh: loading ? null : onRefresh,
                  tabs: tabs,
                  onFolder: onFolder,
                  hasOthers: hasOthers,
                  choosing: choosing,
                ),
                if (error case final e?) ErrorBar(e, tokens: t),
                ...bars,
                Expanded(child: child),
              ],
            ),
          ),
        ),
      ),
    );
  }
}

/// [child], which in a very low window keeps its height and scrolls.
class Tall extends StatelessWidget {
  const Tall({super.key, required this.child});
  final Widget child;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) {
      final lowest = MediaQuery.textScalerOf(context).scale(380);
      return box.maxHeight >= lowest
          ? child
          : SingleChildScrollView(
              child: SizedBox(height: lowest, child: child),
            );
    },
  );
}

/// [lists] at the left with what is open beside them; in a narrow window
/// what is open covers them. The keyboard follows: to Back when something
/// opens over the lists, and to the row it came from afterwards.
class Panes extends StatefulWidget {
  const Panes({
    super.key,
    required this.lists,
    required this.isOpen,
    required this.open,
    this.what,
  });
  final Widget lists;
  final bool isOpen;

  /// Names what is open. When it changes and the row that was pressed went
  /// with it, the keyboard goes to Back.
  final String? what;

  /// What is open, or what to say when nothing is. `wide`: the lists are
  /// beside it. `back` is the focus of its Back button.
  final Widget Function({required bool wide, required FocusNode back}) open;

  @override
  State<Panes> createState() => _PanesState();
}

class _PanesState extends State<Panes> {
  bool _open = false;
  final _back = FocusNode();

  /// The row that was pressed: the keyboard goes back to it.
  FocusNode? _from;

  @override
  void dispose() {
    _back.dispose();
    super.dispose();
  }

  void _follow({required bool open, required bool covered}) {
    if (open == _open) return;
    _open = open;
    if (open) _from = FocusManager.instance.primaryFocus;
    final to = open ? (covered ? _back : null) : _from;
    if (to == null) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      // Not to a row that is gone.
      if (mounted && (to.context?.mounted ?? false)) to.requestFocus();
    });
  }

  @override
  void didUpdateWidget(Panes old) {
    super.didUpdateWidget(old);
    // Nothing had it: a mouse is at work, and no ring should jump up.
    final had = FocusManager.instance.primaryFocus is! FocusScopeNode;
    if (!had || old.what == widget.what || !widget.isOpen) return;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      final lost = FocusManager.instance.primaryFocus is FocusScopeNode;
      if (mounted && lost && _back.context != null) _back.requestFocus();
    });
  }

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) {
      final wide = box.maxWidth >= twoColumns;
      final gap = box.maxWidth < 640 ? 12.0 : 16.0;
      final covered = !wide && widget.isOpen;
      _follow(open: widget.isOpen, covered: covered);
      return Padding(
        padding: EdgeInsets.all(gap),
        child: Tall(
          child: wide
              ? Row(
                  crossAxisAlignment: CrossAxisAlignment.stretch,
                  children: [
                    SizedBox(
                      width: (box.maxWidth * 0.38).floorToDouble().clamp(
                        380,
                        560,
                      ),
                      child: widget.lists,
                    ),
                    SizedBox(width: gap),
                    Expanded(child: widget.open(wide: true, back: _back)),
                  ],
                )
              : Stack(
                  fit: StackFit.expand,
                  children: [
                    // Covered, the lists stay as they were: where they were
                    // scrolled to, and the row to go back to.
                    Offstage(
                      offstage: covered,
                      child: ExcludeFocus(
                        excluding: covered,
                        child: widget.lists,
                      ),
                    ),
                    if (covered) widget.open(wide: false, back: _back),
                  ],
                ),
        ),
      );
    },
  );
}

/// Two boxes, one under the other: [first] as tall as it needs, and never so
/// tall that [second] is gone.
class Stacked extends StatelessWidget {
  const Stacked({super.key, required this.first, required this.second});
  final Widget first, second;

  @override
  Widget build(BuildContext context) => LayoutBuilder(
    builder: (context, box) => Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        ConstrainedBox(
          constraints: BoxConstraints(
            maxHeight: (box.maxHeight - (box.maxHeight * 0.3).clamp(150, 320))
                .floorToDouble(),
          ),
          child: first,
        ),
        SizedBox(height: MediaQuery.sizeOf(context).width < 640 ? 12 : 16),
        Expanded(child: second),
      ],
    ),
  );
}
