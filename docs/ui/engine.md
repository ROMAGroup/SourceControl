# scui: SourceControl's UI engine

> **Frozen (studio lead, 2026-12-18).** SourceControl's UI moves to Dart
> (AOT) + Flutter. scui gets no new work; its code stays in `ui/` for
> reference. The Flutter UI is held to the budgets in
> [Flutter's budgets](#flutters-budgets) below; it does not meet all of
> them yet. scui's own budgets stay for the record.

How SourceControl's desktop UI draws, why it is built this way, and the
numbers it must hold. Code: `ui/` (its own Cargo workspace).

## Decision
The studio lead (2026-12-17) asked for SourceControl's own "GPUI
technology", better than GPUI and "not solely GPU loaded so that
lower/weaker ram computers can still run it", taking into account "what a
user of a computer expects and what in modern computer use you do not
want". This settles BUILD.md's UI stack question: Rust, a GPUI-style
retained scene, drawn on the CPU or the GPU, chosen per machine.

## What "better than GPUI" means
Each line is measured by `measure` (`ui/bench`; from `ui/`:
`cargo run --release -p uibench --bin measure -- --help`) on the same list
screen built in both (see Measurements). A claim without a number does not count.
| What people notice | Measure | Budget for scui |
|---|---|---|
| Opens fast | first frame after launch | under 250 ms |
| Small in memory | idle resident memory, CPU path | under 64 MB |
| Quiet when idle | idle CPU, wakeups per second, threads | 0.1%, 1/s, 4 |
| Smooth scrolling | CPU ms per frame while scrolling | under 4 ms |
| Cheap small changes | CPU ms per frame, selection moving | under 1.5 ms |
| Runs without a GPU | works with no GPU driver at all | must |

## Flutter's budgets
The studio lead kept Flutter on 2026-12-19 knowing it cannot reach scui's
64 MB, with a memory budget of about 280 MB. Flutter's own engine
and renderer cost far more than the app: on cloud Linux (Mesa software GL,
release builds, 3 runs each, 2026-12-19) an empty Flutter 3.50.3 app idled
at 263 MB and 27 threads, the Changes screen at 273 MB and 28 threads, and
the Dart heap was 8 MB. The agents raised the thread budget to 70 for the
same reason (an empty Flutter app already uses 27 threads); the studio
lead's decision covered memory only.
| Measure | Flutter budget | Studio lead's PC, 2026-12-18 |
|---|---|---|
| First frame after launch | under 250 ms | 438 to 681 ms, other apps using 60 to 75% CPU: misses |
| Idle memory (working set) | under 280 MB | 239 to 261 MB: meets |
| Idle threads | 70 | 64 to 65: meets |
| Idle CPU, wakeups per second | 0.1%, 1/s | 0.3 to 1.35%, wakeups not measured: misses |
| Scrolling, selection moving | as scui's above | not measured yet |
| Runs without a GPU | must | runs on software GL (cloud) |

PC run: Windows 11, Ryzen AI 9 HX 370, 31 GB RAM, release build, on the
built-in Radeon 890M (Windows chose it over the RTX 5070). Not measured
yet: the RTX, a low-memory machine, macOS, and first frame and idle CPU on
a quiet PC.

The two tables here are of an earlier build, which had the agents and
imports screens too. First, that app against the
read-only one it replaced, both drawn with Impeller (cloud Linux, Mesa software GL, release builds, median of 3 runs
each, one after the other, 2026-12-23):
| Measure | Before | After |
|---|---|---|
| First frame, 7 changes | 355 ms | 389 ms |
| First frame, 5,000 changes | 332 ms | 430 ms |
| 5,000 changes on screen, after the first frame | 274 ms | 280 ms |
| Idle memory, 7 / 5,000 changes | 292 / 300 MB | 299 / 302 MB |
| Idle CPU | 0 | 0 |
| CPU for 60 wheel steps, 5,000 changes | 4.28 s | 4.30 s |

### Where the memory goes
An empty Flutter window takes 272 MB in that setup, so the app itself is
about 20 MB of it. Impeller, Flutter's renderer since 3.47, is the part that
can be changed: with Skia the same screens look the same and take a quarter
less, so the Linux runner asks for Skia (`linux/runner/my_application.cc`).
Same machine and builds, median of 3 runs, 2026-12-23:
| Measure | Impeller | Skia |
|---|---|---|
| Idle memory, empty window (1 run) | 272 MB | 208 MB |
| Idle memory, 7 / 5,000 changes | 296 / 301 MB | 224 / 228 MB |
| First frame, 7 / 5,000 changes | 535 / 448 ms | 406 / 331 ms |
| CPU for 60 wheel steps, 5,000 changes | 4.39 s | 2.35 s |

The app with only its Changes and Branches screens, with Skia, three runs
each, same day: idle memory 224 MB with 7 changes and 233 MB with 5,000, first
frame 271 and 227 ms.

**This choice ends when Flutter takes the switch away**, which it plans to.
The app, 224 MB now, is then back at about 296 MB here, over the 280 MB
budget: an empty window alone takes 272 MB with Impeller.
Windows has the same switch (`set_impeller_switch` in `runner/main.cpp`). It
isn't used there: the PC run above met the budget without it, and what it
does on a real graphics card has not been measured.

First frame is about at its budget in this setup, and misses it on some runs.

### Typing in the editor
`app/tool/typing.dart` writes twelve letters in the middle of a made-up Rust
file, release build, cloud Linux, 2026-12-25. Before, Flutter's own text box
laid out the whole file at each key:
| File | A key, before | after | Memory, before | after |
|---|---|---|---|---|
| 2 KB | 5.8 ms | 4.7 ms | 224 MB | 212 MB |
| 60 KB | 21 ms | 4.0 ms | 253 MB | 211 MB |
| 200 KB | 70 ms | 4.8 ms | 322 MB | 212 MB |
| 1 MB | 329 ms | 11 ms | 637 MB | 217 MB |
| 4 MB | 1,448 ms | 22 ms | 1,749 MB | 222 MB |
| 200 KB in one line | not measured | 4.8 ms | not measured | 225 MB |
| 1 MB in one line | not measured | 19 ms | not measured | 215 MB |
| 4 MB in one line | not measured | 27 ms | not measured | 232 MB |

The whole app with a file of 3.3 MB open and written in: 261 MB.

### Screen readers on Linux
Flutter 3.50.3 asks itself over D-Bus where its view is on the screen, and
waits 25 seconds for its own answer. Every screen reader asks that, so the
app froze for one (seen with AT-SPI, at-spi2-core 2.52). The Linux runner
answers from the widget instead (`answer_where_the_view_is`). It names one of
Flutter's inner types: after an update of Flutter, ask a button for its place
again. No check in CI does that yet.

## How it works
- **Scene:** each frame the app builds a flat list of keyed items (fills,
  text). Like GPUI, the scene is rebuilt from app state, so UI code stays
  simple.
- **Damage:** the new scene is diffed with the last by key, content and
  paint order (items whose order changed against the rest are repainted).
  Only changed areas are repainted and presented (at most 8 rectangles,
  else one; over 60% of the window means a full frame). No change means no
  paint, no present and no GPU work.
- **Two backends, one picture.** CPU: a pixel canvas presented with
  damage rectangles (softbuffer). GPU: one instanced quad pipeline and a
  glyph atlas (wgpu). Both draw the same scene; screenshots differ by at
  most one colour step.
- **Choosing a backend** (`scui::policy`): start on the CPU. Move to the
  GPU only after 10 of 30 frames are slow (over 8 ms, 12 ms on battery),
  and only for a hardware GPU on a machine with at least 4 GB of RAM.
  RAM is read on Linux only so far; where it is unknown (Windows, macOS
  today) auto mode stays on the CPU. A software GPU is refused: it is slower than the CPU path. After 30 s with
  no GPU frame, drop the device and return to the CPU. `SCUI_BACKEND=cpu`
  or `gpu` overrides it.
- **When to draw** (`scui::sched`): only when something changed or an
  animation runs, only while the window is visible, at most once per
  refresh. Idle means no timer and no wakeups. Reduced motion jumps
  animations to their end.
- **Text:** fontdue rasterizes glyphs into an LRU cache with a 1 MiB
  budget; the GPU atlas is a fixed 1 MiB texture, cleared when full.

## What we took from GPUI and what we changed
GPUI 0.3.0 (Apache-2.0) was read, not copied; no GPUI or Zed code is in
this repo. Line references are to the crates.io sources.
- Kept: rebuild-the-scene model, instanced quads, glyph atlas, uniform
  lists that build only visible rows.
- GPUI has no CPU path: on Linux the window fails if wgpu fails
  (`gpui_platform_linux` `x11/window.rs:783`), and a software adapter is
  only noted (`gpui` `gpui.rs:343-353`). scui runs with no GPU at all.
- GPUI redraws the whole window every frame (`window.rs:4393`); scui
  repaints damage only.
- GPUI's X11 refresh timer runs while visible, even idle
  (`x11/client.rs:2060-2096`), and it presents for a second after fast
  input (`window.rs:1690-1717`); scui sleeps until input.
- GPUI keeps glyph atlas tiles forever (`window.rs:4219-4229`) and a
  frame arena that never shrinks (`arena.rs:146-195`); scui's glyph memory
  is capped.
- GPUI starts a worker per CPU plus timer, D-Bus and portal threads
  (`linux/dispatcher.rs:28-95`); scui's CPU path is one thread.

## Dependencies and licences
fontdue (MIT/Apache-2.0/Zlib), winit (Apache-2.0), softbuffer
(MIT/Apache-2.0), wgpu (MIT/Apache-2.0), pollster (Apache-2.0/MIT).
`ui/baseline/gpui-list` uses GPUI (Apache-2.0) for comparison only; it is
not part of the workspace and is never shipped.

## Measurements
2026-12-17, cloud Linux, 4 CPUs, 16 GB, no GPU; Xvfb with Mesa's software
Vulkan (lavapipe). 3 runs each, median; ranges in
`ui/bench/results/2026-12-17-cloud-lavapipe.json`.
| | GPUI | scui CPU | scui GPU (software) |
|---|---|---|---|
| First frame | 183 ms | 58 ms | 171 ms |
| Idle memory | 154 MB | 33 MB | 146 MB |
| Idle threads / wakeups per s | 32 / 66 | 1 / 0 | 22 / 0 |
| Idle CPU | 0.5% | 0% | 0% |
| Scrolling: CPU ms per frame, fps | 15.3, 21 | 1.8, 59 | 13.2, 57 |
| Selection moving: ms per frame | 14.1 | 0.46 | 13.1 |

Fair comparisons: GPUI against scui GPU (both on the software GPU), and
GPUI against scui CPU for a machine whose GPU is missing or weak.

## Not measured yet
- A real GPU, Windows and macOS. Needs a local run on the studio lead's PC
  ([where-work-runs](https://github.com/ROMAGroup/DevelopmentHandbook/blob/main/standards/where-work-runs.md)).
  On a real GPU, GPUI's numbers will be far better than above.
- Screen readers, input methods, complex scripts and font fallback: scui
  has none yet; GPUI has AccessKit and cosmic-text. Phase 2.

## Phase 2
Real screens to DESIGN.md (impeccable, Operate mode); layout; shaped text
with fallback; AccessKit; the OS reduced-motion, contrast and DPI settings;
GPU partial redraw; RAM and battery on Windows and macOS (auto mode stays
on the CPU there until then); local runs on Windows with a real GPU.
