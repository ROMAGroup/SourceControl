# Design

Visual rules for SourceControl's human interfaces (today: the HTML report).
Written to impeccable's DESIGN.md section order. Mode: Operate (see
impeccable's `reference/operate.md`): the tool disappears into the task.

## Overview
A calm working screen. One ink-blue header rail carries the title and the
**signature move: the visibility strip**, a single bar split into public,
private and not-stored shares, so you see at a glance how much of the repo is
exposed. Everything else is a standard filterable table.

## Colors
Tokens are CSS custom properties in `report.rs`, with light and dark sets.
### Primary
- Rail `#1d2a3a` (dark `#0b1016`) for the header only.
### Neutral
- Ground `#f6f5f1` / `#11161d`, panel `#ffffff` / `#18202a`, line `#dcd9d0` / `#2a3542`.
### Named Rules
- **Class colours** mean visibility: public blue, private violet, not-stored grey.
- **State colours** mean status: review amber, blocked red, ok green. Rows
  needing attention get a tinted background plus a text label. Never colour alone.
- **Code colours** (editor only) say what a part is: words of the language
  violet, texts green, numbers brown, remarks grey. They are a help; nothing
  depends on them.
- In a diff, lines that came and went are tinted and keep their + and -.
- Accent only on state, selection and focus. No decorative colour.

## Typography
System UI sans for everything; monospace only for paths (data). Fixed rem
scale, ratio about 1.15: 1.25rem title, 0.875rem table, 0.75rem badges.
Tabular numerals everywhere.

## Layout
Max width 1200px, 24px gutters (16px under 640px). Totals, filters, table.
The visibility column hides under 640px (the reason matters more on a phone); the table scrolls horizontally inside its
panel, never the page.

## Elevation & Depth
Flat. Borders, not shadows.

## Shapes
6px controls, 8px panels, pill badges.

## Components
### Buttons
Filter buttons are a toggle group with `aria-pressed`; pressed is ink-filled.
Hover changes the border in 150ms. Visible focus ring on every control.
### Tabs (app)
In the rail, under the title. The one showing is white, bold and underlined.
### Buttons and boxes (app)
One ink-filled button for the main act of a panel, the rest bordered. A
choice of a few values is a row of buttons with a check mark on the one that
holds. A text box has its name above it, or inside while it is empty where
the panel has only one. A secret is typed unseen and never shown again.
Deleting takes a second press on the same button, never a dialog.
### Editor (app)
Numbered lines that do not wrap, 13px monospace on 20px lines. Tab writes;
Shift+Tab leaves, so the keyboard is never stuck. "(not saved)" in words.
### Tables
Columns: path, visibility badge, status word, reason
plus findings ("github-token at line 3, column 9").
### Empty states
Say what to do: "No files match this filter." / "No files found under this path."

## Do and don't
- Do open filtered to "Needs attention" when anything needs attention.
- Don't add charts, hero numbers, cards, gradients or glass.
- Don't load anything from the network. CSP stays `default-src 'none'`.
