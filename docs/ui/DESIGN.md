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
### Badges (app)
Longer than 200px, or a third of a narrow window, is cut with an ellipsis, so
the path beside it stays. What it said is then whole in the text below it.
A run is red when it went wrong, amber when it left files out, green when it
is done, blue while it works, each with its word.
### Rail (app)
Which repository, which branch, the tabs, Refresh: the same on every screen.
In a narrow window the program's own name goes first.
Tabs stand beside the branch, or under it when there is no room. The one
showing is white, bold and underlined.
### Lists and what is open (app)
Lists at the left, what is chosen beside them. Under 900 px it covers them,
with Back in the top right corner where Close was. Each box scrolls inside
itself, so its title and its buttons stay. The row that is open is tinted and
bold.
### Buttons (app)
A word that says what happens, never an icon. One ink-filled button per box:
the thing to do there. Edges of buttons and text boxes have 3:1 contrast
(`edge`), which `line` has not. What cannot be done now is grey, not gone.
What would lose edits asks once more, right there. The harmless answer stands
where the question was pressed, so that a second click or a held key loses
nothing.
### Choices (app)
One of a few: a row of boxes. The chosen one has a tick, bold words and the
focus colour on its edge.
### Reading (app)
What is only to be read and is taller than its box is a stop for the keyboard,
with a focus ring around the box: arrows, Page Up and Down, Home and End
scroll it. A task can be pages long, so it stands in the part that scrolls,
under a title that says how the run ended.
### Someone else's words (app)
What an agent says has a line at its left, so that nobody takes it for the
app's own words.
### Bars (app)
Under the rail, one line each: what went wrong (red), what was just done
(green), what waits for you (amber). In words, never by colour alone.
### Changed lines (app)
Numbered on both sides, a bold `+` or `-` besides the tint, the part that
differs on a stronger tint. Characters nobody can see are named.
### Paths (app)
Too long: cut in the middle. The end is what tells two files apart.
### Tables
Columns: path, visibility badge, status word, reason
plus findings ("github-token at line 3, column 9").
### Empty states
Say what to do: "No files match this filter." / "No files found under this path."

### Words (app)
Say what a person sees happen: "Merges into main without a clash", "clashes",
"you are here". An error says what to do next.

## Do and don't
- Do open filtered to "Needs attention" when anything needs attention.
- Don't add charts, hero numbers, cards, gradients or glass.
- Don't load anything from the network. CSP stays `default-src 'none'`.
