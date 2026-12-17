//! Review of SourceControl PR #63 (reviewer session_01DUMY7oHcTpAJbGCNL7TF5E).
//! A partial repaint must match a full repaint of the same scene.

use scui::Rect;
use scui::damage::{Damage, diff};
use scui::raster::Canvas;
use scui::scene::Scene;
use scui::text::{DEFAULT_BUDGET_BYTES, GlyphCache, find_font};

fn glyphs() -> GlyphCache {
    let path = find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
    GlyphCache::open(&path, DEFAULT_BUDGET_BYTES).expect("font opens")
}

/// Two overlapping panels, each a border item and a body item, swap which
/// is on top (a popover brought to the front). Only the first item of each
/// block gets a new predecessor key, so the diff damages only the borders;
/// the bodies' overlap keeps the old panel on top.
#[test]
fn rv63_01_swapping_two_blocks_repaints_their_overlap() {
    let block_a = |s: &mut Scene| {
        s.fill(10, Rect::new(0, 0, 4, 4), 0xff00_00ff); // a's border, top left
        s.fill(11, Rect::new(20, 20, 60, 60), 0xffff_0000); // a's body
    };
    let block_b = |s: &mut Scene| {
        s.fill(20, Rect::new(96, 96, 4, 4), 0xff00_ff00); // b's border, bottom right
        s.fill(21, Rect::new(40, 40, 50, 50), 0xff00_ff00); // b's body
    };
    let mut prev = Scene::default();
    block_a(&mut prev);
    block_b(&mut prev);
    let mut next = Scene::default();
    block_b(&mut next);
    block_a(&mut next);

    let mut g = glyphs();
    let mut partial = Canvas::new(100, 100);
    partial.paint(&prev, &Damage::Full, &mut g);
    let d = diff(&prev, &next, partial.bounds());
    partial.paint(&next, &d, &mut g);
    let mut full = Canvas::new(100, 100);
    full.paint(&next, &Damage::Full, &mut g);
    // (50, 50) is inside both bodies: a is on top now, so it must be red.
    assert_eq!(full.pixels[50 * 100 + 50], 0xff_0000);
    assert_eq!(
        partial.pixels[50 * 100 + 50],
        0xff_0000,
        "stale pixel after a paint-order swap, damage was {d:?}"
    );
}

fn repaint_matches(prev: &Scene, next: &Scene, w: i32, h: i32) -> (bool, Damage) {
    let mut g = glyphs();
    let mut partial = Canvas::new(w, h);
    partial.paint(prev, &Damage::Full, &mut g);
    let d = diff(prev, next, partial.bounds());
    partial.paint(next, &d, &mut g);
    let mut full = Canvas::new(w, h);
    full.paint(next, &Damage::Full, &mut g);
    (partial.pixels == full.pixels, d)
}

/// Test gap: an item that moves must clear its old place. No existing test
/// fails when `diff` damages only the new bounds.
#[test]
fn rv63_02_moved_item_leaves_no_ghost() {
    let scene = |x| {
        let mut s = Scene::default();
        s.fill(0, Rect::new(0, 0, 200, 200), 0xff10_1010);
        s.fill(1, Rect::new(x, 10, 10, 10), 0xffff_ffff);
        s
    };
    let (same, d) = repaint_matches(&scene(10), &scene(150), 200, 200);
    assert!(same, "ghost left at the old place, damage was {d:?}");
}

/// Test gap: translucent fills under partial repaint. No existing test
/// fails when every fill is drawn opaque.
#[test]
fn rv63_03_translucent_fill_repaints_like_a_full_frame() {
    let scene = |c| {
        let mut s = Scene::default();
        s.fill(0, Rect::new(0, 0, 100, 100), 0xff20_4060);
        s.fill(1, Rect::new(10, 10, 50, 50), c);
        s
    };
    let mut g = glyphs();
    let mut full = Canvas::new(100, 100);
    full.paint(&scene(0x80ff_ffff), &Damage::Full, &mut g);
    // Half white over the blue-grey background, not white.
    assert_eq!(full.pixels[20 * 100 + 20], 0x90_a0b0);
    let (same, d) = repaint_matches(&scene(0x80ff_ffff), &scene(0x80ff_0000), 100, 100);
    assert!(same, "damage was {d:?}");
}

/// Test gap: the list header must paint over rows scrolled under it. No
/// existing test fails when the header is left before the rows.
#[test]
fn rv63_04_header_covers_rows_scrolled_under_it() {
    let mut m = scui::list::ListModel::new(1000);
    m.scroll = 7;
    m.selected = Some(0);
    let s = m.build(400, 300);
    let mut g = glyphs();
    let mut c = Canvas::new(400, 300);
    c.paint(&s, &Damage::Full, &mut g);
    // Row 0 (selected) starts at y = 36 - 7 = 29, under the header; at the
    // far right of y = 30 nothing but the header should show.
    assert_eq!(c.pixels[30 * 400 + 399], 0x2b_2d31);
}
