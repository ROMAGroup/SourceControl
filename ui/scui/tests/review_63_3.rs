//! Post-merge review of SourceControl PR #63 (reviewer
//! session_01DUMY7rZSYz8V9fQtWQH8sB): rectangles far apart must not
//! overflow. `Rect::right` saturates so far-out items are allowed, but
//! `intersect` subtracted the two edges in i32: in a debug build that
//! panics, in a release build it wraps to a bogus non-empty overlap that
//! `Canvas::fill` then indexes past the end of the pixel buffer.

use scui::Rect;
use scui::damage::{Damage, diff};
use scui::raster::Canvas;
use scui::scene::Scene;
use scui::text::{DEFAULT_BUDGET_BYTES, GlyphCache, find_font};

fn glyphs() -> GlyphCache {
    let path = find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
    GlyphCache::open(&path, DEFAULT_BUDGET_BYTES).expect("font opens")
}

/// An item scrolled far off to the left of the window.
const FAR_LEFT: Rect = Rect::new(i32::MIN, 0, 1, 10);

#[test]
fn rv63_07_far_apart_rects_do_not_overlap() {
    assert_eq!(FAR_LEFT.intersect(&Rect::new(5, 0, 10, 10)), None);
    assert_eq!(Rect::new(i32::MAX - 1, 0, 1, 1).intersect(&FAR_LEFT), None);
    // The union of far-apart rects can't be held in i32: it saturates like
    // `right()` does instead of overflowing.
    let u = FAR_LEFT.union(&Rect::new(i32::MAX - 1, 0, 1, 1));
    assert_eq!((u.x, u.w), (i32::MIN, i32::MAX));
}

#[test]
fn rv63_08_far_off_item_is_not_painted_and_does_not_panic() {
    let mut g = glyphs();
    let mut c = Canvas::new(100, 100);
    let mut s = Scene::default();
    s.fill(1, FAR_LEFT, 0xffff_ffff);
    c.paint(&s, &Damage::Rects(vec![Rect::new(5, 0, 10, 10)]), &mut g);
    assert!(
        c.pixels.iter().all(|&p| p == 0),
        "a far-off item drew on screen"
    );
}

#[test]
fn rv63_09_diff_with_a_far_off_item() {
    let prev = Scene::default();
    let mut next = Scene::default();
    next.fill(1, FAR_LEFT, 0xffff_ffff);
    next.fill(2, Rect::new(10, 10, 5, 5), 0xffff_ffff);
    assert_eq!(
        diff(&prev, &next, Rect::new(5, 0, 100, 100)),
        Damage::Rects(vec![Rect::new(10, 10, 5, 5)])
    );
}
