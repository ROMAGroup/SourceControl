//! Review of SourceControl PR #69 (reviewer
//! session_01DUMY7rToTrREqKtBAikbkV). The PR fixes both the horizontal
//! and the vertical edge sums in `Rect::intersect` and `Rect::union`, but
//! its tests only use a rectangle far to the left: putting the vertical
//! half back to i32 left every test green. These cover it.

use scui::Rect;
use scui::damage::{Damage, diff};
use scui::raster::Canvas;
use scui::scene::Scene;
use scui::text::{DEFAULT_BUDGET_BYTES, GlyphCache, find_font};

fn glyphs() -> GlyphCache {
    let path = find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
    GlyphCache::open(&path, DEFAULT_BUDGET_BYTES).expect("font opens")
}

/// An item scrolled far off above the window.
const FAR_UP: Rect = Rect::new(0, i32::MIN, 10, 1);

#[test]
fn rv69_01_far_apart_vertically_do_not_overlap() {
    assert_eq!(FAR_UP.intersect(&Rect::new(0, 5, 10, 10)), None);
    assert_eq!(Rect::new(0, i32::MAX - 1, 1, 1).intersect(&FAR_UP), None);
    // Side by side but far apart vertically: x overlaps, y must not.
    assert_eq!(
        Rect::new(0, 0, 10, 10).intersect(&Rect::new(0, 20, 10, 10)),
        None
    );
    let u = FAR_UP.union(&Rect::new(0, i32::MAX - 1, 1, 1));
    assert_eq!((u.y, u.h), (i32::MIN, i32::MAX));
}

#[test]
fn rv69_02_far_up_item_is_not_painted_and_diff_ignores_it() {
    let mut g = glyphs();
    let mut c = Canvas::new(100, 100);
    let mut s = Scene::default();
    s.fill(1, FAR_UP, 0xffff_ffff);
    c.paint(&s, &Damage::Rects(vec![Rect::new(0, 5, 10, 10)]), &mut g);
    assert!(
        c.pixels.iter().all(|&p| p == 0),
        "a far-off item drew on screen"
    );
    s.fill(2, Rect::new(10, 10, 5, 5), 0xffff_ffff);
    assert_eq!(
        diff(&Scene::default(), &s, Rect::new(0, 5, 100, 100)),
        Damage::Rects(vec![Rect::new(10, 10, 5, 5)])
    );
}

/// Not part of #69's fix (a separate, older overflow of the same kind):
/// a text item that starts within 128 of `i32::MIN` and is wide enough to
/// reach the window. `raster.rs` turns its pen into `i32::MIN` and then
/// subtracts the text size from it, which panics in a debug build.
#[test]
#[ignore = "fails until raster.rs text pen math saturates; see PR #69 review"]
fn rv69_03_text_reaching_in_from_far_left() {
    let mut g = glyphs();
    let mut c = Canvas::new(100, 100);
    let mut s = Scene::default();
    s.text(
        1,
        Rect::new(i32::MIN + 50, 0, i32::MAX, 20),
        "jx",
        16,
        0xffff_ffff,
    );
    c.paint(&s, &Damage::Full, &mut g);
}
