//! Second review of SourceControl PR #63 at f0b567b (reviewer
//! session_01DUMY7qkpNxDkr4E3ae87ks). A partial repaint must match a full
//! repaint of the same scene.

use scui::Rect;
use scui::damage::{Damage, diff};
use scui::raster::Canvas;
use scui::scene::Scene;
use scui::text::{DEFAULT_BUDGET_BYTES, GlyphCache, find_font};

fn glyphs() -> GlyphCache {
    let path = find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
    GlyphCache::open(&path, DEFAULT_BUDGET_BYTES).expect("font opens")
}

/// Paints `prev` in full, then `next` with only the damage, and checks it
/// against `next` painted in full.
fn partial_matches_full(prev: &Scene, next: &Scene, g: &mut GlyphCache) -> Result<(), String> {
    let mut c = Canvas::new(100, 40);
    c.paint(prev, &Damage::Full, g);
    let d = diff(prev, next, c.bounds());
    c.paint(next, &d, g);
    let mut full = Canvas::new(100, 40);
    full.paint(next, &Damage::Full, g);
    let bad = c
        .pixels
        .iter()
        .zip(&full.pixels)
        .filter(|(a, b)| a != b)
        .count();
    if bad == 0 {
        Ok(())
    } else {
        Err(format!("{bad} pixels differ, damage {d:?}"))
    }
}

/// A combining mark (U+0303 after "j", as in decomposed text: macOS file
/// names are stored decomposed) has no advance and draws to the left of
/// the pen. `Canvas::text` stops at the first glyph whose pen is past the
/// clip's right edge, so a damage rect that ends inside the base letter
/// drops the part of the mark that lies inside it.
#[test]
fn rv63_05_combining_mark_at_a_damage_edge_is_drawn() {
    let mut g = glyphs();
    let mut fails = Vec::new();
    for w in 1..30 {
        let scene = |color: u32| {
            let mut s = Scene::default();
            s.fill(0, Rect::new(0, 0, 100, 40), 0xff10_1010);
            // An item under the text changes colour; its box ends at x = w,
            // inside the text, so the damage rect ends there too.
            s.fill(1, Rect::new(0, 0, w, 40), color);
            s.text(
                2,
                Rect::new(2, 0, 96, 40),
                "j\u{303}j\u{303}j\u{303}",
                28,
                0xffff_ffff,
            );
            s
        };
        if let Err(e) = partial_matches_full(&scene(0xff20_2020), &scene(0xff30_3030), &mut g) {
            fails.push(format!("w={w}: {e}"));
        }
    }
    assert!(fails.is_empty(), "{fails:?}");
}

/// Two items share a key. Nothing in `Scene` stops it, and the diff keeps
/// only the last one's old place, so when one of them goes its pixels stay
/// on screen.
#[test]
fn rv63_06_duplicate_keys_leave_no_ghost() {
    let mut g = glyphs();
    let mut prev = Scene::default();
    prev.fill(0, Rect::new(0, 0, 100, 40), 0xff00_0000);
    prev.fill(7, Rect::new(0, 0, 10, 10), 0xffff_0000);
    prev.fill(7, Rect::new(50, 20, 10, 10), 0xffff_0000);
    let mut next = Scene::default();
    next.fill(0, Rect::new(0, 0, 100, 40), 0xff00_0000);
    next.fill(7, Rect::new(50, 20, 10, 10), 0xffff_0000);
    partial_matches_full(&prev, &next, &mut g).unwrap();
}
