//! A partial repaint must match a full repaint of the same scene, for any
//! change: content, place, paint order, items added or removed. Random
//! scenes with a fixed seed, so a failure always reproduces.

use scui::Rect;
use scui::damage::{Damage, diff};
use scui::raster::Canvas;
use scui::scene::Scene;
use scui::text::{DEFAULT_BUDGET_BYTES, GlyphCache, find_font};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // xorshift64*: enough spread for test scenes.
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[derive(Clone)]
struct Item {
    key: u64,
    bounds: Rect,
    color: u32,
}

fn random_item(r: &mut Rng, key: u64) -> Item {
    let x = r.below(56) as i32;
    let y = r.below(56) as i32;
    let w = 4 + r.below(40) as i32;
    let h = 4 + r.below(40) as i32;
    // Half the fills are translucent, so what lies underneath matters.
    let alpha = if r.below(2) == 0 {
        0xff
    } else {
        0x40 + r.below(0x80) as u32
    };
    let color = (alpha << 24) | (r.next() as u32 & 0x00ff_ffff);
    Item {
        key,
        bounds: Rect::new(x, y, w, h),
        color,
    }
}

fn scene(items: &[Item]) -> Scene {
    let mut s = Scene::default();
    for it in items {
        s.fill(it.key, it.bounds, it.color);
    }
    s
}

#[test]
fn any_change_repaints_like_a_full_frame() {
    let font = find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
    let mut g = GlyphCache::open(&font, DEFAULT_BUDGET_BYTES).expect("font opens");
    let mut r = Rng(0x5eed_5c01);
    let mut next_key = 0u64;
    let mut items: Vec<Item> = (0..12)
        .map(|_| {
            next_key += 1;
            random_item(&mut r, next_key)
        })
        .collect();
    let mut canvas = Canvas::new(100, 100);
    canvas.paint(&scene(&items), &Damage::Full, &mut g);
    for step in 0..400 {
        let prev = scene(&items);
        for _ in 0..1 + r.below(3) {
            let n = items.len() as u64;
            match r.below(7) {
                // Move one item to another place in the paint order.
                0 | 1 if n > 1 => {
                    let it = items.remove(r.below(n) as usize);
                    let at = r.below(n) as usize;
                    items.insert(at, it);
                }
                // Move a run of items as one block (a panel of several
                // items brought to the front or sent back).
                5 if n > 3 => {
                    let len = 2 + r.below(n / 2) as usize;
                    let start = r.below(n - len as u64 + 1) as usize;
                    let block: Vec<Item> = items.drain(start..start + len).collect();
                    let at = r.below(items.len() as u64 + 1) as usize;
                    items.splice(at..at, block);
                }
                // Move or recolour one item.
                2 if n > 0 => {
                    let i = r.below(n) as usize;
                    let key = items[i].key;
                    items[i] = random_item(&mut r, key);
                }
                // Remove one item.
                3 if n > 2 => {
                    items.remove(r.below(n) as usize);
                }
                // Add one, anywhere in the order.
                // Now and then the new item repeats a key already in the
                // scene: keys should be unique, but a mistake must not
                // leave old pixels behind.
                _ => {
                    next_key += 1;
                    let key = if n > 0 && r.below(4) == 0 {
                        items[r.below(n) as usize].key
                    } else {
                        next_key
                    };
                    let it = random_item(&mut r, key);
                    let at = r.below(n + 1) as usize;
                    items.insert(at, it);
                }
            }
        }
        let next = scene(&items);
        let d = diff(&prev, &next, canvas.bounds());
        canvas.paint(&next, &d, &mut g);
        let mut full = Canvas::new(100, 100);
        full.paint(&next, &Damage::Full, &mut g);
        assert!(
            canvas.pixels == full.pixels,
            "step {step}: partial repaint differs, damage {d:?}"
        );
    }
}
