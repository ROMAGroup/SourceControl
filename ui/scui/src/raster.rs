//! The CPU renderer: paints a scene into a pixel buffer, only inside the
//! damaged rectangles. GPUI has no CPU renderer at all: on Linux a window
//! fails to open when wgpu does (gpui_platform_linux-0.3.0
//! `src/linux/x11/window.rs:783`).

use crate::damage::Damage;
use crate::geom::Rect;
use crate::scene::{Color, Prim, Scene};
use crate::text::GlyphCache;

/// Pixels as `0x00RRGGBB`, rows top to bottom, the layout softbuffer and
/// most window systems take directly.
pub struct Canvas {
    pub width: i32,
    pub height: i32,
    pub pixels: Vec<u32>,
}

impl Canvas {
    pub fn new(width: i32, height: i32) -> Self {
        let n = (width.max(0) as usize) * (height.max(0) as usize);
        Self {
            width,
            height,
            pixels: vec![0; n],
        }
    }

    pub fn bounds(&self) -> Rect {
        Rect::new(0, 0, self.width, self.height)
    }

    /// Paints what `damage` says changed. Returns the rectangles painted,
    /// which are the ones to present.
    pub fn paint(&mut self, scene: &Scene, damage: &Damage, glyphs: &mut GlyphCache) -> Vec<Rect> {
        let clips = match damage {
            Damage::None => return Vec::new(),
            Damage::Full => vec![self.bounds()],
            Damage::Rects(r) => r.clone(),
        };
        for clip in &clips {
            self.paint_clip(scene, *clip, glyphs);
        }
        clips
    }

    fn paint_clip(&mut self, scene: &Scene, clip: Rect, glyphs: &mut GlyphCache) {
        let Some(clip) = clip.intersect(&self.bounds()) else {
            return;
        };
        // Start from black, as a full frame and the GPU path do: a
        // translucent item must not blend over what was there last frame.
        self.fill(clip, 0xff00_0000);
        for it in &scene.items {
            let Some(area) = it.bounds.intersect(&clip) else {
                continue;
            };
            match &it.prim {
                Prim::Fill { color } => self.fill(area, *color),
                Prim::Text { text, px, color } => {
                    self.text(it.bounds, area, text, *px, *color, glyphs)
                }
            }
        }
    }

    fn fill(&mut self, r: Rect, color: Color) {
        let a = color >> 24;
        for y in r.y..r.bottom() {
            let row = (y * self.width) as usize;
            let line = &mut self.pixels[row + r.x as usize..row + r.right() as usize];
            if a == 255 {
                line.fill(color & 0x00ff_ffff);
            } else {
                for p in line {
                    *p = blend(*p, color, a);
                }
            }
        }
    }

    /// Draws one line of text whose box is `bounds`, only inside `clip`.
    fn text(
        &mut self,
        bounds: Rect,
        clip: Rect,
        text: &str,
        px: u16,
        color: Color,
        glyphs: &mut GlyphCache,
    ) {
        let base_y = bounds.y + glyphs.ascent(px);
        let mut pen = bounds.x as f32;
        let alpha = color >> 24;
        for ch in text.chars() {
            // A glyph can reach left of its pen by up to about its size
            // (a combining mark has no advance and a negative bearing), so
            // stop only once no later glyph can reach back into the clip.
            if pen as i32 - i32::from(px) >= clip.right() {
                break;
            }
            let g = glyphs.glyph(ch, px);
            let gx = pen.round() as i32 + g.left;
            let gy = base_y - g.bottom - g.height as i32;
            pen += g.advance;
            let grect = Rect::new(gx, gy, g.width as i32, g.height as i32);
            let Some(r) = grect.intersect(&clip) else {
                continue;
            };
            for y in r.y..r.bottom() {
                let src = (y - gy) as usize * g.width;
                let dst = (y * self.width) as usize;
                for x in r.x..r.right() {
                    let cov = u32::from(g.coverage[src + (x - gx) as usize]);
                    if cov != 0 {
                        let p = &mut self.pixels[dst + x as usize];
                        *p = blend(*p, color, cov * alpha / 255);
                    }
                }
            }
        }
    }
}

/// `dst` over by `src` at `a`/255, per channel, alpha ignored on output.
fn blend(dst: u32, src: u32, a: u32) -> u32 {
    let mix = |shift: u32| {
        let d = (dst >> shift) & 0xff;
        let s = (src >> shift) & 0xff;
        ((s * a + d * (255 - a) + 127) / 255) << shift
    };
    mix(16) | mix(8) | mix(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::damage::diff;
    use crate::text::DEFAULT_BUDGET_BYTES;

    fn glyphs() -> GlyphCache {
        let path =
            crate::text::find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
        GlyphCache::open(&path, DEFAULT_BUDGET_BYTES).expect("font opens")
    }

    #[test]
    fn blend_ends() {
        assert_eq!(blend(0x000000, 0xffffffff, 255), 0xffffff);
        assert_eq!(blend(0x123456, 0xffffffff, 0), 0x123456);
        assert_eq!(blend(0x000000, 0xffffffff, 128), 0x808080);
    }

    #[test]
    fn damage_paints_only_inside_its_rects() {
        let mut g = glyphs();
        let mut c = Canvas::new(100, 100);
        let mut a = Scene::default();
        a.fill(1, Rect::new(0, 0, 100, 100), 0xff00_0000);
        a.fill(2, Rect::new(10, 10, 10, 10), 0xff11_1111);
        c.paint(&a, &Damage::Full, &mut g);
        let mut b = a.clone();
        b.items[1].prim = Prim::Fill { color: 0xffff_0000 };
        // Mark a pixel outside the damage: a partial paint must leave it.
        c.pixels[99 * 100 + 99] = 0x00_abcdef;
        let painted = c.paint(&b, &diff(&a, &b, c.bounds()), &mut g);
        assert_eq!(painted, vec![Rect::new(10, 10, 10, 10)]);
        assert_eq!(c.pixels[15 * 100 + 15], 0xff_0000);
        assert_eq!(
            c.pixels[99 * 100 + 99],
            0xab_cdef,
            "pixel outside damage was repainted"
        );
    }

    #[test]
    fn partial_repaint_matches_full_repaint() {
        let mut g = glyphs();
        let model = |sel| {
            let mut m = crate::list::ListModel::new(1000);
            m.selected = Some(sel);
            m.build(400, 300)
        };
        let a = model(2);
        let b = model(5);
        let mut partial = Canvas::new(400, 300);
        partial.paint(&a, &Damage::Full, &mut g);
        let d = diff(&a, &b, partial.bounds());
        assert!(
            matches!(d, Damage::Rects(_)),
            "selection move should be partial, got {d:?}"
        );
        partial.paint(&b, &d, &mut g);
        let mut full = Canvas::new(400, 300);
        full.paint(&b, &Damage::Full, &mut g);
        assert!(
            partial.pixels == full.pixels,
            "partial repaint left stale pixels"
        );
    }

    #[test]
    fn text_is_clipped_to_its_box() {
        let mut g = glyphs();
        let mut c = Canvas::new(200, 40);
        let mut s = Scene::default();
        s.text(1, Rect::new(0, 0, 30, 20), "WWWWWWWWWW", 16, 0xffff_ffff);
        c.paint(&s, &Damage::Full, &mut g);
        let lit = |x0: i32, x1: i32| {
            (0..40).any(|y| (x0..x1).any(|x| c.pixels[(y * 200 + x) as usize] != 0))
        };
        assert!(lit(0, 30));
        assert!(!lit(30, 200), "text drew outside its box");
    }
}
