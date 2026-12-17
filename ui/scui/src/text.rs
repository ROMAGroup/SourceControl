//! Text: one font file, opened when the first glyph is needed, and a glyph
//! cache with a byte budget.
//!
//! Compared with GPUI: on Linux GPUI starts its text system with the
//! platform (gpui_platform_linux-0.3.0 `src/linux/platform.rs:128`), and an
//! SVG with text loads every system font into a database
//! (gpui-0.3.0 `src/svg_renderer.rs:140-162`). Its glyph atlas tiles are
//! never evicted, only dropped on a scale change (`src/window.rs:4219-4229`).
//! scui reads one known font file and evicts the least recently used glyphs
//! once the cache passes its budget, so memory stays flat however much
//! text scrolls past.
//!
//! Not built yet: shaping (ligatures, right-to-left, combining marks),
//! fallback fonts for missing characters, subpixel positioning. Phase 2.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// Default cache budget: about 4,000 glyphs at 16 px. Enough for a screen
/// of mixed text several times over.
pub const DEFAULT_BUDGET_BYTES: usize = 1 << 20;

/// Fonts tried in order when `SCUI_FONT` is not set. One file is read; the
/// system font list is never scanned.
pub const CANDIDATES: &[&str] = &[
    // Linux
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    // Windows
    "C:\\Windows\\Fonts\\segoeui.ttf",
    // macOS
    "/System/Library/Fonts/Geneva.ttf",
    "/Library/Fonts/Arial Unicode.ttf",
];

/// The font file to use: `SCUI_FONT` if set, else the first candidate that
/// exists.
pub fn find_font() -> Option<PathBuf> {
    if let Some(p) = std::env::var_os("SCUI_FONT") {
        return Some(PathBuf::from(p));
    }
    CANDIDATES.iter().map(PathBuf::from).find(|p| p.is_file())
}

pub struct Glyph {
    pub width: usize,
    pub height: usize,
    /// Offset from the pen position to the bitmap's left edge.
    pub left: i32,
    /// Offset from the baseline up to the bitmap's bottom edge.
    pub bottom: i32,
    pub advance: f32,
    /// One coverage byte per pixel, rows top to bottom.
    pub coverage: Vec<u8>,
    last_used: u64,
}

pub struct GlyphCache {
    font: fontdue::Font,
    glyphs: HashMap<(char, u16), Glyph>,
    bytes: usize,
    budget: usize,
    tick: u64,
    /// Glyphs dropped to stay under budget since the cache was made.
    pub evicted: u64,
}

#[derive(Debug)]
pub struct FontError(pub String);

impl std::fmt::Display for FontError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FontError {}

impl GlyphCache {
    pub fn open(path: &Path, budget: usize) -> Result<Self, FontError> {
        let bytes =
            std::fs::read(path).map_err(|e| FontError(format!("{}: {e}", path.display())))?;
        Self::from_bytes(&bytes, budget)
    }

    pub fn from_bytes(bytes: &[u8], budget: usize) -> Result<Self, FontError> {
        let font = fontdue::Font::from_bytes(bytes, fontdue::FontSettings::default())
            .map_err(|e| FontError(e.to_string()))?;
        Ok(Self {
            font,
            glyphs: HashMap::new(),
            bytes: 0,
            budget,
            tick: 0,
            evicted: 0,
        })
    }

    /// Bytes held by cached coverage bitmaps.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn len(&self) -> usize {
        self.glyphs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.glyphs.is_empty()
    }

    /// Distance from the top of a line to its baseline, in pixels.
    pub fn ascent(&self, px: u16) -> i32 {
        self.font
            .horizontal_line_metrics(f32::from(px))
            .map_or(i32::from(px), |m| m.ascent.ceil() as i32)
    }

    /// Width of `text` laid out on one line, in pixels.
    pub fn width(&mut self, text: &str, px: u16) -> f32 {
        text.chars().map(|c| self.glyph(c, px).advance).sum()
    }

    /// The glyph for `c` at `px`, rasterized on first use.
    pub fn glyph(&mut self, c: char, px: u16) -> &Glyph {
        self.tick += 1;
        let tick = self.tick;
        if !self.glyphs.contains_key(&(c, px)) {
            let (m, coverage) = self.font.rasterize(c, f32::from(px));
            self.bytes += coverage.len();
            self.glyphs.insert(
                (c, px),
                Glyph {
                    width: m.width,
                    height: m.height,
                    left: m.xmin,
                    bottom: m.ymin,
                    advance: m.advance_width,
                    coverage,
                    last_used: tick,
                },
            );
            if self.bytes > self.budget {
                self.evict(c, px);
            }
        }
        let g = self.glyphs.get_mut(&(c, px)).expect("inserted above");
        g.last_used = tick;
        g
    }

    /// Drops the least recently used half of the cache, never `keep`.
    fn evict(&mut self, keep_c: char, keep_px: u16) {
        let mut ages: Vec<u64> = self.glyphs.values().map(|g| g.last_used).collect();
        ages.sort_unstable();
        let cutoff = ages[ages.len() / 2];
        let before = self.glyphs.len();
        self.glyphs
            .retain(|k, g| g.last_used > cutoff || *k == (keep_c, keep_px));
        self.evicted += (before - self.glyphs.len()) as u64;
        self.bytes = self.glyphs.values().map(|g| g.coverage.len()).sum();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests need a real font. CI installs DejaVu (the `ui` job in `ci.yml`); a machine
    /// without one fails here with a clear message instead of skipping.
    pub(crate) fn cache(budget: usize) -> GlyphCache {
        let path = find_font().expect("no font found: set SCUI_FONT or install DejaVu Sans");
        GlyphCache::open(&path, budget).expect("font opens")
    }

    #[test]
    fn glyphs_render_and_measure() {
        let mut c = cache(DEFAULT_BUDGET_BYTES);
        let g = c.glyph('W', 16);
        assert!(g.width > 0 && g.height > 0 && g.advance > 0.0);
        assert!(g.coverage.iter().any(|&a| a > 200), "a W has solid pixels");
        assert!(c.width("WWW", 16) > c.width("iii", 16));
        assert!(c.ascent(16) > 8 && c.ascent(16) <= 20);
    }

    #[test]
    fn cache_stays_under_budget() {
        let budget = 16 * 1024;
        let mut c = cache(budget);
        for px in 10..40u16 {
            for ch in 'A'..='z' {
                c.glyph(ch, px);
            }
        }
        assert!(
            c.bytes() <= budget + 40 * 40,
            "bytes {} over budget {budget}",
            c.bytes()
        );
        assert!(c.evicted > 0);
        // A glyph just asked for is always there.
        let w = c.glyph('Q', 39).width;
        assert!(w > 0);
    }
}
