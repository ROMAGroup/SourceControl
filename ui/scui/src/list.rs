//! The benchmark view: a history list with a header, the same workload as
//! the GPUI baseline app (docs/ui/engine.md, "Measuring"). Only the rows
//! on screen are put in the scene, like GPUI's `uniform_list`.

use crate::geom::Rect;
use crate::scene::Scene;

pub const HEADER_H: i32 = 36;
pub const ROW_H: i32 = 22;
pub const TEXT_PX: u16 = 16;

const BG: u32 = 0xff1e_1f22;
const HEADER_BG: u32 = 0xff2b_2d31;
const SELECT_BG: u32 = 0xff35_373c;
const INK: u32 = 0xffdc_dde0;
const HASH: u32 = 0xff8a_b4f8;

/// Rows moved per line the wheel reports. One notch is one line on
/// Windows and X11, and three rows is what those desktops scroll by
/// default.
pub const ROWS_PER_LINE: i64 = 3;

/// One mouse wheel or trackpad movement, as the window system reports it.
/// Positive moves the content down, so the view moves up the list.
#[derive(Clone, Copy, Debug)]
pub enum Wheel {
    /// Notched wheels (Windows, X11 and most mice): lines.
    Lines(f32),
    /// Trackpads and smooth wheels (macOS, Wayland): pixels.
    Pixels(f64),
}

pub struct ListModel {
    pub rows: usize,
    /// Pixels scrolled from the top of the list.
    pub scroll: i64,
    pub selected: Option<usize>,
    /// Fraction of a pixel left from trackpad movement, so many small
    /// movements add up instead of rounding to nothing.
    wheel_rest: f64,
}

impl ListModel {
    pub fn new(rows: usize) -> Self {
        Self {
            rows,
            scroll: 0,
            selected: None,
            wheel_rest: 0.0,
        }
    }

    /// The furthest the list scrolls in a window `height` pixels tall: the
    /// last row ends at the bottom of the window.
    pub fn max_scroll(&self, height: i32) -> i64 {
        let content = self.rows as i64 * i64::from(ROW_H);
        (content - i64::from((height - HEADER_H).max(0))).max(0)
    }

    /// Scrolls by one wheel movement, in pixels, kept inside the list.
    /// Returns whether the view moved.
    pub fn wheel(&mut self, w: Wheel, height: i32) -> bool {
        let px = match w {
            Wheel::Lines(y) => -f64::from(y) * (ROWS_PER_LINE * i64::from(ROW_H)) as f64,
            Wheel::Pixels(y) => -y,
        } + self.wheel_rest;
        let whole = px.trunc();
        self.wheel_rest = px - whole;
        let before = self.scroll;
        let want = self.scroll + whole as i64;
        let max = self.max_scroll(height);
        self.scroll = want.clamp(0, max);
        if want != self.scroll
            || (want == 0 && self.wheel_rest < 0.0)
            || (want == max && self.wheel_rest > 0.0)
        {
            // Pushed past an end: drop the leftover, so the next movement
            // the other way is not eaten by it.
            self.wheel_rest = 0.0;
        }
        self.scroll != before
    }

    /// Keys: 0 and 1 for the frame and header, then four per row.
    pub fn build(&self, width: i32, height: i32) -> Scene {
        let mut s = Scene::default();
        s.fill(0, Rect::new(0, 0, width, height), BG);
        s.fill(1, Rect::new(0, 0, width, HEADER_H), HEADER_BG);
        s.text(
            2,
            Rect::new(12, (HEADER_H - ROW_H) / 2, width - 24, ROW_H),
            format!("History: main ({} commits)", thousands(self.rows)),
            TEXT_PX,
            INK,
        );
        let body = height - HEADER_H;
        let first = (self.scroll / i64::from(ROW_H)).max(0) as usize;
        let offset = (self.scroll % i64::from(ROW_H)) as i32;
        let visible = (body + offset) / ROW_H + 1;
        for i in first..(first + visible as usize).min(self.rows) {
            let y = HEADER_H + (i - first) as i32 * ROW_H - offset;
            let k = 16 + i as u64 * 4;
            if self.selected == Some(i) {
                s.fill(k, Rect::new(0, y, width, ROW_H), SELECT_BG);
            }
            let hash = format!("{:08x}", (i as u64 * 2_654_435_761) % 0xffff_ffff);
            s.text(k + 1, Rect::new(12, y, 80, ROW_H), hash, TEXT_PX, HASH);
            let msg = format!("agent-{}: change {} to the vault index", i % 97, i);
            s.text(
                k + 2,
                Rect::new(104, y, width - 116, ROW_H),
                msg,
                TEXT_PX,
                INK,
            );
        }
        // The header paints over rows scrolled under it.
        let header: Vec<_> = s.items.drain(1..3).collect();
        s.items.extend(header);
        s
    }
}

/// 10000 -> "10,000".
fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_visible_rows_are_built() {
        let m = ListModel::new(10_000);
        let s = m.build(1024, 768);
        // (768 - 36) / 22 + 1 = 34 rows, two texts each, plus three items.
        assert_eq!(s.items.len(), 34 * 2 + 3);
    }

    #[test]
    fn last_rows_stop_at_the_end() {
        let mut m = ListModel::new(5);
        m.scroll = 3 * i64::from(ROW_H);
        assert_eq!(m.build(1024, 768).items.len(), 2 * 2 + 3);
    }

    #[test]
    fn one_notch_scrolls_three_rows() {
        let mut m = ListModel::new(10_000);
        assert!(m.wheel(Wheel::Lines(-1.0), 768));
        assert_eq!(m.scroll, 3 * i64::from(ROW_H));
        assert!(m.wheel(Wheel::Lines(1.0), 768));
        assert_eq!(m.scroll, 0);
        // Already at the top: nothing moves.
        assert!(!m.wheel(Wheel::Lines(1.0), 768));
    }

    #[test]
    fn trackpad_pixels_scroll_pixels_and_small_moves_add_up() {
        let mut m = ListModel::new(10_000);
        m.wheel(Wheel::Pixels(-40.0), 768);
        assert_eq!(m.scroll, 40);
        for _ in 0..4 {
            m.wheel(Wheel::Pixels(-0.25), 768);
        }
        assert_eq!(m.scroll, 41);
    }

    #[test]
    fn wheel_reaches_the_last_row_and_stops_there() {
        let mut m = ListModel::new(10_000);
        let h = 768;
        for _ in 0..10_000 {
            m.wheel(Wheel::Lines(-1.0), h);
        }
        assert_eq!(m.scroll, m.max_scroll(h));
        // The last row is on screen, ending at the bottom edge.
        let last_top = HEADER_H as i64 + 9_999 * i64::from(ROW_H) - m.scroll;
        assert_eq!(last_top + i64::from(ROW_H), i64::from(h));
        // A list shorter than the window does not scroll at all.
        let mut short = ListModel::new(5);
        assert!(!short.wheel(Wheel::Lines(-3.0), h));
        assert_eq!(short.scroll, 0);
    }

    #[test]
    fn wheel_past_an_end_leaves_no_leftover() {
        // Pushing up at the top must not bank a fraction that then eats
        // the next movement down.
        let mut m = ListModel::new(10_000);
        m.wheel(Wheel::Pixels(0.75), 768);
        m.wheel(Wheel::Pixels(-0.5), 768);
        m.wheel(Wheel::Pixels(-0.5), 768);
        assert_eq!(m.scroll, 1);
    }
}
