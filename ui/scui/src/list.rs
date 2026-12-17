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

pub struct ListModel {
    pub rows: usize,
    /// Pixels scrolled from the top of the list.
    pub scroll: i64,
    pub selected: Option<usize>,
}

impl ListModel {
    pub fn new(rows: usize) -> Self {
        Self {
            rows,
            scroll: 0,
            selected: None,
        }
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
}
