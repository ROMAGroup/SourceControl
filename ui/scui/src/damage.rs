//! Damage: which pixels differ between the last scene and the next.
//!
//! GPUI redraws and presents the whole window on any change (gpui-0.3.0
//! `src/window.rs:4393` hands the full scene to the renderer; there is no
//! partial redraw). That is fine on a GPU and expensive on a CPU, so scui
//! compares keyed items and repaints only the rectangles that changed.
//! Moving the hover from one row to the next repaints two rows, not the
//! window.

use crate::geom::Rect;
use crate::scene::{Scene, fingerprint};
use std::collections::{HashMap, HashSet};

/// More separate rectangles than this are merged into their union: each
/// rectangle costs a clip pass over the scene, so a few big ones beat many
/// small ones.
pub const MAX_RECTS: usize = 8;
/// Above this share of the window, repaint everything: the bookkeeping no
/// longer pays.
pub const FULL_PERCENT: i64 = 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Damage {
    /// Nothing changed: don't paint and don't present.
    None,
    /// Repaint these rectangles only. Never empty, never overlapping.
    Rects(Vec<Rect>),
    /// Repaint the whole window.
    Full,
}

/// Compares two scenes for a window of `viewport` size.
///
/// An item is damaged (old and new place) when its content or bounds
/// changed, when it is new or gone, or when its paint order changed
/// relative to the other items kept from the last scene. For the last
/// case, the kept items in the longest run that stays in the same order
/// are left alone and every other kept item counts as moved: any two items
/// whose order flipped include at least one moved item, and their overlap
/// lies inside that item's bounds, so it is repainted with the new order.
pub fn diff(prev: &Scene, next: &Scene, viewport: Rect) -> Damage {
    let mut before: HashMap<u64, (usize, u64, Rect)> = HashMap::with_capacity(prev.items.len());
    let mut last = None;
    for (i, it) in prev.items.iter().enumerate() {
        if before
            .insert(it.key, (i, fingerprint(it, last), it.bounds))
            .is_some()
        {
            // Keys should be unique; with a repeat, items can't be matched
            // one to one, so repaint everything rather than guess.
            return Damage::Full;
        }
        last = Some(it.key);
    }
    let mut seen: HashSet<u64> = HashSet::with_capacity(next.items.len());
    if !next.items.iter().all(|it| seen.insert(it.key)) {
        return Damage::Full;
    }
    let mut dirty: Vec<Rect> = Vec::new();
    // Kept items: (index in the last scene, old bounds, new bounds), in the
    // next scene's order.
    let mut kept: Vec<(usize, Rect, Rect)> = Vec::new();
    let mut last = None;
    for it in &next.items {
        match before.remove(&it.key) {
            Some((i, fp, old)) => {
                if fp != fingerprint(it, last) {
                    dirty.push(old);
                    dirty.push(it.bounds);
                }
                kept.push((i, old, it.bounds));
            }
            None => dirty.push(it.bounds),
        }
        last = Some(it.key);
    }
    let in_order = longest_increasing(&kept.iter().map(|k| k.0).collect::<Vec<_>>());
    for (k, stays) in kept.iter().zip(in_order) {
        if !stays {
            dirty.push(k.1);
            dirty.push(k.2);
        }
    }
    // Items that are gone leave their old pixels behind.
    dirty.extend(before.into_values().map(|(_, _, r)| r));
    let mut dirty: Vec<Rect> = dirty
        .iter()
        .filter_map(|r| r.intersect(&viewport))
        .collect();
    if dirty.is_empty() {
        return Damage::None;
    }
    merge(&mut dirty);
    let area: i64 = dirty.iter().map(Rect::area).sum();
    if area * 100 >= viewport.area() * FULL_PERCENT {
        Damage::Full
    } else {
        Damage::Rects(dirty)
    }
}

/// Marks one longest strictly increasing subsequence of `xs`, in
/// O(n log n). In the common case (nothing reordered) every entry is
/// marked after one pass.
fn longest_increasing(xs: &[usize]) -> Vec<bool> {
    let mut keep = vec![false; xs.len()];
    if xs.windows(2).all(|w| w[0] < w[1]) {
        keep.fill(true);
        return keep;
    }
    // tails[l]: index into xs of the smallest tail of an increasing run of
    // length l + 1; prev[i]: the entry before i in its best run.
    let mut tails: Vec<usize> = Vec::new();
    let mut prev = vec![usize::MAX; xs.len()];
    for (i, &x) in xs.iter().enumerate() {
        let l = tails.partition_point(|&t| xs[t] < x);
        if l > 0 {
            prev[i] = tails[l - 1];
        }
        if l == tails.len() {
            tails.push(i);
        } else {
            tails[l] = i;
        }
    }
    let mut i = tails.last().copied().unwrap_or(usize::MAX);
    while i != usize::MAX {
        keep[i] = true;
        i = prev[i];
    }
    keep
}

/// Merges overlapping rectangles until none overlap, then caps the count.
fn merge(rects: &mut Vec<Rect>) {
    let mut changed = true;
    while changed {
        changed = false;
        'outer: for i in 0..rects.len() {
            for j in i + 1..rects.len() {
                if rects[i].intersect(&rects[j]).is_some() {
                    rects[i] = rects[i].union(&rects[j]);
                    rects.swap_remove(j);
                    changed = true;
                    break 'outer;
                }
            }
        }
    }
    if rects.len() > MAX_RECTS {
        let all = rects.iter().fold(Rect::default(), |a, r| a.union(r));
        rects.clear();
        rects.push(all);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIEW: Rect = Rect::new(0, 0, 1000, 1000);

    fn rows(hover: Option<usize>) -> Scene {
        let mut s = Scene::default();
        for i in 0..20 {
            let r = Rect::new(0, i as i32 * 20, 1000, 20);
            let color = if hover == Some(i) {
                0xff33_3333
            } else {
                0xff11_1111
            };
            s.fill(i as u64, r, color);
        }
        s
    }

    #[test]
    fn same_scene_is_no_damage() {
        assert_eq!(diff(&rows(None), &rows(None), VIEW), Damage::None);
    }

    #[test]
    fn hover_move_repaints_two_rows_only() {
        let d = diff(&rows(Some(3)), &rows(Some(4)), VIEW);
        // Rows 3 and 4 touch but do not overlap, so they stay two rectangles.
        let Damage::Rects(r) = d else {
            panic!("expected rects, got {d:?}")
        };
        let area: i64 = r.iter().map(Rect::area).sum();
        assert_eq!(area, 2 * 20 * 1000);
    }

    #[test]
    fn removed_item_damages_its_old_place() {
        let a = rows(None);
        let mut b = rows(None);
        b.items.pop();
        assert_eq!(
            diff(&a, &b, VIEW),
            Damage::Rects(vec![Rect::new(0, 380, 1000, 20)])
        );
    }

    #[test]
    fn paint_order_change_counts() {
        let mut a = Scene::default();
        a.fill(1, Rect::new(0, 0, 10, 10), 1);
        a.fill(2, Rect::new(5, 5, 10, 10), 2);
        let mut b = a.clone();
        b.items.swap(0, 1);
        assert_ne!(diff(&a, &b, VIEW), Damage::None);
    }

    #[test]
    fn big_change_is_full_and_offscreen_is_ignored() {
        let a = rows(None);
        let mut b = rows(None);
        for it in &mut b.items {
            it.bounds.y += 1;
        }
        // The rows fill the top 400 pixels: in a 400-pixel window that is all of it.
        assert_eq!(diff(&a, &b, Rect::new(0, 0, 1000, 400)), Damage::Full);
        let mut c = rows(None);
        c.fill(999, Rect::new(2000, 2000, 50, 50), 0);
        assert_eq!(diff(&a, &c, VIEW), Damage::None);
    }

    #[test]
    fn many_rects_merge_and_never_overlap() {
        let a = Scene::default();
        let mut b = Scene::default();
        for i in 0..30 {
            b.fill(i, Rect::new(i as i32 * 10, 0, 5, 5), 0);
        }
        let Damage::Rects(r) = diff(&a, &b, VIEW) else {
            panic!()
        };
        assert!(r.len() <= MAX_RECTS);
        for (i, x) in r.iter().enumerate() {
            for y in &r[i + 1..] {
                assert!(x.intersect(y).is_none());
            }
        }
    }

    #[test]
    fn longest_increasing_keeps_one_ordered_run() {
        assert_eq!(longest_increasing(&[0, 1, 2]), vec![true; 3]);
        assert_eq!(longest_increasing(&[]), Vec::<bool>::new());
        // 2 3 0 1 -> one run of two kept, the other two moved.
        let k = longest_increasing(&[2, 3, 0, 1]);
        assert_eq!(k.iter().filter(|&&b| b).count(), 2);
        // One item brought to the end: only it moves.
        assert_eq!(
            longest_increasing(&[0, 2, 3, 4, 1]),
            vec![true, true, true, true, false]
        );
    }

    #[test]
    fn bringing_one_item_to_front_damages_only_it() {
        let mut prev = Scene::default();
        let mut next = Scene::default();
        for i in 0..10u64 {
            prev.fill(i, Rect::new(i as i32 * 50, 0, 40, 40), 0xff11_1111);
        }
        for i in (0..10u64).filter(|&i| i != 3).chain([3]) {
            next.fill(i, Rect::new(i as i32 * 50, 0, 40, 40), 0xff11_1111);
        }
        // Item 4 also gets a new predecessor (2), so it is damaged too; the
        // other eight are untouched.
        let Damage::Rects(r) = diff(&prev, &next, VIEW) else {
            panic!("expected rects");
        };
        let area: i64 = r.iter().map(Rect::area).sum();
        assert_eq!(area, 2 * 40 * 40);
    }
}
