//! A scene is the list of things to draw, in paint order. Each item has a
//! key that stays the same while it means the same thing on screen (row 41
//! of the history list is row 41 on every frame), so two scenes can be
//! compared item by item to find what changed (see `damage`). Keys should
//! be unique within a scene; a repeated key still draws correctly, but
//! costs a full repaint.
//!
//! Compared with GPUI (gpui-0.3.0 `src/scene.rs`): GPUI keeps each
//! primitive twice (`paint_operations` and a per-kind list, lines 53-66) and
//! sorts by a bounds tree every frame. scui keeps one list, already in paint
//! order, because the CPU path paints in order and the GPU path batches
//! the whole list in one instanced draw.

use crate::geom::Rect;
use std::hash::{DefaultHasher, Hash, Hasher};

/// Colour as `0xAARRGGBB`. Alpha 255 is opaque.
pub type Color = u32;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Prim {
    /// Fill the item's bounds.
    Fill { color: Color },
    /// One line of text. Its baseline sits `ascent` below the top of the
    /// bounds; glyphs are clipped to the bounds.
    Text { text: String, px: u16, color: Color },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Item {
    pub key: u64,
    pub bounds: Rect,
    pub prim: Prim,
}

#[derive(Clone, Debug, Default)]
pub struct Scene {
    pub items: Vec<Item>,
}

impl Scene {
    pub fn clear(&mut self) {
        self.items.clear();
    }

    pub fn fill(&mut self, key: u64, bounds: Rect, color: Color) {
        self.items.push(Item {
            key,
            bounds,
            prim: Prim::Fill { color },
        });
    }

    pub fn text(&mut self, key: u64, bounds: Rect, text: impl Into<String>, px: u16, color: Color) {
        let text = text.into();
        self.items.push(Item {
            key,
            bounds,
            prim: Prim::Text { text, px, color },
        });
    }
}

/// A digest of an item's look and of the key painted just before it, so a
/// change of paint order also counts as a change.
pub fn fingerprint(item: &Item, key_before: Option<u64>) -> u64 {
    let mut h = DefaultHasher::new();
    item.hash(&mut h);
    key_before.hash(&mut h);
    h.finish()
}
