//! Integer pixel geometry. The CPU path works in whole device pixels, so
//! nothing here rounds.

/// A rectangle in device pixels. Empty when `w` or `h` is not positive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Self {
        Self { x, y, w, h }
    }

    pub fn is_empty(&self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    pub fn right(&self) -> i32 {
        self.x.saturating_add(self.w)
    }

    pub fn bottom(&self) -> i32 {
        self.y.saturating_add(self.h)
    }

    pub fn area(&self) -> i64 {
        if self.is_empty() {
            0
        } else {
            i64::from(self.w) * i64::from(self.h)
        }
    }

    /// The overlap of two rectangles, or `None` when they don't overlap.
    /// Edges are compared in i64: two rectangles far apart would overflow
    /// an i32 subtraction.
    pub fn intersect(&self, o: &Rect) -> Option<Rect> {
        let x = self.x.max(o.x);
        let y = self.y.max(o.y);
        let w = i64::from(self.right().min(o.right())) - i64::from(x);
        let h = i64::from(self.bottom().min(o.bottom())) - i64::from(y);
        // Each side is at most the narrower rectangle's, so it fits an i32.
        (w > 0 && h > 0).then(|| Rect::new(x, y, w as i32, h as i32))
    }

    /// The smallest rectangle holding both. An empty side is ignored.
    pub fn union(&self, o: &Rect) -> Rect {
        if self.is_empty() {
            return *o;
        }
        if o.is_empty() {
            return *self;
        }
        let x = self.x.min(o.x);
        let y = self.y.min(o.y);
        // Saturates like `right()`: far apart, the true width passes i32.
        let side = |far: i32, near: i32| {
            (i64::from(far) - i64::from(near)).min(i64::from(i32::MAX)) as i32
        };
        Rect::new(
            x,
            y,
            side(self.right().max(o.right()), x),
            side(self.bottom().max(o.bottom()), y),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn intersect_and_union() {
        let a = Rect::new(0, 0, 10, 10);
        let b = Rect::new(5, 5, 10, 10);
        assert_eq!(a.intersect(&b), Some(Rect::new(5, 5, 5, 5)));
        assert_eq!(a.union(&b), Rect::new(0, 0, 15, 15));
        assert_eq!(
            a.intersect(&Rect::new(10, 0, 5, 5)),
            None,
            "touching edges do not overlap"
        );
        assert_eq!(Rect::default().union(&a), a);
        assert_eq!(Rect::new(0, 0, -3, 4).area(), 0);
    }
}
