//! scui: SourceControl's UI core. No window or GPU code lives here, so every
//! rule below is tested headless. Design and reasons: docs/ui/engine.md.
//!
//! - [`scene`]: what to draw, as keyed items in paint order.
//! - [`damage`]: which pixels changed between two scenes.
//! - [`raster`]: the CPU renderer, which repaints only damaged pixels.
//! - [`text`]: one font, loaded lazily, and a glyph cache with a byte budget.
//! - [`policy`]: CPU or GPU, and when to switch.
//! - [`sched`]: when to draw; never on a timer while idle.
//! - [`list`]: the benchmark view, a virtualized commit list.
#![forbid(unsafe_code)]

pub mod damage;
pub mod geom;
pub mod list;
pub mod policy;
pub mod raster;
pub mod scene;
pub mod sched;
pub mod text;

pub use geom::Rect;
