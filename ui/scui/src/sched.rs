//! When to draw. The rule: a frame is drawn only when something changed or
//! an animation is running, and only while the window can be seen. With
//! nothing to do, the app sleeps until the next input event: no timer.
//!
//! Compared with GPUI: on X11 GPUI runs a timer at the display refresh rate
//! while the window is visible, idle or not (gpui_platform_linux-0.3.0
//! `src/linux/x11/client.rs:2060-2096`), and after fast input it keeps
//! presenting for a second (gpui-0.3.0 `src/window.rs:1690-1717`). It has a
//! reduce-motion switch (`src/app.rs:1518-1530`) that the Linux platform
//! never sets from the system. scui reads reduced motion at start and
//! jumps animations to their end when it is on.

use std::time::{Duration, Instant};

/// 60 Hz. The shell replaces it with the monitor's rate when it knows it.
pub const DEFAULT_INTERVAL: Duration = Duration::from_nanos(16_666_667);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wake {
    /// Sleep until an input event arrives.
    Never,
    /// Draw at this moment.
    At(Instant),
}

#[derive(Debug)]
pub struct Scheduler {
    dirty: bool,
    animate_until: Option<Instant>,
    visible: bool,
    last_frame: Option<Instant>,
    pub reduced_motion: bool,
    pub interval: Duration,
}

impl Scheduler {
    pub fn new(reduced_motion: bool) -> Self {
        Self {
            dirty: true,
            animate_until: None,
            visible: true,
            last_frame: None,
            reduced_motion,
            interval: DEFAULT_INTERVAL,
        }
    }

    /// Something on screen changed: draw once.
    pub fn invalidate(&mut self) {
        self.dirty = true;
    }

    /// Keep drawing every frame until `until`. With reduced motion on, the
    /// animation is skipped: one frame shows its end state.
    pub fn animate(&mut self, until: Instant) {
        self.dirty = true;
        if !self.reduced_motion {
            self.animate_until = Some(self.animate_until.map_or(until, |u| u.max(until)));
        }
    }

    pub fn is_animating(&self, now: Instant) -> bool {
        self.animate_until.is_some_and(|u| now < u)
    }

    /// Hidden, minimized or fully covered windows draw nothing.
    pub fn set_visible(&mut self, visible: bool) {
        if visible && !self.visible {
            self.dirty = true;
        }
        self.visible = visible;
    }

    /// Whether to draw a frame now.
    pub fn should_draw(&self, now: Instant) -> bool {
        if !self.visible || !(self.dirty || self.is_animating(now)) {
            return false;
        }
        self.last_frame
            .is_none_or(|t| now.duration_since(t) + Duration::from_micros(500) >= self.interval)
    }

    pub fn drew(&mut self, now: Instant) {
        self.dirty = false;
        self.last_frame = Some(now);
        if let Some(until) = self.animate_until {
            // The frame that shows an animation's end state must still be
            // drawn, even though no animation runs at that moment.
            if now + self.interval >= until {
                self.animate_until = None;
                self.dirty = now < until;
            }
        }
    }

    /// When the event loop should wake next if no input arrives.
    pub fn next_wake(&self, now: Instant) -> Wake {
        if !self.visible || !(self.dirty || self.is_animating(now)) {
            return Wake::Never;
        }
        match self.last_frame {
            Some(t) if t + self.interval > now => Wake::At(t + self.interval),
            _ => Wake::At(now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_never_wakes() {
        let t = Instant::now();
        let mut s = Scheduler::new(false);
        assert!(s.should_draw(t));
        s.drew(t);
        assert_eq!(s.next_wake(t), Wake::Never);
        assert_eq!(s.next_wake(t + Duration::from_secs(3600)), Wake::Never);
        assert!(!s.should_draw(t + Duration::from_secs(1)));
    }

    #[test]
    fn invalidation_draws_once_paced() {
        let t = Instant::now();
        let mut s = Scheduler::new(false);
        s.drew(t);
        s.invalidate();
        // Too soon after the last frame: wait for the interval.
        assert!(!s.should_draw(t + Duration::from_millis(1)));
        assert_eq!(
            s.next_wake(t + Duration::from_millis(1)),
            Wake::At(t + s.interval)
        );
        let later = t + s.interval;
        assert!(s.should_draw(later));
        s.drew(later);
        assert_eq!(s.next_wake(later), Wake::Never);
    }

    #[test]
    fn animation_runs_then_stops() {
        let t = Instant::now();
        let mut s = Scheduler::new(false);
        s.drew(t);
        s.animate(t + Duration::from_millis(100));
        let mut now = t;
        let mut frames = 0;
        while let Wake::At(w) = s.next_wake(now) {
            now = w;
            // The last wake can land just after the end: nothing to draw.
            if s.should_draw(now) {
                s.drew(now);
                frames += 1;
            }
            assert!(frames < 100, "animation never ended");
        }
        assert!(
            (6..=8).contains(&frames),
            "{frames} frames for 100 ms at 60 Hz"
        );
    }

    #[test]
    fn reduced_motion_draws_the_end_once() {
        let t = Instant::now();
        let mut s = Scheduler::new(true);
        s.drew(t);
        s.animate(t + Duration::from_secs(5));
        let now = t + s.interval;
        assert!(s.should_draw(now));
        s.drew(now);
        assert_eq!(s.next_wake(now), Wake::Never);
    }

    #[test]
    fn hidden_window_draws_nothing_and_redraws_on_show() {
        let t = Instant::now();
        let mut s = Scheduler::new(false);
        s.drew(t);
        s.set_visible(false);
        s.animate(t + Duration::from_secs(5));
        assert_eq!(s.next_wake(t), Wake::Never);
        assert!(!s.should_draw(t + Duration::from_secs(1)));
        s.set_visible(true);
        assert!(s.should_draw(t + Duration::from_secs(1)));
    }
}
