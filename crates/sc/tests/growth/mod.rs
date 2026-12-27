//! "Is it linear?" timing checks that do not depend on how fast or how busy
//! the machine is (issues #87 and #91). The same work is timed at size n and
//! at size 4n: linear work takes about 4 times as long, quadratic work about
//! 16 times. A fixed limit in seconds also fails on a slow or loaded machine.

// Each test file uses its own part of this.
#![allow(dead_code)]

use std::time::{Duration, Instant};

/// The large input is this many times the small one.
pub const STEP: usize = 4;
/// Slower than this many times the small input is not linear: halfway, as a
/// factor, between linear (4) and quadratic (16).
const LIMIT: f64 = 8.0;
/// A large input read faster than this proves nothing about growth: in a
/// short time the timer, the allocator and one interruption decide. The
/// limits this replaced were 2 s and more.
const FLOOR: Duration = Duration::from_millis(100);
/// Rounds before a slow growth is believed. Work that is really quadratic
/// is so in every round; a burst of load is not. Two are enough once the
/// rounds have taken as long as one large input may.
const ROUNDS: usize = 6;

/// A clock that leaves out the time this thread was ready to run and had to
/// wait for a processor, which Linux counts, so a busy machine does not look
/// like slow work. Elsewhere it is the time of day.
pub struct Clock {
    start: Instant,
    waited: Duration,
}

impl Clock {
    pub fn start() -> Clock {
        Clock {
            waited: Clock::waited(),
            start: Instant::now(),
        }
    }

    pub fn elapsed(&self) -> Duration {
        let all = self.start.elapsed();
        all.saturating_sub(Clock::waited().saturating_sub(self.waited))
    }

    /// The second number of `schedstat`: nanoseconds spent waiting for a
    /// processor. Zero where the kernel does not say.
    fn waited() -> Duration {
        std::fs::read_to_string("/proc/thread-self/schedstat")
            .ok()
            .and_then(|s| s.split_whitespace().nth(1)?.parse().ok())
            .map_or(Duration::ZERO, Duration::from_nanos)
    }
}

/// Times `f`: the average of `runs` runs, or just the first if it is long. A
/// small input is run twice before and twice after the large one, so it is
/// timed for about as long: where only the time of day is known, a longer
/// run is interrupted more, which would look like growth.
pub fn timed(runs: u32, mut f: impl FnMut()) -> Duration {
    let clock = Clock::start();
    f();
    let first = clock.elapsed();
    if first > Duration::from_millis(50) {
        return first;
    }
    for _ in 1..runs {
        f();
    }
    clock.elapsed() / runs
}

/// Fails unless `large` ([`STEP`] times the input of `small`) grows
/// linearly, or if it takes longer than `most` whatever the growth.
pub fn assert_linear(what: &str, most: Duration, mut small: impl FnMut(), mut large: impl FnMut()) {
    assert_linear_steps(
        &[what],
        most,
        || vec![timed(STEP as u32 / 2, &mut small)],
        || vec![timed(1, &mut large)],
    );
}

/// [`assert_linear`] for work with several timed steps: each closure does
/// all of them once and returns one time per name in `steps`.
///
/// The small input is timed before and after the large one and the best time
/// of each counts, so a burst of load during one of them cannot hide a
/// quadratic cost (that takes two bursts around a quiet large run) nor, over
/// the rounds, fail a linear one.
///
/// On a machine that is overloaded all the time, one small run can meet a
/// quiet moment that no large one gets, and the best times are then far apart
/// for linear work too. So before it fails, the middle times are compared as
/// well: one quiet moment does not move those, and quadratic work is as far
/// apart in them, also when half of the small runs are slowed.
pub fn assert_linear_steps(
    steps: &[&str],
    most: Duration,
    mut small: impl FnMut() -> Vec<Duration>,
    mut large: impl FnMut() -> Vec<Duration>,
) {
    let mut best = vec![(Duration::MAX, Duration::MAX); steps.len()];
    let mut all = vec![(Vec::new(), Vec::new()); steps.len()];
    let start = Instant::now();
    for round in 0..ROUNDS {
        if round >= 2 && start.elapsed() > most {
            break;
        }
        let (before, big, after) = (small(), large(), small());
        let mut linear = true;
        for (i, what) in steps.iter().enumerate() {
            assert!(
                big[i] < most,
                "{what}: the large input took {:?}, the most allowed is {most:?} (small: {:?})",
                big[i],
                before[i]
            );
            let (s, l) = &mut best[i];
            *s = (*s).min(before[i]).min(after[i]);
            *l = (*l).min(big[i]);
            all[i].0.extend([before[i], after[i]]);
            all[i].1.push(big[i]);
            linear &= *l < FLOOR || is_linear(*s, *l);
        }
        if linear {
            return;
        }
    }
    let mut linear = true;
    for ((what, (s, l)), (mut small, mut large)) in steps.iter().zip(&best).zip(all) {
        small.sort();
        large.sort();
        // Of the two in the middle, those that are further apart.
        let (ms, ml) = (small[(small.len() - 1) / 2], large[large.len() / 2]);
        linear &= *l < FLOOR || is_linear(*s, *l) || is_linear(ms, ml);
        eprintln!(
            "{what}: {STEP} times the input took {:.1} times as long (small {s:?}, large {l:?}), \
             in the middle {:.1} times (small {ms:?}, large {ml:?})",
            l.as_secs_f64() / s.as_secs_f64(),
            ml.as_secs_f64() / ms.as_secs_f64()
        );
    }
    if linear {
        return;
    }
    panic!(
        "grows faster than linear: over {LIMIT} times as long for {STEP} times the input; see the lines above"
    );
}

fn is_linear(small: Duration, large: Duration) -> bool {
    large.as_secs_f64() < small.as_secs_f64() * LIMIT
}
