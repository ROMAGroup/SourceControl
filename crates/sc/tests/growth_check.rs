//! Tests of the timing check in `growth/mod.rs`, on made-up times.

use std::time::Duration;

mod growth;

/// Whether the check passes when each round times the small input at
/// `small[k]` ms (two per round: before and after) and the large at `large[k]`.
fn passes(most: u64, small: &[u64], large: &[u64]) -> bool {
    let ms = |all: &[u64]| {
        let all = all.to_vec();
        let mut k = 0;
        move || {
            k += 1;
            vec![Duration::from_millis(all[(k - 1) % all.len()])]
        }
    };
    let (small, large) = (ms(small), ms(large));
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        growth::assert_linear_steps(&["x"], Duration::from_millis(most), small, large);
    }))
    .is_ok()
}

#[test]
fn quadratic_growth_fails_and_linear_growth_passes() {
    assert!(passes(20_000, &[100], &[400]), "linear");
    assert!(passes(20_000, &[100], &[480]), "n log n");
    assert!(!passes(20_000, &[100], &[1_600]), "quadratic");
    assert!(!passes(20_000, &[100], &[1_000]), "mostly quadratic");
    assert!(passes(20_000, &[5], &[80]), "too quick to tell");
    assert!(!passes(20_000, &[6_000], &[24_000]), "linear, far too slow");
}

#[test]
fn a_burst_of_load_neither_fails_linear_nor_hides_quadratic() {
    // The large run is slowed five times over in the first rounds.
    assert!(passes(20_000, &[100], &[2_000, 2_000, 2_000, 400]));
    // One of the two small runs of each round is slowed.
    assert!(!passes(20_000, &[400, 100], &[1_600]));
    assert!(!passes(20_000, &[100, 400], &[1_600]));
}

/// Times of linear work, measured on a machine with six times as much to do
/// as it has processors for: one small run met a quiet moment, no large one.
#[test]
fn one_quiet_moment_on_an_overloaded_machine_does_not_fail_linear() {
    let small = [100, 38, 80, 84, 92, 88, 95, 93, 112, 103, 100, 101];
    assert!(passes(5_000, &small, &[360, 319, 380, 347, 399, 350]));
    // Quadratic work there, with a quiet moment for a small run or a large one.
    let large = [1_440, 1_276, 1_520, 1_388, 1_596, 1_400];
    assert!(!passes(5_000, &small, &large));
    assert!(!passes(
        5_000,
        &small,
        &[1_440, 1_276, 600, 1_388, 1_596, 1_400]
    ));
}

#[test]
fn one_quadratic_step_among_linear_ones_fails() {
    let times = |all: [u64; 2]| move || all.map(Duration::from_millis).to_vec();
    let r = std::panic::catch_unwind(|| {
        growth::assert_linear_steps(
            &["linear", "quadratic"],
            Duration::from_secs(20),
            times([100, 100]),
            times([400, 1_600]),
        );
    });
    assert!(r.is_err());
}

/// Real work, not made-up times: a loop inside a loop is caught, one loop is
/// not.
#[test]
fn a_loop_in_a_loop_is_caught() {
    let work = |outer: usize, inner: usize| {
        let mut x = 0u64;
        for i in 0..outer {
            for j in 0..inner {
                x = std::hint::black_box(x ^ (i * j) as u64);
            }
        }
    };
    let (n, k, most) = (8_000, 1_000, Duration::from_secs(20));
    let four = growth::STEP;
    growth::assert_linear("one loop", most, || work(n, k), || work(n * four, k));
    let r = std::panic::catch_unwind(|| {
        growth::assert_linear(
            "nested",
            most,
            || work(2 * k, k),
            || work(2 * k * four, k * four),
        );
    });
    assert!(r.is_err());
}

#[test]
fn only_short_work_is_repeated() {
    for (millis, expected) in [(0, 2), (200, 1)] {
        let mut runs = 0;
        let took = growth::timed(2, || {
            runs += 1;
            let mut x = 0u64;
            for i in 0..millis * 100_000 {
                x = std::hint::black_box(x ^ i);
            }
        });
        assert_eq!(runs, expected, "{millis}: {took:?}");
    }
}

/// Only waiting for a processor is left out: time spent waiting for another
/// thread counts, or work handed to one would never be seen.
#[test]
fn waiting_for_another_thread_counts() {
    let nap = Duration::from_millis(200);
    let took = growth::timed(1, || {
        std::thread::spawn(move || std::thread::sleep(nap))
            .join()
            .unwrap();
    });
    assert!(took >= nap / 2, "{took:?}");
}

/// Review of #95 (RV95-2): every step is judged, not only the last one.
#[test]
fn a_quadratic_step_before_a_linear_one_fails() {
    let r = std::panic::catch_unwind(|| {
        growth::assert_linear_steps(
            &["quadratic", "linear"],
            Duration::from_secs(20),
            || vec![Duration::from_millis(100); 2],
            || vec![Duration::from_millis(1_600), Duration::from_millis(400)],
        );
    });
    assert!(r.is_err());
}

/// Review of #95 (RV95-3): time this thread was ready but had no processor
/// is left out.
#[cfg(target_os = "linux")]
#[test]
fn time_without_a_processor_does_not_count() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;
    if !std::path::Path::new("/proc/thread-self/schedstat").exists() {
        return;
    }
    let spin = |go: &dyn Fn() -> bool| {
        while go() {
            std::hint::spin_loop();
        }
    };
    let busy = AtomicBool::new(true);
    let cores = std::thread::available_parallelism().map_or(4, usize::from);
    let (counted, wall) = std::thread::scope(|s| {
        for _ in 0..cores * 4 {
            s.spawn(|| spin(&|| busy.load(Ordering::Relaxed)));
        }
        let (clock, wall) = (growth::Clock::start(), Instant::now());
        spin(&|| wall.elapsed() < Duration::from_secs(2));
        let took = (clock.elapsed(), wall.elapsed());
        busy.store(false, Ordering::Relaxed);
        took
    });
    assert!(counted < wall * 3 / 4, "{counted:?} of {wall:?}");
}
