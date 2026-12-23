//! Time for records and time limits. Records need the wall clock; limits
//! must not move when someone sets that clock back.

use std::sync::OnceLock;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn start() -> &'static (Instant, Duration) {
    static START: OnceLock<(Instant, Duration)> = OnceLock::new();
    START.get_or_init(|| {
        let wall = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default();
        (Instant::now(), wall)
    })
}

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

/// Milliseconds since 1970, counted from when this program started: it never
/// goes back or jumps, but stands still while the machine sleeps.
pub fn steady_ms() -> i64 {
    let (at, wall) = start();
    ms(*wall + at.elapsed())
}

/// Milliseconds since 1970 for records and expiry dates. Setting the clock
/// back does not make an expired token work again; after a sleep it is right.
pub fn now_ms() -> i64 {
    let wall = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    ms(wall).max(steady_ms())
}

/// Milliseconds since this program first asked for the time.
pub(crate) fn ticks() -> u64 {
    u64::try_from(start().0.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// `ms` as `YYYYMMDDThhmmssZ`, for file names.
pub fn stamp(ms: i64) -> String {
    let secs = u64::try_from(ms / 1000).unwrap_or(0);
    let digits: String = sc::repo::utc_time(secs)
        .chars()
        .filter(char::is_ascii_digit)
        .collect();
    let (day, time) = digits.split_at(digits.len().min(8));
    format!("{day}T{time}{:02}Z", secs % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn stamps_sort_like_time() {
        assert_eq!(super::stamp(0), "19700101T000000Z");
        assert_eq!(super::stamp(1_798_000_007_123), "20261223T042647Z");
        assert!(super::now_ms() > 1_700_000_000_000);
    }
}
