//! Time for records and time limits. Records need the wall clock; limits
//! must not move when someone sets that clock back.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicI64, Ordering::SeqCst};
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

/// What the time was at the start of [`ticks`], by the latest time known from
/// before this program.
static KNOWN: AtomicI64 = AtomicI64::new(0);
/// The latest answer of [`now_ms`].
static LATEST: AtomicI64 = AtomicI64::new(0);

/// Lets no later answer of this program be before `seen`, a time another
/// program or an earlier run has recorded.
pub(crate) fn not_before(seen: i64) {
    let ticks = i64::try_from(ticks()).unwrap_or(i64::MAX);
    KNOWN.fetch_max(seen.saturating_sub(ticks), SeqCst);
}

/// Milliseconds since 1970, counted from when this program started: it never
/// goes back or jumps, but stands still while the machine sleeps.
pub fn steady_ms() -> i64 {
    let (at, wall) = start();
    ms(at.elapsed()).saturating_add(ms(*wall).max(KNOWN.load(SeqCst)))
}

/// Milliseconds since 1970 for records and expiry dates. It follows the
/// machine's clock ahead and never back, also not over a restart (the database
/// keeps the latest time), so an expired token never works again.
pub fn now_ms() -> i64 {
    let now = wall_ms().max(steady_ms());
    now.max(LATEST.fetch_max(now, SeqCst))
}

/// The machine's clock, right or wrong.
pub(crate) fn wall_ms() -> i64 {
    let wall = ms(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default());
    #[cfg(test)]
    let wall = wall + tests::SET_TO.get();
    wall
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
    use std::cell::Cell;

    thread_local! {
        /// How far someone moved this machine's clock.
        pub(super) static SET_TO: Cell<i64> = const { Cell::new(0) };
    }

    #[test]
    fn t231_time_never_goes_back_when_the_clock_is_set_back() {
        let hour = 3_600_000;
        let before = super::now_ms();
        SET_TO.set(hour);
        let ahead = super::now_ms();
        assert!(ahead >= before + hour, "a clock set right is followed");
        SET_TO.set(-hour);
        assert!(super::now_ms() >= ahead);
        assert!(super::steady_ms() < before + hour, "leases do not jump");
        SET_TO.set(0);
    }

    #[test]
    fn stamps_sort_like_time() {
        assert_eq!(super::stamp(0), "19700101T000000Z");
        assert_eq!(super::stamp(1_798_000_007_123), "20261223T042647Z");
        assert!(super::now_ms() > 1_700_000_000_000);
    }
}
