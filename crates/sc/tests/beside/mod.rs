//! The cases of one test, side by side.
#![allow(dead_code)]

use std::sync::Mutex;

/// Runs `case` on every one of `cases`, a few at once, and gives what each
/// says, in their order. For cases that have a world of their own and mostly
/// wait for the programs they start.
pub fn side_by_side<T: Send, R: Send>(
    cases: impl IntoIterator<Item = T>,
    case: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    let left = Mutex::new(
        cases
            .into_iter()
            .enumerate()
            .collect::<Vec<_>>()
            .into_iter(),
    );
    let next = || left.lock().unwrap().next();
    let work = || {
        let mut said = Vec::new();
        while let Some((n, c)) = next() {
            said.push((n, case(c)));
        }
        said
    };
    let mut all: Vec<(usize, R)> = std::thread::scope(|s| {
        let at_work: Vec<_> = (0..6).map(|_| s.spawn(work)).collect();
        let ended = at_work.into_iter().map(|w| w.join());
        ended
            .flat_map(|w| w.unwrap_or_else(|e| std::panic::resume_unwind(e)))
            .collect()
    });
    all.sort_by_key(|(n, _)| *n);
    all.into_iter().map(|(_, r)| r).collect()
}

/// Every one of `a` with every one of `b`.
pub fn pairs<A: Clone, B: Clone>(a: &[A], b: &[B]) -> Vec<(A, B)> {
    let with = |x: &A| b.iter().map(|y| (x.clone(), y.clone())).collect::<Vec<_>>();
    a.iter().flat_map(with).collect()
}
