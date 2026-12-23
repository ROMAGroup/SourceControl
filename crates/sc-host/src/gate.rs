//! Who gets in: how many connections there are, from where, and how much
//! memory their messages may take together.

use crate::limits::{Key, places};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How many connections, and for whom.
#[derive(Debug, Clone)]
pub struct Places {
    /// All together.
    pub all: usize,
    /// Of these, how many only addresses can have from which someone signed
    /// in lately. A flood of strangers never takes them.
    pub reserved: usize,
    /// For one address nobody signed in from lately.
    pub each_stranger: usize,
    /// For one address someone did sign in from (an office, a build machine).
    pub each_known: usize,
}

impl Default for Places {
    fn default() -> Places {
        Places {
            all: 1024,
            reserved: 768,
            each_stranger: 16,
            each_known: 256,
        }
    }
}

/// How long an address counts as known after a sign-in, and how many are kept.
const KNOWN_FOR: Duration = Duration::from_secs(7 * 24 * 3600);
const KNOWN: usize = 10_000;

#[derive(Default)]
struct Inside {
    all: usize,
    strangers: usize,
    from: HashMap<Key, usize>,
    known: HashMap<Key, Instant>,
}

/// Counts connections.
pub struct Gate {
    places: Places,
    inside: Mutex<Inside>,
}

/// One connection's place; given back when dropped.
pub struct Pass {
    gate: Arc<Gate>,
    key: Key,
    stranger: Mutex<bool>,
}

fn key(ip: IpAddr) -> Key {
    // Every address has one; the rest is never used.
    places(ip)[0].unwrap_or(Key::Address(0))
}

impl Gate {
    /// An empty one.
    pub fn new(places: Places) -> Arc<Gate> {
        Arc::new(Gate {
            places,
            inside: Mutex::default(),
        })
    }

    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.inside.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A place for a connection from `ip`, if there is one.
    pub fn enter(self: &Arc<Gate>, ip: IpAddr) -> Option<Pass> {
        let key = key(ip);
        let mut i = self.inside();
        // Whoever looks after the host asks it from the host.
        let known = ip.is_loopback() || i.known.get(&key).is_some_and(|t| t.elapsed() < KNOWN_FOR);
        let each = if known {
            self.places.each_known
        } else {
            self.places.each_stranger
        };
        let for_strangers = self.places.all.saturating_sub(self.places.reserved);
        if i.all >= self.places.all
            || i.from.get(&key).is_some_and(|n| *n >= each)
            || (!known && i.strangers >= for_strangers)
        {
            return None;
        }
        i.all += 1;
        i.strangers += usize::from(!known);
        *i.from.entry(key).or_default() += 1;
        drop(i);
        Some(Pass {
            gate: self.clone(),
            key,
            stranger: Mutex::new(!known),
        })
    }

    /// Connections now: all, and those of strangers.
    pub fn count(&self) -> (usize, usize) {
        let i = self.inside();
        (i.all, i.strangers)
    }
}

impl Pass {
    /// Someone signed in on this connection.
    pub fn welcome(&self) {
        let mut i = self.gate.inside();
        let mut stranger = self.stranger.lock().unwrap_or_else(PoisonError::into_inner);
        if std::mem::take(&mut *stranger) {
            i.strangers -= 1;
        }
        if i.known.len() >= KNOWN {
            i.known.retain(|_, t| t.elapsed() < KNOWN_FOR);
            let oldest = i.known.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k);
            if i.known.len() >= KNOWN
                && let Some(k) = oldest
            {
                i.known.remove(&k);
            }
        }
        i.known.insert(self.key, Instant::now());
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let mut i = self.gate.inside();
        i.all -= 1;
        if *self.stranger.lock().unwrap_or_else(PoisonError::into_inner) {
            i.strangers -= 1;
        }
        if let Some(n) = i.from.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                i.from.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    #[test]
    fn t241_strangers_never_take_the_reserved_places() {
        let g = Gate::new(Places {
            all: 10,
            reserved: 6,
            each_stranger: 2,
            each_known: 5,
        });
        let me = g.enter(ip(1)).unwrap();
        me.welcome();
        let flood: Vec<_> = (10..200).filter_map(|n| g.enter(ip(n))).collect();
        assert_eq!(flood.len(), 4);
        let mine: Vec<_> = (0..9).filter_map(|_| g.enter(ip(1))).collect();
        assert_eq!(mine.len(), 4, "five in all for a known address");
        assert_eq!(g.count(), (9, 4));
        drop(flood);
        let one: Vec<_> = (0..9).filter_map(|_| g.enter(ip(9))).collect();
        assert_eq!(one.len(), 2, "one stranger");
        drop((one, mine, me));
        assert_eq!(g.count(), (0, 0));
        assert!(g.inside().from.is_empty(), "nothing is remembered");
        let own: Vec<_> = (0..99)
            .filter_map(|_| g.enter(IpAddr::from([127, 0, 0, 1])))
            .collect();
        assert_eq!(own.len(), 5, "this machine itself is no stranger");
    }
}
