//! How much each person, token, address and repository may ask for. Each has a
//! bucket that refills at a steady rate; a request takes from all of its
//! buckets or from none. Memory is bounded: a flood of new addresses ends up
//! sharing one bucket, and never pushes out what is known about people.

use std::collections::HashMap;
use std::hash::Hash;
use std::net::IpAddr;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Who a bucket belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Key {
    /// A token, by its number.
    Token(i64),
    /// A person, over all their tokens and agents.
    Person(i64),
    /// A repository.
    Repository(i64),
    /// An address: IPv4 whole, IPv6 its /64, which one home or machine gets.
    Address(u64),
    /// An IPv6 /48: a looser limit for whoever owns many /64s.
    Network(u64),
    /// All addresses nobody signed in from lately, together.
    Strangers,
}

/// What is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cost {
    /// Requests.
    Requests,
    /// Bytes moved.
    Bytes,
    /// Pushes and other work that takes the host a while.
    Heavy,
    /// Seconds of the host's work with the disk and the database, whatever
    /// the request was.
    Time,
    /// New connections from this machine or where someone signed in lately.
    Connections,
    /// New connections from anywhere else.
    Arrivals,
    /// Sign-ins that failed.
    Failures,
}

/// The two buckets of an address. An IPv4 address written as IPv6 is the
/// same as itself.
pub fn places(ip: IpAddr) -> [Option<Key>; 2] {
    match ip.to_canonical() {
        IpAddr::V4(a) => [Some(Key::Address(u64::from(a.to_bits()))), None],
        IpAddr::V6(a) => {
            let top = (a.to_bits() >> 64) as u64;
            // No IPv4 address reads as one of these: bit 63 marks IPv6. A
            // global address has its top bits 001, so the bit is free.
            [
                Some(Key::Address(top | 1 << 63)),
                Some(Key::Network(top >> 16)),
            ]
        }
    }
}

/// What a new connection from `ip` takes. A stranger's also counts for all
/// strangers together: each costs a handshake before anyone knows who it is,
/// and a flood can come from any number of addresses.
pub fn arrival(ip: IpAddr, known: bool) -> Vec<(Key, Cost, f64)> {
    let cost = if known {
        Cost::Connections
    } else {
        Cost::Arrivals
    };
    let all = (!known).then_some(Key::Strangers);
    let keys = places(ip).into_iter().chain([all]).flatten();
    keys.map(|k| (k, cost, 1.0)).collect()
}

/// An address for the record: only as exact as its bucket.
pub fn place_name(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
    }
}

/// A bucket's size and how much comes back each second.
#[derive(Debug, Clone, Copy)]
pub struct Rate {
    /// At once.
    pub burst: f64,
    /// Each second after that.
    pub each_second: f64,
}

/// Every rate. The defaults leave room for a hundred agents of ten people.
#[derive(Debug, Clone)]
pub struct Rates {
    /// Requests: person, token, address, repository.
    pub requests: [Rate; 4],
    /// Bytes, in the same order.
    pub bytes: [Rate; 4],
    /// Heavy work.
    pub heavy: [Rate; 4],
    /// The host's time, in seconds (only counted for people and tokens). One
    /// connection does one thing at a time, so by itself it never gets there.
    pub time: [Rate; 4],
    /// New connections (only counted for addresses).
    pub connections: [Rate; 4],
    /// The same from an address nobody signed in from lately.
    pub arrivals: Rate,
    /// The same from all of those together.
    pub strangers: Rate,
    /// Failed sign-ins (only counted for addresses).
    pub failures: [Rate; 4],
    /// How much looser a /48 is than one address.
    pub network: f64,
}

impl Default for Rates {
    fn default() -> Rates {
        let r = |burst: f64, each_second: f64| Rate { burst, each_second };
        const MB: f64 = 1e6;
        Rates {
            requests: [
                r(2000.0, 200.0),
                r(600.0, 60.0),
                r(2000.0, 200.0),
                r(4000.0, 400.0),
            ],
            bytes: [
                r(4096.0 * MB, 64.0 * MB),
                r(4096.0 * MB, 64.0 * MB),
                r(8192.0 * MB, 128.0 * MB),
                r(8192.0 * MB, 128.0 * MB),
            ],
            heavy: [r(200.0, 5.0), r(60.0, 1.0), r(200.0, 5.0), r(400.0, 10.0)],
            time: [r(120.0, 2.0), r(60.0, 1.0), r(240.0, 4.0), r(480.0, 8.0)],
            connections: [r(200.0, 20.0); 4],
            arrivals: r(20.0, 1.0),
            strangers: r(200.0, 50.0),
            failures: [r(10.0, 0.1); 4],
            network: 8.0,
        }
    }
}

impl Rates {
    fn of(&self, k: Key, c: Cost) -> Rate {
        let row = match c {
            Cost::Requests => &self.requests,
            Cost::Bytes => &self.bytes,
            Cost::Heavy => &self.heavy,
            Cost::Time => &self.time,
            Cost::Connections => &self.connections,
            Cost::Arrivals => &[self.arrivals; 4],
            Cost::Failures => &self.failures,
        };
        let times = |r: Rate, n: f64| Rate {
            burst: r.burst * n,
            each_second: r.each_second * n,
        };
        match k {
            Key::Person(_) => row[0],
            Key::Token(_) => row[1],
            Key::Address(_) => row[2],
            Key::Network(_) => times(row[2], self.network),
            Key::Repository(_) => row[3],
            Key::Strangers => self.strangers,
        }
    }
}

#[derive(Clone, Copy)]
struct Bucket {
    left: f64,
    at: Instant,
}

impl Bucket {
    fn now(&self, r: Rate, now: Instant) -> f64 {
        let gone = now.saturating_duration_since(self.at).as_secs_f64();
        (self.left + gone * r.each_second).min(r.burst)
    }
}

/// A map that never holds more than `most`.
struct Buckets<K> {
    map: HashMap<K, Bucket>,
    most: usize,
    swept: Option<Instant>,
}

type Slot = (Option<Key>, Cost);

impl Buckets<Slot> {
    /// The slot a key uses: its own, or the shared one when there are too
    /// many. Full buckets say nothing and make room first, at most once a
    /// second, or a flood would make every request look at all of them.
    fn slot(&mut self, k: Key, c: Cost, rates: &Rates, now: Instant) -> Slot {
        let own = (Some(k), c);
        if self.map.len() < self.most || self.map.contains_key(&own) {
            return own;
        }
        if self
            .swept
            .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(1))
        {
            self.swept = Some(now);
            self.map.retain(|(k, c), b| {
                k.is_none_or(|k| {
                    let r = rates.of(k, *c);
                    b.now(r, now) < r.burst
                })
            });
            if self.map.len() < self.most {
                return own;
            }
        }
        (None, c)
    }
}

struct Inner {
    /// Addresses: anyone can make up any number of them.
    strangers: Buckets<Slot>,
    /// People, tokens and repositories, only as many as the host has, and
    /// what all strangers share.
    known: Buckets<Slot>,
}

/// All buckets.
pub struct Limiter {
    rates: Rates,
    inner: Mutex<Inner>,
}

impl Limiter {
    /// Empty, for at most `most` addresses and as many known names.
    pub fn new(rates: Rates, most: usize) -> Limiter {
        let b = || Buckets {
            map: HashMap::new(),
            most: most.max(1),
            swept: None,
        };
        Limiter {
            rates,
            inner: Mutex::new(Inner {
                strangers: b(),
                known: b(),
            }),
        }
    }

    /// Takes every amount from its bucket, or nothing and says how long to
    /// wait. An amount larger than a whole bucket is let through when that
    /// bucket is full, and then has to be paid back.
    pub fn take(&self, now: Instant, wants: &[(Key, Cost, f64)]) -> Result<(), Duration> {
        self.work(now, wants, true)
    }

    /// Counts what already happened (a failed sign-in, bytes that came in),
    /// also below zero.
    pub fn charge(&self, now: Instant, wants: &[(Key, Cost, f64)]) {
        let _ = self.work(now, wants, false);
    }

    fn work(&self, now: Instant, wants: &[(Key, Cost, f64)], ask: bool) -> Result<(), Duration> {
        let mut inner = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        let mut plan: Vec<(bool, Slot, f64)> = Vec::with_capacity(wants.len());
        let mut wait = 0f64;
        for &(k, c, n) in wants {
            let stranger = matches!(k, Key::Address(_) | Key::Network(_));
            let r = self.rates.of(k, c);
            let set = if stranger {
                &mut inner.strangers
            } else {
                &mut inner.known
            };
            let slot = set.slot(k, c, &self.rates, now);
            // The same bucket may be asked twice in one request.
            let before: f64 = plan
                .iter()
                .filter(|p| p.0 == stranger && p.1 == slot)
                .map(|p| p.2)
                .sum();
            let left = set.map.get(&slot).map_or(r.burst, |b| b.now(r, now)) - before;
            let need = n.min(r.burst);
            // A hair below counts as there: a wait we named is then enough.
            if left + 1e-6 < need {
                wait = wait.max((need - left) / r.each_second.max(1e-9));
            }
            plan.push((stranger, slot, n));
        }
        if ask && wait > 0.0 {
            return Err(Duration::from_secs_f64(wait.min(86_400.0)));
        }
        for ((stranger, slot, n), &(k, c, _)) in plan.into_iter().zip(wants) {
            let r = self.rates.of(k, c);
            let set = if stranger {
                &mut inner.strangers
            } else {
                &mut inner.known
            };
            let left = set.map.get(&slot).map_or(r.burst, |b| b.now(r, now));
            // Debt has an end too, or one bad hour would last a week.
            set.map.insert(
                slot,
                Bucket {
                    left: (left - n).max(-r.burst * 4.0),
                    at: now,
                },
            );
        }
        Ok(())
    }

    /// Buckets held now.
    pub fn len(&self) -> usize {
        let i = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        i.strangers.map.len() + i.known.map.len()
    }

    /// Whether nothing was counted yet.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
