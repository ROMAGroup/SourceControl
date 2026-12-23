//! Who gets in: how many connections there are, from where, and how much
//! memory their messages may take together.

use crate::limits::{Key, Limiter, arrival, places};
use std::collections::HashMap;
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How many connections, and for whom. Each group has places of its own, so a
/// flood of one never takes those of another.
#[derive(Debug, Clone)]
pub struct Places {
    /// All together.
    pub all: usize,
    /// Of these, how many strangers never get: connections from addresses
    /// nobody signed in from lately.
    pub reserved: usize,
    /// Of the reserved ones, for connections from known addresses until
    /// someone signs in on them.
    pub door: usize,
    /// Of the reserved ones, for this machine itself when it would get no
    /// other place: whoever looks after the host asks it from here.
    pub own: usize,
    /// Before a sign-in, for one address nobody signed in from lately.
    pub each_stranger: usize,
    /// Before a sign-in, for one address someone did sign in from (an
    /// office, a build machine).
    pub each_known: usize,
    /// After it, for one person with all their agents, from anywhere.
    pub each_person: usize,
}

impl Default for Places {
    fn default() -> Places {
        Places {
            all: 1024,
            reserved: 768,
            door: 256,
            own: 16,
            each_stranger: 16,
            each_known: 32,
            each_person: 64,
        }
    }
}

impl Places {
    /// For those who signed in: what the other groups leave.
    pub fn people(&self) -> usize {
        self.reserved.saturating_sub(self.door + self.own)
    }
}

/// How long an address counts as known after a sign-in, and how many are kept:
/// of everyone, and of one person with all their agents. Whoever holds a token
/// can sign in from anywhere, so without the last one it would open the door
/// to as many addresses as they have.
const KNOWN_FOR: Duration = Duration::from_secs(24 * 3600);
const KNOWN: usize = 10_000;
const KNOWN_OF_ONE: usize = 16;

/// Whose place a connection has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Group {
    Stranger,
    Door,
    Own,
    Person(i64),
}

#[derive(Default)]
struct Inside {
    strangers: usize,
    door: usize,
    own: usize,
    people: usize,
    /// Of strangers and at the door.
    from: HashMap<Key, usize>,
    persons: HashMap<i64, usize>,
    /// When someone last signed in from an address, and who.
    known: HashMap<Key, (Instant, i64)>,
}

/// Counts connections.
pub struct Gate {
    places: Places,
    inside: Mutex<Inside>,
}

/// One connection's place; given back when dropped.
pub struct Pass {
    gate: Arc<Gate>,
    from: Origin,
    group: Mutex<Group>,
}

/// Where a connection comes from: its address, and for IPv6 the /48 as well,
/// since one site has all of that.
#[derive(Clone, Copy)]
struct Origin {
    address: Key,
    network: Option<Key>,
    /// This machine. It has millions of addresses, which count as one.
    own: bool,
}

impl Origin {
    fn of(ip: IpAddr) -> Origin {
        let own = ip.to_canonical().is_loopback();
        let [address, network] = places(if own { Ipv4Addr::LOCALHOST.into() } else { ip });
        Origin {
            // Every address has one; the rest is never used.
            address: address.unwrap_or(Key::Address(0)),
            network,
            own,
        }
    }

    fn keys(self) -> impl Iterator<Item = Key> {
        [Some(self.address), self.network].into_iter().flatten()
    }
}

fn add<K: Hash + Eq>(m: &mut HashMap<K, usize>, k: K) {
    *m.entry(k).or_default() += 1;
}

fn sub<K: Hash + Eq>(m: &mut HashMap<K, usize>, k: K) {
    if let Some(n) = m.get_mut(&k) {
        *n -= 1;
        if *n == 0 {
            m.remove(&k);
        }
    }
}

impl Inside {
    /// Notes a sign-in, and forgets the oldest one there is no room for.
    fn note(&mut self, from: Key, person: i64, now: Instant) {
        self.known.insert(from, (now, person));
        self.known.retain(|_, (t, _)| is_lately(*t, now));
        let theirs = self.known.values().filter(|(_, p)| *p == person).count();
        let all = self.known.len();
        let may_go = |p: i64| all > KNOWN || theirs > KNOWN_OF_ONE && p == person;
        let of = self.known.iter().filter(|(_, (_, p))| may_go(*p));
        if let Some(k) = of.min_by_key(|(_, (t, _))| *t).map(|(k, _)| *k) {
            self.known.remove(&k);
        }
    }

    fn enter(&mut self, g: Group, from: Origin) {
        match g {
            Group::Stranger => self.strangers += 1,
            Group::Door => self.door += 1,
            Group::Own => self.own += 1,
            Group::Person(p) => {
                self.people += 1;
                add(&mut self.persons, p);
            }
        }
        if matches!(g, Group::Stranger | Group::Door) {
            from.keys().for_each(|k| add(&mut self.from, k));
        }
    }

    fn leave(&mut self, g: Group, from: Origin) {
        match g {
            Group::Stranger => self.strangers -= 1,
            Group::Door => self.door -= 1,
            Group::Own => self.own -= 1,
            Group::Person(p) => {
                self.people -= 1;
                sub(&mut self.persons, p);
            }
        }
        if matches!(g, Group::Stranger | Group::Door) {
            from.keys().for_each(|k| sub(&mut self.from, k));
        }
    }
}

fn is_lately(t: Instant, now: Instant) -> bool {
    now.saturating_duration_since(t) < KNOWN_FOR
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

    /// A place for a connection from `ip`, if there is one and it does not
    /// open them too fast.
    pub fn enter(self: &Arc<Gate>, ip: IpAddr, rates: &Limiter, now: Instant) -> Option<Pass> {
        let (from, p) = (Origin::of(ip), &self.places);
        let mut i = self.inside();
        let known = from.own
            || i.known
                .get(&from.address)
                .is_some_and(|(t, _)| is_lately(*t, now));
        let (group, each, left) = if known {
            (Group::Door, p.each_known, i.door < p.door)
        } else {
            let strangers = p.all.saturating_sub(p.reserved);
            (Group::Stranger, p.each_stranger, i.strangers < strangers)
        };
        let of = |k: &Key| i.from.get(k).copied().unwrap_or(0);
        let may = left
            && of(&from.address) < each
            // Looser: some providers give one /48 to many customers.
            && from.network.is_none_or(|n| of(&n) < 2 * each);
        let group = if may {
            group
        } else if from.own && i.own < p.own {
            Group::Own
        } else {
            return None;
        };
        // Last, so that one there is no place for uses nothing up.
        rates.take(now, &arrival(ip, known)).ok()?;
        i.enter(group, from);
        drop(i);
        Some(Pass {
            gate: self.clone(),
            from,
            group: Mutex::new(group),
        })
    }

    /// Connections now: all, and those of strangers.
    pub fn count(&self) -> (usize, usize) {
        let i = self.inside();
        (i.strangers + i.door + i.own + i.people, i.strangers)
    }
}

impl Pass {
    /// `person`, or an agent of theirs, signed in on this connection. It
    /// moves to a place for people. `false`: there is none left, or this
    /// person has as many as one may.
    pub fn welcome(&self, person: i64, now: Instant) -> bool {
        let p = &self.gate.places;
        let mut i = self.gate.inside();
        i.note(self.from.address, person, now);
        let mut group = self.group.lock().unwrap_or_else(PoisonError::into_inner);
        let has = i.persons.get(&person).copied().unwrap_or(0);
        let next = if i.people < p.people() && has < p.each_person {
            Group::Person(person)
        } else if *group == Group::Own || self.from.own && i.own < p.own {
            Group::Own
        } else {
            return false;
        };
        i.leave(*group, self.from);
        i.enter(next, self.from);
        *group = next;
        true
    }
}

impl Drop for Pass {
    fn drop(&mut self) {
        let group = *self.group.lock().unwrap_or_else(PoisonError::into_inner);
        self.gate.inside().leave(group, self.from);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Rates;

    /// Lets one in without any limit on how fast they come.
    fn enter(g: &Arc<Gate>, ip: IpAddr) -> Option<Pass> {
        g.enter(ip, &Limiter::new(Rates::default(), 9), Instant::now())
    }

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([192, 0, 2, n])
    }

    fn small() -> Arc<Gate> {
        Gate::new(places_of(4))
    }

    fn places_of(each_known: usize) -> Places {
        Places {
            all: 24,
            reserved: 20,
            door: 8,
            own: 2,
            each_stranger: 2,
            each_known,
            each_person: 5,
        }
    }

    /// As many as get in from `ip` before someone signs in.
    fn many(g: &Arc<Gate>, ip: IpAddr) -> Vec<Pass> {
        (0..99).filter_map(|_| enter(g, ip)).collect()
    }

    #[test]
    fn t241_strangers_never_take_the_reserved_places() {
        let g = small();
        let me = enter(&g, ip(1)).unwrap();
        assert!(me.welcome(1, Instant::now()));
        let flood: Vec<_> = (10..200).filter_map(|n| enter(&g, ip(n))).collect();
        assert_eq!(flood.len(), 4);
        let mine = many(&g, ip(1));
        assert_eq!(mine.len(), 4, "a known address");
        assert_eq!(g.count(), (9, 4));
        drop(flood);
        let one = many(&g, ip(9));
        assert_eq!(one.len(), 2, "one stranger");
        drop((one, mine, me));
        assert_eq!(g.count(), (0, 0));
        let i = g.inside();
        assert!(
            i.from.is_empty() && i.persons.is_empty(),
            "nothing is remembered"
        );
    }

    #[test]
    fn t241_known_addresses_never_take_the_places_of_people() {
        let g = small();
        // Nobody stays signed in, so all of these are at the door.
        for n in 1..=9 {
            assert!(
                enter(&g, ip(n))
                    .unwrap()
                    .welcome(i64::from(n), Instant::now())
            );
        }
        let inside = enter(&g, ip(9)).unwrap();
        assert!(
            inside.welcome(9, Instant::now()),
            "someone was here before the flood"
        );
        let late = enter(&g, ip(8)).unwrap();
        let flood: Vec<_> = (1..=9).flat_map(|n| many(&g, ip(n))).collect();
        assert_eq!(flood.len(), 7, "the door is full");
        // This machine has its own, and is one address however it writes it.
        let own: Vec<_> = ["127.0.0.1", "127.9.9.9", "::1", "::ffff:127.0.0.1"]
            .iter()
            .flat_map(|a| many(&g, a.parse().unwrap()))
            .collect();
        assert_eq!(own.len(), 2);
        assert!(
            late.welcome(8, Instant::now()),
            "and people still have places"
        );
        drop(flood);
        let own2: Vec<_> = (1..=9)
            .flat_map(|n| many(&g, IpAddr::from([127, 0, 0, n])))
            .collect();
        assert_eq!(own2.len(), 4, "like one known address");
    }

    #[test]
    fn t241_one_person_never_takes_the_places_of_others() {
        let g = small();
        let mut kept = Vec::new();
        // Origin many addresses, and by whatever agents.
        for n in 1..=20 {
            let p = enter(&g, ip(n)).unwrap();
            if p.welcome(1, Instant::now()) {
                kept.push(p);
            }
        }
        assert_eq!(kept.len(), 5);
        for n in 21..=60 {
            let p = enter(&g, ip(n)).unwrap();
            if p.welcome(i64::from(n), Instant::now()) {
                kept.push(p);
            }
        }
        assert_eq!(kept.len(), 10, "all places for people");
        let own = enter(&g, "127.0.0.1".parse().unwrap()).unwrap();
        assert!(
            own.welcome(1, Instant::now()),
            "and on this machine one still gets in"
        );
        drop(kept.pop());
        assert!(enter(&g, ip(99)).unwrap().welcome(99, Instant::now()));
        drop((kept, own));
        assert_eq!(g.count(), (0, 0));
    }

    #[test]
    fn t241_one_site_with_many_ipv6_networks_is_a_few_addresses() {
        let g = Gate::new(places_of(2));
        let site = |n: u16| IpAddr::from([0x2001, 0xdb8, 7, n, 0, 0, 0, 1]);
        for n in 0..9 {
            assert!(enter(&g, site(n)).unwrap().welcome(1, Instant::now()));
        }
        let all: Vec<_> = (0..9).filter_map(|n| enter(&g, site(n))).collect();
        assert_eq!(all.len(), 4, "twice what one address gets");
    }

    /// Opened and closed again at once they never fill a place, but each
    /// costs the host a handshake.
    #[test]
    fn t241_connections_that_come_too_fast_are_turned_away() {
        let (g, l) = (
            Gate::new(Places::default()),
            Limiter::new(Rates::default(), 1000),
        );
        let t0 = Instant::now();
        let came = |ip: IpAddr, t: Instant| (0..999).filter_map(|_| g.enter(ip, &l, t)).count();
        assert_eq!(came(ip(1), t0), 20, "a stranger");
        assert_eq!(came("127.0.0.1".parse().unwrap(), t0), 200, "this machine");
        let t0 = t0 + Duration::from_secs(5);
        assert_eq!(came(ip(1), t0), 5, "a stranger again");
        // From however many addresses, together they get so many.
        let many: usize = (2..=255).map(|n| came(ip(n), t0)).sum();
        assert_eq!(many, 200 - 5);
        // Where someone signed in it goes on, whatever strangers do.
        let t1 = t0 + Duration::from_secs(1);
        let me = g.enter(ip(9), &Limiter::new(Rates::default(), 9), t1);
        assert!(me.unwrap().welcome(1, t1));
        assert_eq!(came(ip(200), t1), 20);
        let many: usize = (100..=255).map(|n| came(ip(n), t1)).sum();
        assert_eq!(many, 30, "what came back in a second");
        assert_eq!(came(ip(9), t1), 200);
        let own = came("127.0.0.1".parse().unwrap(), t1);
        assert_eq!(own, 6 * 20, "nor do those share anything");
        // One there is no place for uses nothing up.
        let full = Gate::new(Places {
            each_stranger: 0,
            ..Places::default()
        });
        let l = Limiter::new(Rates::default(), 1000);
        assert!((0..99).all(|_| full.enter(ip(1), &l, t0).is_none()));
        assert_eq!((0..99).filter_map(|_| g.enter(ip(1), &l, t0)).count(), 20);
    }

    #[test]
    fn t241_a_sign_in_opens_the_door_for_a_day_and_to_few_addresses() {
        let (g, t0) = (small(), Instant::now());
        let sign_in = |n: u8, person: i64, t: Instant| {
            let l = Limiter::new(Rates::default(), 9);
            assert!(g.enter(ip(n), &l, t).unwrap().welcome(person, t));
        };
        let is_known = |n: u8, t: Instant| {
            let l = Limiter::new(Rates::default(), 9);
            let one = g.enter(ip(n), &l, t).unwrap();
            *one.group.lock().unwrap() == Group::Door
        };
        let at = |secs: u64| t0 + Duration::from_secs(secs);
        sign_in(200, 2, t0);
        // One token, used from everywhere, does not make everywhere known.
        for n in 1..=100 {
            sign_in(n, 1, at(u64::from(n)));
        }
        let known: Vec<u8> = (1..=100).filter(|n| is_known(*n, at(101))).collect();
        assert_eq!(known, (85..=100).collect::<Vec<_>>(), "the last sixteen");
        assert!(is_known(200, at(101)), "nor does it cost others theirs");
        // Each sign-in counts for a day.
        const DAY: u64 = 24 * 3600;
        assert!(is_known(200, at(DAY - 1)));
        assert!(!is_known(200, at(DAY)));
        sign_in(100, 1, at(DAY));
        assert!(is_known(100, at(2 * DAY - 1)));
        assert_eq!(g.inside().known.len(), 16, "nor is it kept for longer");
        sign_in(100, 1, at(2 * DAY + 50));
        assert_eq!(g.inside().known.len(), 1);
    }
}
