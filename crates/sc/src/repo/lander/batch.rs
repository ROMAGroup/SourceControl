//! Several entries at once: tested together, and in several places at a
//! time, so that a line of many costs little more than one.
//!
//! What waits is merged into a chain, each on top of the one before:
//! `main+1`, `main+1+2`, `main+1+2+3`. A chain's state that passes lands
//! with everything in it, as one merge. When a state fails, one of the
//! entries that came in since the last good state is why; it is found by
//! testing states in between, and blamed as if it had been tested alone.
//! An entry that needs care (approved, failed before, changing the rules) is
//! never part of a chain: [`Lander::attempt`] takes it.

use super::*;
use std::sync::mpsc::RecvTimeoutError;
use std::time::Instant;

/// Most landings that are looked through for what a change clashes with.
const MOST_LANDINGS: usize = 64;

/// The search for what a change that was sent back clashes with.
pub(super) struct Search {
    entry: u64,
    /// The branch's commit it failed on: what landed later is not why.
    failed_on: String,
    /// What landed up to there since it began, oldest first.
    landings: Vec<String>,
    at: Look,
}

/// What a [`Search`] tests next.
enum Look {
    /// The change by itself.
    Itself,
    /// It failed by itself: where it started from.
    Start,
    /// It passes with so many of the landings, and fails with so many.
    Between(usize, usize),
}

/// What a [`Search`] found.
enum Found {
    /// It fails by itself.
    Itself,
    /// So does what it started from.
    Start,
    /// It fails with this landing, and with nothing before it.
    With(String),
}

/// A state of the chain, on its way.
struct Lane {
    /// How many entries are in it.
    upto: usize,
    /// The branch, and what each of them makes of it.
    states: Vec<String>,
    limits: Arc<CheckLimits>,
}

impl Lander {
    /// Tries what waits together. `None`: the next in line is one to try
    /// alone, or nothing can be tried.
    pub(super) fn together(
        &mut self,
        line: &[Queued],
        tip: &str,
        waits: &mut Option<String>,
    ) -> Result<Option<Step>> {
        if !line.iter().any(|e| self.suspects.contains(&e.id)) {
            self.suspects.clear();
        }
        if self.suspects.is_empty() {
            // What failed is only good for one search: the cause may have
            // been outside.
            self.bad.clear();
        }
        self.alone.retain(|id| line.iter().any(|e| e.id == *id));
        let mut chain = self.chain(line, tip, waits)?;
        if chain.is_empty() && !self.suspects.is_empty() {
            // All of them wait for something: that ends the search.
            self.suspects.clear();
            self.bad.clear();
            chain = self.chain(line, tip, waits)?;
        }
        let n = chain.len();
        if n == 0 || (n == 1 && self.suspects.is_empty()) {
            return Ok(None);
        }
        self.tried_now = chain.iter().map(|c| c.0.clone()).collect();
        let mut found: Vec<(usize, Option<bool>)> = Vec::new();
        let mut run = Vec::new();
        for k in self.points(n) {
            let state = self.state_of(&chain[k - 1].1)?;
            let passed = self.passed.contains(&self.judged(&chain[k - 1].1)?);
            let known = match (passed, self.bad.contains_key(&state)) {
                (true, _) => Some(true),
                (_, true) => Some(false),
                _ => {
                    run.push(k);
                    None
                }
            };
            found.push((k, known));
        }
        // The whole of what is looked through failed before; that is why.
        let whole = self.state_of(&chain[n - 1].1)?;
        if !self.suspects.is_empty() && self.bad.contains_key(&whole) {
            found.push((n, Some(false)));
        }
        if !run.is_empty() {
            let Some(chain_now) = self.say_trying(&chain)? else {
                return Ok(Some(Step::Again {
                    what: "the line changed; starting over".into(),
                }));
            };
            for (k, tested) in self.run_lanes(chain_now, tip, &run)? {
                let state = self.state_of(&chain[k - 1].1)?;
                let ok = match tested {
                    Ok(Tested::Passed) => {
                        self.good.insert(state);
                        self.passed.insert(self.judged(&chain[k - 1].1)?);
                        true
                    }
                    Ok(Tested::Failed(check, said)) => {
                        self.bad.insert(state, Some((check, said)));
                        false
                    }
                    // Whoever it is about is tried alone, where this has its
                    // own way.
                    Ok(Tested::NeedsPerson(_)) => {
                        self.bad.insert(state, None);
                        false
                    }
                    Err(RepoError::Stopped) => continue,
                    Err(err) if err.computers().is_some() => return Err(err),
                    Err(_) => {
                        self.bad.insert(state, None);
                        false
                    }
                };
                for f in found.iter_mut().filter(|f| f.0 == k) {
                    f.1 = Some(ok);
                }
            }
            self.go_on()?;
        }
        let entries: Vec<Queued> = chain.iter().map(|c| c.0.clone()).collect();
        let ids = |r: std::ops::Range<usize>| entries[r].iter().map(|e| e.id).collect();
        let passed = found.iter().filter(|f| f.1 == Some(true)).map(|f| f.0);
        let passed = passed.max().unwrap_or(0);
        let failed = found.iter().filter(|f| f.1 == Some(false) && f.0 > passed);
        let failed = failed.map(|f| f.0).min();
        let left = failed.map_or_else(HashSet::new, |f| ids(passed..f));
        if passed > 0 {
            self.suspects.clear();
            let (these, commit) = (&entries[..passed], &chain[passed - 1].1);
            return match self.land_all(these, commit, tip)? {
                Ok(step) => {
                    // Only what comes after what landed: were they still in
                    // line, those behind them would go first.
                    if matches!(step, Step::Landed { .. }) {
                        self.suspects = left;
                    }
                    Ok(Some(step))
                }
                // The rules, or the merge, refuse the lot: one by one it
                // shows which.
                Err(_) => {
                    self.reset(tip)?;
                    self.seen.clear();
                    self.alone.extend(these.iter().map(|e| e.id));
                    Ok(Some(Step::Again {
                        what: format!("{} are tried one by one", names(these)),
                    }))
                }
            };
        }
        self.suspects = left;
        let Some(failed) = failed else {
            return Ok(Some(Step::Again {
                what: "the line changed while it was being tested".into(),
            }));
        };
        if failed > 1 {
            return Ok(Some(Step::Again {
                what: format!(
                    "one of {} breaks {}; looking for it",
                    names(&entries[..failed]),
                    self.opts.onto
                ),
            }));
        }
        // On a good state, with this one alone: it.
        let e = &entries[0];
        self.suspects.clear();
        let state = self.state_of(&chain[0].1)?;
        match self.bad.remove(&state).flatten() {
            Some((check, said)) => {
                self.failures.insert(state, check.clone());
                self.blame(e, tip, false, check, &said).map(Some)
            }
            None => {
                self.alone.insert(e.id);
                Ok(Some(Step::Again {
                    what: format!("{} is tried alone", e.name()),
                }))
            }
        }
    }

    /// Merges what can be tried together, each onto the one before. Each
    /// comes with the state it gives.
    fn chain(
        &mut self,
        line: &[Queued],
        tip: &str,
        waits: &mut Option<String>,
    ) -> Result<Vec<(Queued, String)>> {
        let most = match self.suspects.is_empty() {
            true => self.opts.batch.saturating_mul(self.opts.lanes),
            false => self.suspects.len(),
        };
        let mut chain: Vec<(Queued, String)> = Vec::new();
        for e in line {
            if chain.len() >= most {
                break;
            }
            if !self.suspects.is_empty() && !self.suspects.contains(&e.id) {
                continue;
            }
            // One that failed, or whose branch moves while it is tested, would
            // only hold up others.
            let restless = self.restless.iter().any(|by| same_holder(by, &e.by));
            let trouble = e.failed > 0 || e.moves || e.interrupted > 0;
            let alone = trouble || restless || self.alone.contains(&e.id);
            match self.ready(e, tip) {
                Ok(Ready::Not(b)) => {
                    self.waits(e, b, waits)?;
                    continue;
                }
                Ok(Ready::Yes { approved: false }) if !alone => {}
                // In its turn, by itself.
                _ => break,
            }
            let before = chain.last().map_or(tip, |c| c.1.as_str()).to_string();
            match self.combine(e, &before) {
                Ok(Ok(c))
                    if self.tested_whole(&c, &before)?
                        && !self.touches_new_tests(&c, &before, tip)? =>
                {
                    let mut e = e.clone();
                    if e.blocked.is_some() {
                        match self.update(&e, "unblocked", |e, _| e.blocked = None)? {
                            Some(now) => e = now,
                            None => break,
                        }
                    }
                    chain.push((e, c))
                }
                // It conflicts with one ahead of it, which may not land.
                Ok(Err(_)) if before != tip => continue,
                _ => break,
            }
        }
        Ok(chain)
    }

    /// Names a commit with the rules it is judged by.
    fn judged(&self, commit: &str) -> Result<String> {
        Ok(format!("{commit} {}", self.rules_of(commit)?))
    }

    /// Whether what `commit` changes since `before` weakens or edits tests
    /// that only came in with the changes ahead of it in the chain. Judged
    /// against the branch, as an entry is, that would go unseen.
    fn touches_new_tests(&self, commit: &str, before: &str, tip: &str) -> Result<bool> {
        if before == tip {
            return Ok(false);
        }
        let (b, v) = (&self.bench, self.v.as_ref());
        let gov = b.branch_rules(&self.opts.onto, Some(tip), v)?;
        let (old, mid, new) = (
            b.snapshot(tip, v)?,
            b.snapshot(before, v)?,
            b.snapshot(commit, v)?,
        );
        let key = |s: &Snapshot, p: &str| s.get(p).map(|e| e.key.clone());
        let ahead = |p: &str| key(&old, p) != key(&mid, p);
        let test = |c: &Change| test_side(&gov, &c.path);
        let edits = diff_snapshots(&mid, &new);
        if edits.iter().any(|c| ahead(&c.path) && test(c)) {
            return Ok(true);
        }
        // Tests inside other files, and protected paths.
        let guarded = b.guarded(&gov, &mid, &new, v);
        Ok(guarded.iter().any(|c| ahead(&c.path)))
    }

    /// Which states of a chain of `n` to test: evenly spread up to its end
    /// (the largest that passes lands), or, while looking for a culprit in a
    /// chain whose end failed, in between.
    fn points(&self, n: usize) -> Vec<usize> {
        let lanes = self.opts.lanes.max(1);
        let parts = lanes + usize::from(!self.suspects.is_empty());
        let mut at: Vec<usize> = (1..=lanes).map(|i| (i * n).div_ceil(parts)).collect();
        at.dedup();
        at
    }

    /// Notes that these are being tried. `None`: one changed meanwhile.
    pub(super) fn say_trying<'a>(
        &mut self,
        chain: &'a [(Queued, String)],
    ) -> Result<Option<&'a [(Queued, String)]>> {
        let r = self.change(|t, out| {
            for (e, _) in chain {
                let Some(now) = t.entry(e.id).filter(|now| still(now, e)) else {
                    out.clear();
                    return Ok(None);
                };
                if !now.begun {
                    let mut e = now.clone();
                    e.begun = true;
                    out.push(event("trying", &e));
                }
            }
            Ok(Some(chain))
        });
        let chain = r?;
        for (e, _) in chain.unwrap_or_default() {
            self.begun.insert(e.id, e.commit.clone());
        }
        Ok(chain)
    }

    /// Tests states of the chain at the same time. What no longer matters
    /// is stopped: those before one that passed, those after one that
    /// failed, and those with an entry that was taken out meanwhile. Gives
    /// what ran to its end.
    fn run_lanes(
        &self,
        chain: &[(Queued, String)],
        tip: &str,
        upto: &[usize],
    ) -> Result<Vec<(usize, Result<Tested>)>> {
        {
            let mut l = self.live.lock().expect("live");
            let one = |k: &usize| Trying {
                entries: chain[..*k].iter().map(|c| c.0.id).collect(),
                check: String::new(),
                since: now(),
            };
            l.trying = upto.iter().map(one).collect();
            self.teller.tell(&l);
        }
        let lanes: Vec<Lane> = (upto.iter().enumerate())
            .map(|(i, k)| Lane {
                upto: *k,
                states: std::iter::once(tip.to_string())
                    .chain(chain[..*k].iter().map(|c| c.1.clone()))
                    .collect(),
                limits: self.lane_limits(i),
            })
            .collect();
        let stop = |which: &dyn Fn(&Lane) -> bool| {
            for l in lanes.iter().filter(|l| which(l)) {
                l.limits.stop.store(true, Relaxed);
            }
        };
        let (onto, by, v) = (&self.opts.onto, &self.by, self.v.as_ref());
        let runner = self.runner.as_ref().map(|(n, k)| (n.as_str(), k));
        let (root, hub) = (&self.bench.root, &self.hub.root);
        let mut out = Vec::new();
        std::thread::scope(|s| -> Result<()> {
            let (tx, rx) = std::sync::mpsc::channel();
            for l in &lanes {
                let tx = tx.clone();
                s.spawn(move || {
                    let r = Repo::open(root).and_then(|mut b| {
                        b.limits = Some(l.limits.clone());
                        let tested = test_on(
                            &b,
                            &Repo::open(hub)?,
                            &l.states[l.upto],
                            onto,
                            runner,
                            by,
                            v,
                        )?;
                        if matches!(tested, Tested::Passed)
                            && !b.keeps_new_tests(&l.states, onto, v)?
                        {
                            return Ok(Tested::NeedsPerson(vec![]));
                        }
                        Ok(tested)
                    });
                    let _ = tx.send((l.upto, r));
                });
            }
            drop(tx);
            let mut looked = Instant::now();
            loop {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok((k, r)) => {
                        match &r {
                            Ok(Tested::Passed) => stop(&|l| l.upto < k),
                            Err(RepoError::Stopped) => {}
                            _ => stop(&|l| l.upto > k),
                        }
                        out.push((k, r));
                    }
                    Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {}
                }
                if self.limits.stop.load(Relaxed) {
                    stop(&|_| true);
                } else if looked.elapsed() > self.now_and_then() {
                    looked = Instant::now();
                    // (One that cannot be looked at now is looked at again
                    // before anything lands.)
                    if let Some(t) = self.line_now() {
                        let paused = t.pause(onto).is_some();
                        let gone = |e: &Queued| !t.entry(e.id).is_some_and(|now| still(now, e));
                        let first = chain.iter().position(|c| gone(&c.0));
                        stop(&|l| paused || first.is_some_and(|i| l.upto > i));
                    }
                }
            }
            Ok(())
        })?;
        self.show(None);
        Ok(out)
    }

    /// How often the line is looked at while tests run.
    fn now_and_then(&self) -> Duration {
        match self.far {
            Some(_) => Duration::from_secs(10),
            None => Duration::from_millis(500),
        }
    }

    /// The line as it is now, if that can be told. (Out of reach is no reason
    /// to stop a test: it is asked again before anything lands.)
    fn line_now(&self) -> Option<Table> {
        if let Some(far) = &self.far {
            far.refresh(&self.hub).ok()?;
        }
        self.hub.read_queue().ok()
    }

    /// Limits of one lane: the lander's own, with a stop of its own.
    fn lane_limits(&self, lane: usize) -> Arc<CheckLimits> {
        let (shown, tell) = (self.live.clone(), self.teller.clone());
        Arc::new(CheckLimits {
            each: self.opts.check_limit,
            stop: AtomicBool::new(false),
            scratch: self.limits.scratch.clone(),
            walls: self.limits.walls.clone(),
            started: Box::new(move |check| {
                let mut l = shown.lock().expect("live");
                if let Some(t) = l.trying.get_mut(lane) {
                    (t.check, t.since) = (check.to_string(), now());
                }
                tell.tell(&l);
            }),
            last: std::sync::Mutex::new(None),
        })
    }

    // ---- when the line or the bench does not hold still ----

    /// Remembers who took out or replaced a change that was being tested with
    /// others: that throws their test away too, so it is not theirs to risk
    /// again.
    pub(super) fn note_restless(&mut self, table: &Table, line: &[Queued]) {
        for was in std::mem::take(&mut self.tried_now) {
            let done = |s| matches!(s, QueueState::Landed | QueueState::SentBack);
            let ended = table.entry(was.id).is_some_and(|now| done(now.state));
            let held = |by: &By| same_holder(by, &was.by);
            if !ended && !line.iter().any(|now| still(now, &was)) && !self.restless.iter().any(held)
            {
                self.restless.push(was.by);
            }
        }
    }

    /// Something other than a check went wrong while several were tried, so
    /// it cannot be told whose fault it is: by itself each is judged
    /// ([`Lander::trouble`]).
    pub(super) fn trouble_together(&mut self, tip: &str, err: RepoError) -> Result<Step> {
        self.show(None);
        let these = std::mem::take(&mut self.tried_now);
        let told = |l: &Lander| l.go_on().is_err() || l.shared_fault.get();
        let stopped = told(self) || matches!(err, RepoError::Stopped);
        let computer = err.computers();
        if stopped || these.is_empty() || computer.is_some() || self.sound(tip).is_err() {
            // The next lander takes each by itself: it may be one's doing.
            match stopped || told(self) {
                true => self.put_down("not-tested", |e, _| e.begun = false),
                false => self.put_down("not-tested", Queued::interrupt),
            }
            self.go_on()?;
            return Err(match computer {
                Some(why) if !these.is_empty() => {
                    RepoError::Computer(format!("{why}, while {} were tested", names(&these)))
                }
                _ => err,
            });
        }
        self.suspects.clear();
        self.alone.extend(these.iter().map(|e| e.id));
        Ok(Step::Again {
            what: format!("{} are tried one by one", names(&these)),
        })
    }

    // ---- why it broke ----

    /// While nothing waits: finds out what a change that was sent back
    /// clashes with, since "it passes on my side" is what its author will
    /// say. One test at a time, and none goes on when there is work.
    pub(super) fn explain(&mut self, tip: &str, line: &[Queued]) -> Result<Option<Step>> {
        let (e, mut search) = loop {
            let table = self.shared(self.hub.read_queue())?;
            let (s, new) = match self.search.take() {
                Some(s) => (s, false),
                None => {
                    let next = table.unexplained(&self.opts.onto, &self.given_up);
                    let Some((entry, failed_on)) = next else {
                        return Ok(None);
                    };
                    let s = Search {
                        entry,
                        failed_on,
                        landings: vec![],
                        at: Look::Itself,
                    };
                    (s, true)
                }
            };
            let Some(e) = table.entry(s.entry).filter(|e| e.why.is_some()) else {
                continue;
            };
            // It tests that again, on what is named there: only what whoever
            // signed for may, on this branch's own past.
            let ours = self.hub.is_ancestor(&s.failed_on, tip)?;
            if !ours || self.not_allowed(e, tip)?.is_some() {
                self.given_up.insert(e.id);
                continue;
            }
            // Written down before it runs: a search that takes the lander
            // with it is not begun again by the next one.
            if new {
                self.note_search(e, "explaining", None)?;
            }
            break (e.clone(), s);
        };
        // Its fault or not, this is only a service: no error of it counts.
        let found = self.look(&e, &mut search, line);
        self.show(None);
        self.go_on()?;
        self.reset(tip)?;
        let found = match found {
            Ok(Some(found)) => found,
            // To be gone on with, or stopped by something to do.
            Ok(None) | Err(RepoError::Stopped) => {
                self.search = Some(search);
                return Ok(Some(Step::Again {
                    what: format!("looking for what {} clashes with", e.name()),
                }));
            }
            Err(_) => {
                self.given_up.insert(e.id);
                return Ok(Some(Step::Again {
                    what: format!("what {} clashes with could not be found", e.name()),
                }));
            }
        };
        let (said, clash) = self.tell(&e, found)?;
        let r = self.change(|t, out| {
            if let Some(now) = t
                .entry(e.id)
                .filter(|n| n.state == QueueState::SentBack && n.commit == e.commit)
                && let Some(why) = &now.why
            {
                let mut e = now.clone();
                e.why = Some(Why {
                    summary: format!("{said} {}", why.summary),
                    clash: clash.clone(),
                    failed_on: None,
                    ..why.clone()
                });
                out.push(event("explained", &e));
            }
            Ok(())
        });
        r?;
        Ok(Some(Step::Again {
            what: format!("{}: {said}", e.name()),
        }))
    }

    /// Whether what `e` clashes with is still to be found: it failed on that
    /// commit of the branch.
    fn note_search(&self, e: &Queued, action: &str, failed_on: Option<&str>) -> Result<()> {
        self.change(|t, out| {
            let same = |n: &&Queued| n.state == QueueState::SentBack && n.commit == e.commit;
            if let Some(now) = t.entry(e.id).filter(same) {
                let mut e = now.clone();
                if let Some(why) = &mut e.why {
                    why.failed_on = failed_on.map(String::from);
                    out.push(event(action, &e));
                }
            }
            Ok(())
        })
    }

    /// A lander that ends as it should leaves the search to the next one.
    pub(super) fn put_down_search(&mut self) {
        let Some(s) = self.search.take() else { return };
        let e = self.hub.read_queue().map(|t| t.entry(s.entry).cloned());
        if let Ok(Some(e)) = e {
            let _ = self.note_search(&e, "not-explained", Some(&s.failed_on));
        }
    }

    /// What was found, in words and as data.
    fn tell(&self, e: &Queued, found: Found) -> Result<(String, Option<Clash>)> {
        let onto = &self.opts.onto;
        Ok(match found {
            Found::Itself => (
                "It fails by itself too, without anything that landed since it began.".into(),
                Some(Clash::default()),
            ),
            Found::Start => (
                format!(
                    "By itself it fails as well, but so does the {onto} it started from, so that says little about it."
                ),
                None,
            ),
            Found::With(by) => {
                let table = self.shared(self.hub.read_queue())?;
                let entries = table.landed_by(&onto_only(&self.bench, &by)?);
                let name = |i: &u64| {
                    table.entry(*i).map_or(format!("#{i}"), |x| {
                        let what = if x.title.is_empty() { &x.branch } else { &x.title };
                        format!("#{i} {what}")
                    })
                };
                let with = match entries.is_empty() {
                    true => format!("what {} brought", &by[..12]),
                    false => {
                        let all: Vec<String> = entries.iter().map(name).collect();
                        all.join(", ")
                    }
                };
                (
                    format!(
                        "It works by itself, but not together with {with}, which landed first."
                    ),
                    Some(Clash {
                        landed_as: Some(by),
                        entries,
                    }),
                )
            }
        })
        .map(|(said, clash)| (self.hidden_names(&e.commit).text(said, onto), clash))
    }

    /// The next test for the first landing, since `e` began, with which `e`
    /// fails. `None`: there is more to look at.
    fn look(&mut self, e: &Queued, s: &mut Search, line: &[Queued]) -> Result<Option<Found>> {
        if s.landings.is_empty() {
            s.landings = self.landings(e, &s.failed_on)?;
            // It has all that landed, so it failed as it is.
            if s.landings.is_empty() {
                return Ok(Some(Found::Itself));
            }
        }
        match s.at {
            Look::Itself => {
                s.at = match self.passes(e, None, line)? {
                    // It passes with none of them, and failed with all.
                    true => Look::Between(0, s.landings.len()),
                    false => Look::Start,
                };
            }
            Look::Start => {
                let from = self.bench.merge_base(&s.failed_on, &e.commit)?;
                let fails = match from {
                    Some(c) if self.good.contains(&self.state_of(&c)?) => false,
                    Some(c) => !self.proved(e, &c, line)?,
                    None => false,
                };
                return Ok(Some(if fails { Found::Start } else { Found::Itself }));
            }
            Look::Between(good, bad) if bad - good > 1 => {
                let mid = (good + bad) / 2;
                let on = s.landings[mid - 1].clone();
                s.at = match self.passes(e, Some(&on), line)? {
                    true => Look::Between(mid, bad),
                    false => Look::Between(good, mid),
                };
            }
            Look::Between(..) => {}
        }
        let Look::Between(good, bad) = s.at else {
            return Ok(None);
        };
        if bad - good > 1 {
            return Ok(None);
        }
        let with = s.landings[bad - 1].clone();
        let steps = self.steps_of(&with)?;
        if steps.len() < 2 {
            return Ok(Some(Found::With(with)));
        }
        s.at = Look::Between(0, steps.len());
        s.landings = steps;
        Ok(None)
    }

    /// Of a landing that brought several changes at once, the merge of each,
    /// oldest first: they were tested in that order.
    fn steps_of(&self, landing: &str) -> Result<Vec<String>> {
        let parents = self.bench.read_commit(landing)?.parents;
        let [before, last] = &parents[..] else {
            return Ok(vec![]);
        };
        let table = self.shared(self.hub.read_queue())?;
        if table.landed_by(&onto_only(&self.bench, landing)?).len() < 2 {
            return Ok(vec![]);
        }
        let mut steps = Vec::new();
        let mut at = last.clone();
        for _ in 0..MOST_LANDINGS {
            // (A change of several commits is one step.)
            if !table.landed_by(&onto_only(&self.bench, &at)?).is_empty() {
                steps.push(at.clone());
            }
            match self.bench.read_commit(&at)?.parents.into_iter().next() {
                Some(p) if p == *before => {
                    steps.reverse();
                    return Ok(steps);
                }
                Some(p) => at = p,
                None => break,
            }
        }
        Ok(vec![])
    }

    /// What landed up to `tip` since `e` began, oldest first.
    fn landings(&self, e: &Queued, tip: &str) -> Result<Vec<String>> {
        let mut landings = Vec::new();
        let mut at = Some(tip.to_string());
        while let Some(c) = at.filter(|_| landings.len() <= MOST_LANDINGS) {
            if self.bench.is_ancestor(&c, &e.commit)? {
                break;
            }
            at = self.bench.read_commit(&c)?.parents.into_iter().next();
            landings.push(c);
        }
        if landings.len() > MOST_LANDINGS {
            return Err(RepoError::Usage("too much landed to look through".into()));
        }
        landings.reverse();
        Ok(landings)
    }

    /// Whether `e` passes on top of a landing, or by itself.
    fn passes(&mut self, e: &Queued, on: Option<&str>, line: &[Queued]) -> Result<bool> {
        let commit = match on {
            None => e.commit.clone(),
            Some(on) => match self.combine(e, on)? {
                Ok(c) => c,
                Err(why) => return Err(RepoError::Usage(why.summary)),
            },
        };
        self.proved(e, &commit, line)
    }

    /// Whether `commit` passes its checks. Stopped as soon as the line is no
    /// longer `line`, or stands still.
    fn proved(&self, e: &Queued, commit: &str, line: &[Queued]) -> Result<bool> {
        self.go_on()?;
        self.show(Some(e));
        let limits = self.lane_limits(0);
        let (root, onto, v) = (&self.bench.root, &self.opts.onto, self.v.as_ref());
        let tested = std::thread::scope(|s| {
            let (tx, rx) = std::sync::mpsc::channel();
            let theirs = limits.clone();
            s.spawn(move || {
                let r = Repo::open(root).and_then(|mut b| {
                    b.limits = Some(theirs);
                    prove_on(&b, commit, onto, v)
                });
                let _ = tx.send(r);
            });
            let mut looked = Instant::now();
            loop {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(r) => return r,
                    Err(RecvTimeoutError::Disconnected) => return Err(RepoError::Stopped),
                    Err(RecvTimeoutError::Timeout) => {}
                }
                let mut work = false;
                if looked.elapsed() > self.now_and_then() {
                    looked = Instant::now();
                    let new = |now: &Queued| !line.iter().any(|was| still(now, was));
                    work = (self.line_now())
                        .is_some_and(|t| t.pause(onto).is_some() || t.line(onto).iter().any(new));
                }
                if work || self.limits.stop.load(Relaxed) {
                    limits.stop.store(true, Relaxed);
                }
            }
        });
        match tested? {
            // That says nothing about it.
            Tested::Failed(_, said) if said.ends_with(KILLED) => {
                Err(RepoError::Computer("the check was killed".into()))
            }
            t => Ok(!matches!(t, Tested::Failed(..))),
        }
    }
}

/// Whether an entry still waits as it was.
fn still(now: &Queued, was: &Queued) -> bool {
    now.state == QueueState::Waiting && now.commit == was.commit
}

/// "#1 a, #2 b".
/// What came to the branch with `landing`, and not before: of several that
/// landed in one move, each has a merge of its own.
fn onto_only(bench: &Repo, landing: &str) -> Result<HashSet<String>> {
    let before = bench.read_commit(landing)?.parents.into_iter().next();
    Ok(match before {
        Some(p) => bench.range(&p, landing)?.into_iter().collect(),
        None => HashSet::from([landing.to_string()]),
    })
}

pub(super) fn names(entries: &[Queued]) -> String {
    let all: Vec<String> = entries.iter().map(Queued::name).collect();
    all.join(", ")
}
