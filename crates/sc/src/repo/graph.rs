//! Generation numbers, so ancestry questions stop early instead of reading
//! whole histories (red-team RA-8, threat T92). Design: docs/design.md
//! ("Commit graph").
//!
//! A commit's generation is 1 for a root, else 1 + the largest of its
//! parents'. Every ancestor of a commit has a smaller generation, so a walk
//! looking for `anc` below `desc` can skip anything older than `anc`, and a
//! walk ordered newest generation first sees every descendant of a commit
//! before the commit itself.
//!
//! Generations are worked out here, on the side that asks, from the
//! commits' parents; they are never taken from commit objects, which a
//! pusher writes. They are remembered in `local/commit-graph`, one
//! `<commit> <generation> <check>` line each, where `<check>` binds the
//! two so a torn line is skipped, not misread. Every commit a walk reads is
//! checked against its parents' generations; any mismatch (a damaged or
//! edited file) drops what was remembered and the question is answered the
//! slow way, from the commits alone.

use super::{Repo, Result};
use crate::crypto;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};
use std::fs;
use std::io::Write;

/// Generations known in this process, and those not yet saved.
#[derive(Default)]
pub(super) struct Graph {
    /// Shards (first two hex digits of commit ids) already read.
    loaded: HashSet<String>,
    gens: HashMap<String, u64>,
    unsaved: Vec<(String, u64)>,
    /// Set when a check failed: the remembered numbers are not trusted for
    /// the rest of this process.
    distrusted: bool,
}

/// Largest shard read: `local/commit-graph/<ab>` holds the commits whose
/// ids start with `ab`, so a command reads only the shards its (now short)
/// walks touch, never one big file (RG2-9). 4 MiB is about 45,000 commits
/// a shard, 11 million in all. A shard past it is replaced, not appended to
/// forever (RG2-2).
const MAX_SHARD: u64 = 4 << 20;
/// Largest generation believed from the file: no history is that deep, and
/// it keeps `1 + max` far from overflow (RG2-1).
const MAX_GEN: u64 = 1 << 40;

fn check(id: &str, g: u64) -> String {
    crypto::hex(&blake3::hash(format!("sc-gen\n{id} {g}").as_bytes()).as_bytes()[..6])
}

/// A sign the remembered generations cannot be trusted.
struct Inconsistent;

/// A commit's parents with their generations, or a failed check.
type Parents = std::result::Result<(u64, Vec<(String, u64)>), Inconsistent>;

impl Repo {
    fn graph_dir(&self) -> std::path::PathBuf {
        self.dir.join("local").join("commit-graph")
    }

    fn shard_path(&self, shard: &str) -> std::path::PathBuf {
        self.graph_dir().join(shard)
    }

    /// The remembered generation of `id`, reading its shard the first time.
    fn known(&self, g: &mut Graph, id: &str) -> Option<u64> {
        if let Some(n) = g.gens.get(id) {
            return Some(*n);
        }
        let shard = id.get(..2)?;
        if g.distrusted || !g.loaded.insert(shard.to_string()) {
            return None;
        }
        if let Ok(raw) = super::read_capped(&self.shard_path(shard), MAX_SHARD) {
            for l in String::from_utf8_lossy(&raw).lines() {
                let mut it = l.split(' ');
                let (Some(c), Some(n), Some(k), None) =
                    (it.next(), it.next(), it.next(), it.next())
                else {
                    continue;
                };
                let Ok(n) = n.parse::<u64>() else { continue };
                if n > 0
                    && n <= MAX_GEN
                    && super::is_id(c)
                    && c.starts_with(shard)
                    && k == check(c, n)
                {
                    g.gens.insert(c.to_string(), n);
                }
            }
        }
        g.gens.get(id).copied()
    }

    /// The generation of `id`, working out (and remembering) those of its
    /// ancestors not known yet.
    pub(super) fn generation(&self, id: &str) -> Result<u64> {
        let mut g = self.graph.lock().expect("graph lock");
        if let Some(n) = self.known(&mut g, id) {
            return Ok(n);
        }
        // Iterative, children after parents: histories are deep.
        let mut stack = vec![(id.to_string(), false)];
        while let Some((c, parents_done)) = stack.pop() {
            if self.known(&mut g, &c).is_some() {
                continue;
            }
            let parents = self.parents_of(&c)?;
            if parents_done {
                let n = parents
                    .iter()
                    .map(|p| self.known(&mut g, p).unwrap_or(0))
                    .max()
                    .unwrap_or(0)
                    .saturating_add(1);
                g.gens.insert(c.clone(), n);
                g.unsaved.push((c, n));
            } else {
                stack.push((c, true));
                for p in parents {
                    if self.known(&mut g, &p).is_none() {
                        stack.push((p, false));
                    }
                }
            }
        }
        Ok(g.gens[id])
    }

    /// Appends the generations worked out in this process. Called while the
    /// repository lock is held, so appends never interleave. Best effort:
    /// losing them only costs time.
    pub(super) fn save_graph(&self) {
        let mut g = self.graph.lock().expect("graph lock");
        if g.unsaved.is_empty() || g.distrusted {
            return;
        }
        let mut shards: HashMap<String, String> = HashMap::new();
        for (id, n) in g.unsaved.drain(..) {
            shards
                .entry(id[..2].to_string())
                .or_default()
                .push_str(&format!("{id} {n} {}\n", check(&id, n)));
        }
        let dir = self.graph_dir();
        // An older build of this branch kept one file at this path.
        if dir.is_file() {
            let _ = fs::remove_file(&dir);
        }
        let Ok(dir) = self.inner().and_then(|d| Ok(d.make("local/commit-graph")?)) else {
            return;
        };
        for (shard, mut text) in shards {
            let path = self.shard_path(&shard);
            match fs::metadata(&path) {
                // Too big to be read: start again rather than grow forever.
                Ok(m) if m.len() > MAX_SHARD => {
                    let _ = dir.put(&shard, b"");
                }
                // A torn last line: start on a fresh line, so the new
                // entries are not glued onto it (RG2-8).
                Ok(m) if m.len() > 0 => {
                    let ends_clean = fs::File::open(&path)
                        .and_then(|mut f| {
                            use std::io::{Read, Seek, SeekFrom};
                            f.seek(SeekFrom::End(-1))?;
                            let mut b = [0u8; 1];
                            f.read_exact(&mut b)?;
                            Ok(b[0] == b'\n')
                        })
                        .unwrap_or(true);
                    if !ends_clean {
                        text.insert(0, '\n');
                    }
                }
                _ => {}
            }
            if let Ok(mut f) = dir.append(&shard) {
                let _ = f.write_all(text.as_bytes());
            }
        }
    }

    /// Forgets every remembered generation (after a failed check) so the
    /// rest of this process works from the commits alone.
    fn distrust_graph(&self) {
        let mut g = self.graph.lock().expect("graph lock");
        g.gens.clear();
        g.unsaved.clear();
        g.distrusted = true;
        // Remove it, so the next process rebuilds it instead of paying for
        // the failed check again (RG2-3). Only a cache: losing it is safe.
        let _ = fs::remove_dir_all(self.graph_dir());
    }

    /// Generation of `id`, or `Inconsistent` when a parent's generation is
    /// not smaller than its child's.
    fn checked_parents(&self, id: &str) -> Result<Parents> {
        let n = self.generation(id)?;
        let mut out = Vec::new();
        for p in self.parents_of(id)? {
            let pn = self.generation(&p)?;
            if pn >= n {
                return Ok(Err(Inconsistent));
            }
            out.push((p, pn));
        }
        Ok(Ok((n, out)))
    }

    /// Whether `anc` is `desc` or one of its ancestors, skipping every
    /// commit older (by generation) than `anc`.
    ///
    /// A "yes" is always found by walking real parent links, so it is
    /// believed. A "no" is never taken from the numbers: the walk from
    /// `desc` without generations, stopping at `anc` as before, confirms
    /// it. Checking only the two commits was not enough: one commit in the
    /// middle of a line with too low a number, and the ones above it
    /// consistent with it, gave a wrong "no" that every check passed (PR
    /// #36 review). A contradiction distrusts the file, so a tampered one
    /// cannot refuse pushes for good (RG2-4). The cost is the old walk, and
    /// only where the answer is "no": refused pushes and landings that are
    /// not fast-forwards.
    pub(super) fn is_ancestor_fast(&self, anc: &str, desc: &str) -> Result<bool> {
        match self.try_is_ancestor(anc, desc) {
            Ok(Ok(true)) => Ok(true),
            Ok(Err(Inconsistent)) => {
                self.distrust_graph();
                self.is_ancestor_walk(anc, desc)
            }
            _ => {
                let truth = self.is_ancestor_walk(anc, desc)?;
                if truth {
                    self.distrust_graph();
                }
                Ok(truth)
            }
        }
    }

    /// `is_ancestor_fast` without confirming a "no": a "yes" is still
    /// proven, but a "no" can be wrong if the file was tampered with. Only
    /// for callers that check a "no" another way: `land` compares it with
    /// the exact merge base it needs anyway.
    pub(super) fn is_ancestor_unconfirmed(&self, anc: &str, desc: &str) -> Result<bool> {
        match self.try_is_ancestor(anc, desc) {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(Inconsistent)) => {
                self.distrust_graph();
                self.is_ancestor_walk(anc, desc)
            }
            Err(_) => self.is_ancestor_walk(anc, desc),
        }
    }

    /// The walk `is_ancestor` did before generations: from `desc`, stopping
    /// as soon as it meets `anc`, never below it.
    fn is_ancestor_walk(&self, anc: &str, desc: &str) -> Result<bool> {
        let mut seen = HashSet::new();
        let mut q = std::collections::VecDeque::from([desc.to_string()]);
        while let Some(id) = q.pop_front() {
            if id == anc {
                return Ok(true);
            }
            if seen.insert(id.clone()) {
                q.extend(self.parents_of(&id)?);
            }
        }
        Ok(false)
    }

    fn try_is_ancestor(
        &self,
        anc: &str,
        desc: &str,
    ) -> Result<std::result::Result<bool, Inconsistent>> {
        if anc == desc {
            return Ok(Ok(true));
        }
        let target = self.generation(anc)?;
        if self.generation(desc)? <= target {
            return Ok(Ok(false));
        }
        let mut seen = HashSet::new();
        let mut stack = vec![desc.to_string()];
        while let Some(c) = stack.pop() {
            if c == anc {
                return Ok(Ok(true));
            }
            if !seen.insert(c.clone()) {
                continue;
            }
            let (_, parents) = match self.checked_parents(&c)? {
                Ok(x) => x,
                Err(e) => return Ok(Err(e)),
            };
            for (p, pn) in parents {
                if pn >= target {
                    stack.push(p);
                }
            }
        }
        Ok(Ok(false))
    }

    /// Commits reachable from `theirs` but not from `ours`, sorted. Paints
    /// both sides newest generation first, so a commit's marks are final
    /// when it is taken; stops once nothing reachable only from `theirs` is
    /// left to visit.
    pub(super) fn range_fast(&self, ours: &str, theirs: &str) -> Result<Vec<String>> {
        self.range_from(&[ours], &[theirs])
    }

    /// [`Repo::range_fast`], but from none of `ours`, and from any of `theirs`.
    pub(super) fn range_from(&self, ours: &[&str], theirs: &[&str]) -> Result<Vec<String>> {
        match self.try_range(ours, theirs)? {
            Ok(r) => Ok(r),
            Err(Inconsistent) => {
                self.distrust_graph();
                self.range_slow(ours, theirs)
            }
        }
    }

    /// The exact range, when it differs from `fast` (issue #46). Wrong
    /// generations can only enlarge a fast range, but an enlarged range is
    /// not harmless: an old commit taken as new can make `agent-deny`, or an
    /// approval that needs people "who wrote none of it", refuse what the
    /// true range allows. So a refusal that rests on a fast range pays for
    /// one exact walk first; only refusals pay. When the two differ the file
    /// is distrusted, like any other inconsistency, and removed.
    pub(super) fn exact_range_if_different(
        &self,
        ours: &str,
        theirs: &str,
        fast: &[String],
    ) -> Result<Option<Vec<String>>> {
        let exact = self.range_slow(&[ours], &[theirs])?;
        if exact == fast {
            return Ok(None);
        }
        self.distrust_graph();
        Ok(Some(exact))
    }

    fn try_range(
        &self,
        ours: &[&str],
        theirs: &[&str],
    ) -> Result<std::result::Result<Vec<String>, Inconsistent>> {
        const OURS: u8 = 1;
        const THEIRS: u8 = 2;
        let mut marks: HashMap<String, u8> = HashMap::new();
        let mut done: HashSet<String> = HashSet::new();
        let mut heap: BinaryHeap<(u64, String)> = BinaryHeap::new();
        // How many queued commits carry only THEIRS; the walk ends at zero.
        let mut only_theirs = 0usize;
        let ours = ours.iter().map(|id| (*id, OURS));
        for (id, m) in ours.chain(theirs.iter().map(|id| (*id, THEIRS))) {
            let e = marks.entry(id.to_string()).or_insert(0);
            let before = *e;
            *e |= m;
            if before == 0 {
                heap.push((self.generation(id)?, id.to_string()));
            }
        }
        only_theirs += marks.values().filter(|m| **m == THEIRS).count();
        let mut out = Vec::new();
        while let Some((_, c)) = heap.pop() {
            if only_theirs == 0 {
                break;
            }
            if !done.insert(c.clone()) {
                continue;
            }
            let m = marks[&c];
            if m == THEIRS {
                only_theirs -= 1;
                out.push(c.clone());
            }
            let (_, parents) = match self.checked_parents(&c)? {
                Ok(x) => x,
                Err(e) => return Ok(Err(e)),
            };
            for (p, pn) in parents {
                let e = marks.entry(p.clone()).or_insert(0);
                let before = *e;
                *e |= m;
                let after = *e;
                if before == 0 {
                    heap.push((pn, p));
                }
                if after == THEIRS && before != THEIRS {
                    only_theirs += 1;
                } else if before == THEIRS && after != THEIRS {
                    only_theirs -= 1;
                }
            }
        }
        out.sort();
        Ok(Ok(out))
    }

    /// Best common ancestor, painting both sides newest generation first.
    /// A commit marked from both sides is a candidate; everything below a
    /// candidate is stale (not best). Candidates are always real common
    /// ancestors, and the best ones are always among them, whatever the
    /// generations say; with several (criss-cross history, or generations
    /// that are wrong), those below another candidate are removed with the
    /// exact check, so an edited `commit-graph` cannot change the result.
    pub(super) fn merge_base_fast(&self, a: &str, b: &str) -> Result<Option<String>> {
        match self.try_candidates(a, b)? {
            Ok(cands) if cands.len() <= 1 => Ok(cands.into_iter().next()),
            Ok(cands) => {
                let mut best = Vec::new();
                for c in &cands {
                    let mut below_another = false;
                    for o in &cands {
                        if o != c && self.is_ancestor_slow(c, o)? {
                            below_another = true;
                            break;
                        }
                    }
                    if !below_another {
                        best.push(c);
                    }
                }
                self.newest_of(best)
            }
            Err(Inconsistent) => {
                self.distrust_graph();
                self.merge_base_slow(a, b)
            }
        }
    }

    fn try_candidates(
        &self,
        a: &str,
        b: &str,
    ) -> Result<std::result::Result<Vec<String>, Inconsistent>> {
        const A: u8 = 1;
        const B: u8 = 2;
        const STALE: u8 = 4;
        let mut marks: HashMap<String, u8> = HashMap::new();
        let mut done: HashSet<String> = HashSet::new();
        let mut heap: BinaryHeap<(u64, String)> = BinaryHeap::new();
        for (id, m) in [(a, A), (b, B)] {
            let e = marks.entry(id.to_string()).or_insert(0);
            let before = *e;
            *e |= m;
            if before == 0 {
                heap.push((self.generation(id)?, id.to_string()));
            }
        }
        let mut cands = Vec::new();
        // Queued commits not yet below a candidate; done when none are left.
        let mut live = heap.len();
        while live > 0 {
            let Some((_, c)) = heap.pop() else { break };
            if !done.insert(c.clone()) {
                continue;
            }
            let mut m = marks[&c];
            if m & STALE == 0 {
                live -= 1;
            }
            if m & (A | B) == A | B && m & STALE == 0 {
                cands.push(c.clone());
                m |= STALE;
            }
            let (_, parents) = match self.checked_parents(&c)? {
                Ok(x) => x,
                Err(e) => return Ok(Err(e)),
            };
            for (p, pn) in parents {
                let e = marks.entry(p.clone()).or_insert(0);
                let before = *e;
                *e |= m;
                let after = *e;
                if before == 0 {
                    heap.push((pn, p));
                    if after & STALE == 0 {
                        live += 1;
                    }
                } else if !done.contains(&p) && before & STALE == 0 && after & STALE != 0 {
                    live -= 1;
                }
            }
        }
        Ok(Ok(cands))
    }

    fn is_ancestor_slow(&self, anc: &str, desc: &str) -> Result<bool> {
        Ok(self.ancestors(desc)?.contains(anc))
    }

    fn range_slow(&self, ours: &[&str], theirs: &[&str]) -> Result<Vec<String>> {
        let have = self.ancestors_but(ours, &HashSet::new())?;
        let mut r: Vec<String> = self.ancestors_but(theirs, &have)?.into_iter().collect();
        r.sort();
        Ok(r)
    }

    /// `tips` and all their ancestors, but for those in `without` and what is
    /// reached only through them. Each is read once, whatever the number of
    /// tips.
    pub(super) fn ancestors_but(
        &self,
        tips: &[&str],
        without: &HashSet<String>,
    ) -> Result<HashSet<String>> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut q: Vec<String> = tips.iter().map(|t| t.to_string()).collect();
        while let Some(id) = q.pop() {
            if !without.contains(&id) && seen.insert(id.clone()) {
                q.extend(self.parents_of(&id)?);
            }
        }
        Ok(seen)
    }

    /// Whether one of `tips` holds `id`, from the commits alone.
    pub(super) fn is_on_any(&self, tips: &[&str], id: &str) -> Result<bool> {
        let mut seen: HashSet<String> = HashSet::new();
        let mut q: Vec<String> = tips.iter().map(|t| t.to_string()).collect();
        while let Some(c) = q.pop() {
            if c == id {
                return Ok(true);
            }
            if seen.insert(c.clone()) {
                q.extend(self.parents_of(&c)?);
            }
        }
        Ok(false)
    }

    /// Where `tips` leave the history of `tip`: every commit of it that is one
    /// of them, or that one of them stands on with nothing of it in between.
    /// The best common ancestors are among these. One walk for all of them.
    pub(super) fn leaves_at(&self, tip: &str, tips: &[&str]) -> Result<BTreeSet<String>> {
        let of = self.ancestors_but(&[tip], &HashSet::new())?;
        let mut out = BTreeSet::new();
        let mut seen: HashSet<String> = HashSet::new();
        let mut q: Vec<String> = tips.iter().map(|t| t.to_string()).collect();
        while let Some(id) = q.pop() {
            if of.contains(&id) {
                out.insert(id);
            } else if seen.insert(id.clone()) {
                q.extend(self.parents_of(&id)?);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::super::{By, Commit, FORMAT, Repo, framed};
    use crate::crypto;
    use std::collections::{BTreeMap, HashSet};

    /// A small deterministic generator, so failures reproduce.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() % n as u64) as usize
        }
    }

    /// A random history of `n` commits: chains, branches, merges and
    /// criss-cross merges (two parents picked from anything earlier).
    fn history(repo: &Repo, rng: &mut Rng, n: usize) -> Vec<String> {
        let mut batch: Vec<(String, Vec<u8>)> = Vec::new();
        let tree = repo.write_tree(&BTreeMap::new(), &mut batch).unwrap();
        repo.write_batch(&batch).unwrap();
        let mut ids: Vec<String> = Vec::new();
        for i in 0..n {
            let parents: Vec<String> = match (i, rng.below(10)) {
                (0, _) => vec![],
                (_, 0) if i > 2 => {
                    let a = rng.below(i);
                    let mut b = rng.below(i);
                    if a == b {
                        b = (b + 1) % i;
                    }
                    vec![ids[a].clone(), ids[b].clone()]
                }
                (_, 1..=3) => vec![ids[rng.below(i)].clone()],
                _ => vec![ids[i - 1].clone()],
            };
            let c = Commit {
                format: FORMAT,
                parents,
                tree: tree.clone(),
                private: None,
                replaces_private: false,
                message: format!("c{i}"),
                by: By::default(),
                time: i as u64,
                exposed: vec![],
                git: None,
            };
            let full = framed("commit", &serde_json::to_vec(&c).unwrap());
            let id = crypto::hex(&crypto::public_id(&full));
            repo.write_batch(&[(id.clone(), full)]).unwrap();
            ids.push(id);
        }
        ids
    }

    /// Writes cache lines into the shards they belong to.
    fn plant(root: &std::path::Path, text: &str) {
        let dir = root.join(".sc/local/commit-graph");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut shards: BTreeMap<String, String> = BTreeMap::new();
        for l in text.split_inclusive('\n') {
            shards.entry(l[..2].to_string()).or_default().push_str(l);
        }
        for (k, v) in shards {
            std::fs::write(dir.join(k), v).unwrap();
        }
    }

    fn repo() -> (tempfile::TempDir, Repo) {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        (d, r)
    }

    /// The same repository, opened as the next command does: it knows no
    /// generation yet. The commits themselves, which nothing changes, are not
    /// read from the disk each time.
    fn fresh(r: &Repo) -> Repo {
        let f = Repo::open(&r.root).unwrap();
        *f.commits.lock().unwrap() = r.commits.lock().unwrap().clone();
        f
    }

    #[test]
    fn fast_answers_equal_the_slow_ones_on_random_histories() {
        for seed in 1..=12u64 {
            let (_d, r) = repo();
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
            let ids = history(&r, &mut rng, 60);
            for _ in 0..300 {
                let a = &ids[rng.below(ids.len())];
                let b = &ids[rng.below(ids.len())];
                assert_eq!(
                    r.is_ancestor_fast(a, b).unwrap(),
                    r.is_ancestor_slow(a, b).unwrap(),
                    "seed {seed}: is_ancestor({a}, {b})"
                );
                assert_eq!(
                    r.range_fast(a, b).unwrap(),
                    r.range_slow(&[a], &[b]).unwrap(),
                    "seed {seed}: range({a}, {b})"
                );
                assert_eq!(
                    r.merge_base_fast(a, b).unwrap(),
                    r.merge_base_slow(a, b).unwrap(),
                    "seed {seed}: merge_base({a}, {b})"
                );
            }
        }
    }

    /// One walk for many branches says what one for each would.
    #[test]
    fn walks_from_many_branches_equal_one_from_each() {
        for seed in 1..=8u64 {
            let (_d, r) = repo();
            let mut rng = Rng(seed.wrapping_mul(0xA24B_AED4_963E_E407));
            let ids = history(&r, &mut rng, 60);
            for _ in 0..60 {
                let mut some = |most: usize| -> Vec<&str> {
                    let n = rng.below(most + 1);
                    (0..n).map(|_| ids[rng.below(60)].as_str()).collect()
                };
                let (ours, theirs) = (some(5), some(5));
                let of = |tips: &[&str]| -> HashSet<String> {
                    tips.iter().flat_map(|t| r.ancestors(t).unwrap()).collect()
                };
                let (a, b) = (of(&ours), of(&theirs));
                let mut new: Vec<String> = b.difference(&a).cloned().collect();
                new.sort();
                assert_eq!(r.range_from(&ours, &theirs).unwrap(), new);
                assert_eq!(r.range_slow(&ours, &theirs).unwrap(), new);
                let c = &ids[rng.below(60)];
                assert_eq!(r.is_on_any(&ours, c).unwrap(), a.contains(c));
                // Where each leaves the history of `c`: all common ancestors
                // that are no ancestor of another one only through it.
                let own = r.ancestors(c).unwrap();
                let at = r.leaves_at(c, &ours).unwrap();
                assert!(at.iter().all(|x| own.contains(x) && a.contains(x)));
                for o in &ours {
                    let common: HashSet<String> = r
                        .ancestors(o)
                        .unwrap()
                        .intersection(&own)
                        .cloned()
                        .collect();
                    let at: Vec<&str> = at.iter().map(String::as_str).collect();
                    assert!(common.is_subset(&of(&at)), "seed {seed}: {o} and {c}");
                    let best = r.merge_base_slow(o, c).unwrap();
                    assert!(best.is_none_or(|b| at.contains(&b.as_str())));
                }
            }
        }
    }

    /// Whatever way the history branches and merges, a commit is written
    /// after those it stands on: one that is there lacks nothing.
    #[test]
    fn t375_commits_are_written_after_those_they_stand_on() {
        for seed in 1..=8u64 {
            let (_d, r) = repo();
            let mut rng = Rng(seed.wrapping_mul(0x9FB2_1C65_1E98_DF25));
            let ids = history(&r, &mut rng, 60);
            let (_e, to) = repo();
            let tips: Vec<String> = (0..3).map(|_| ids[rng.below(60)].clone()).collect();
            // Newest first, and written from the other end.
            let missing = r.missing_there(&to, &tips).unwrap();
            let mut there = HashSet::new();
            for (id, _) in missing.commits.iter().rev() {
                for p in r.read_commit(id).unwrap().parents {
                    assert!(there.contains(&p), "seed {seed}: {id} before {p}");
                }
                there.insert(id.clone());
            }
            let all = r.ancestors_but(&[&tips[0], &tips[1], &tips[2]], &HashSet::new());
            assert_eq!(there, all.unwrap());
        }
    }

    /// Generations read from an edited `local/commit-graph` (well-formed,
    /// with valid checks, but wrong) can only make answers stricter: a range
    /// never loses a commit (so no commit escapes the rules that judge it),
    /// and `is_ancestor` never says yes wrongly.
    #[test]
    fn wrong_generations_only_ever_make_answers_stricter() {
        for seed in 1..=12u64 {
            let (d, r) = repo();
            let mut rng = Rng(seed.wrapping_mul(0xD1B5_4A32_D192_ED03));
            let ids = history(&r, &mut rng, 50);
            let mut text = String::new();
            for id in &ids {
                let g = 1 + rng.below(80) as u64;
                text.push_str(&format!("{id} {g} {}\n", super::check(id, g)));
            }
            plant(d.path(), &text);
            for _ in 0..300 {
                let a = &ids[rng.below(ids.len())];
                let b = &ids[rng.below(ids.len())];
                let new = fresh(&r);
                let truth = r.range_slow(&[a], &[b]).unwrap();
                let got = new.range_fast(a, b).unwrap();
                for c in &truth {
                    assert!(got.contains(c), "seed {seed}: range({a}, {b}) lost {c}");
                }
                let new = fresh(&r);
                assert_eq!(
                    new.merge_base_fast(a, b).unwrap(),
                    r.merge_base_slow(a, b).unwrap(),
                    "seed {seed}: merge_base({a}, {b}) with wrong generations"
                );
                let new = fresh(&r);
                if new.is_ancestor_fast(a, b).unwrap() {
                    assert!(r.is_ancestor_slow(a, b).unwrap(), "seed {seed}: false yes");
                }
            }
        }
    }

    /// A torn last line, or one whose check does not match, is skipped.
    #[test]
    fn torn_or_unchecked_lines_are_skipped() {
        let (d, r) = repo();
        let mut rng = Rng(7);
        let ids = history(&r, &mut rng, 10);
        let id = &ids[3];
        let text = format!("{id} 999 0000\n{id} 99");
        plant(d.path(), &text);
        let fresh = Repo::open(d.path()).unwrap();
        let truth = r.generation(id).unwrap();
        assert_eq!(fresh.generation(id).unwrap(), truth);
    }

    /// Review of PR #36: the strongest wrong cache is one bad number with
    /// every other number consistent with it (1 + the largest parent), so
    /// only one edge in the whole graph fails its check. `is_ancestor` must
    /// still never answer a wrong no, the merge base must stay exact and a
    /// range must never lose a commit.
    #[test]
    fn one_wrong_generation_never_changes_an_answer() {
        for seed in 1..=12u64 {
            let (d, r) = repo();
            let mut rng = Rng(seed.wrapping_mul(0xA076_1D64_78BD_642F));
            let ids = history(&r, &mut rng, 50);
            for _ in 0..20 {
                let bad = rng.below(ids.len());
                let val = 1 + rng.below(60) as u64;
                let mut gens: std::collections::HashMap<&String, u64> = Default::default();
                let mut text = String::new();
                for (i, id) in ids.iter().enumerate() {
                    let g = if i == bad {
                        val
                    } else {
                        1 + r
                            .read_commit(id)
                            .unwrap()
                            .parents
                            .iter()
                            .map(|p| gens[p])
                            .max()
                            .unwrap_or(0)
                    };
                    gens.insert(id, g);
                    text.push_str(&format!("{id} {g} {}\n", super::check(id, g)));
                }
                plant(d.path(), &text);
                for _ in 0..15 {
                    let a = &ids[rng.below(ids.len())];
                    let b = &ids[rng.below(ids.len())];
                    let new = fresh(&r);
                    assert_eq!(
                        new.is_ancestor_fast(a, b).unwrap(),
                        r.is_ancestor_slow(a, b).unwrap(),
                        "seed {seed}: is_ancestor({a}, {b}), commit {bad} planted as {val}"
                    );
                    let new = fresh(&r);
                    assert_eq!(
                        new.merge_base_fast(a, b).unwrap(),
                        r.merge_base_slow(a, b).unwrap(),
                        "seed {seed}: merge_base({a}, {b}), commit {bad} planted as {val}"
                    );
                    let new = fresh(&r);
                    let got = new.range_fast(a, b).unwrap();
                    for c in r.range_slow(&[a], &[b]).unwrap() {
                        assert!(got.contains(&c), "seed {seed}: range({a}, {b}) lost {c}");
                    }
                    // Nothing here writes in it: it is as it was, or gone,
                    // when the wrong number was noticed.
                    if !d.path().join(".sc/local/commit-graph").exists() {
                        plant(d.path(), &text);
                    }
                }
            }
        }
    }
}
