//! What a client makes of a host's answers before anything else sees them.
//! Any computer can say it is a host, and an honest one may have kept text
//! that a member sent it. All answers pass through here once, where they are
//! read ([`crate::host::Client::ask`]), so nothing has to be cleaned where it
//! is printed, in text or as JSON.
//!
//! - **Words** (a note, a reason, a label, a name to show) lose what acts on a
//!   terminal, breaks a line or cannot be seen. Accents, every script and
//!   emoji stay.
//! - **Data** (a branch, a path, an id: what is compared, stored or asked for
//!   again) is never changed, since it would mean something else then. An answer
//!   with one that no repository can hold is refused as a whole. The host has
//!   the same rules for them, so an honest one never sends such.
//!
//! A new answer cannot be asked for before it says here which is which.

use crate::repo::{
    By, FileLock, LockEvent, QueueEntry, QueueStatus, check_branch_name, check_stored_path, is_id,
};
use crate::sync::NOTED;
use crate::sync::{
    BranchAt, Changed, Fetched, LanderIs, LockLog, Locks, Pushed, QueueLog, QueuePart, Ready, Refs,
    Repositories, RunEnd, RunIs, RunNext, RunNotes, RunOrders, RunSaid, Signed, TokenLine, Took,
    Upload, Welcome,
};
use crate::text::plain;
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Longest name of a person, agent or model that is shown.
const NAME: usize = 200;
/// Longest note, reason or label.
const NOTE: usize = 500;

/// An answer of a host. See the module.
pub trait Answer: DeserializeOwned {
    /// With its words cleaned; what is wrong with its data, if something is.
    fn heard(self) -> Result<Self, &'static str>;
}

const BRANCH: &str = "a branch no repository can have";
const PATH: &str = "a file name no repository can have";
const ID: &str = "an id that is none";

fn right(ok: bool, what: &'static str) -> Result<(), &'static str> {
    ok.then_some(()).ok_or(what)
}

fn branch(b: &str) -> Result<(), &'static str> {
    check_branch_name(b).map_err(|_| BRANCH)
}

fn path(p: &str) -> Result<(), &'static str> {
    check_stored_path(p).map_err(|_| PATH)
}

/// The name of a state of something, which is only compared: "" is one too.
fn state(s: &str) -> Result<(), &'static str> {
    right(s.is_empty() || is_id(s), ID)
}

/// An account's name, which `sc` also puts into commands to copy.
fn account(s: &str) -> String {
    let ok = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    let c = s.chars().take(64);
    c.map(|c| if ok(c) { c } else { '?' }).collect()
}

fn by(b: &By) -> By {
    let f = |o: &Option<String>| o.as_ref().map(|s| plain(s, NAME));
    By {
        person: f(&b.person),
        agent: f(&b.agent),
        model: f(&b.model),
    }
}

impl Answer for Welcome {
    fn heard(mut self) -> Result<Self, &'static str> {
        self.who = self.who.map(|w| account(&w));
        Ok(self)
    }
}

impl Answer for Signed {
    fn heard(mut self) -> Result<Self, &'static str> {
        self.who = account(&self.who);
        Ok(self)
    }
}

impl Answer for TokenLine {
    fn heard(mut self) -> Result<Self, &'static str> {
        self.account = account(&self.account);
        self.state = account(&self.state);
        self.label = plain(&self.label, NOTE);
        Ok(self)
    }
}

impl<T: Answer> Answer for Vec<T> {
    fn heard(self) -> Result<Self, &'static str> {
        self.into_iter().map(T::heard).collect()
    }
}

impl Answer for Ready {
    fn heard(mut self) -> Result<Self, &'static str> {
        self.not.iter_mut().for_each(|w| *w = plain(w, NAME));
        Ok(self)
    }
}

impl Answer for Repositories {
    fn heard(mut self) -> Result<Self, &'static str> {
        for (name, may) in &mut self.repositories {
            (*name, *may) = (account(name), plain(may, NAME));
        }
        Ok(self)
    }
}

/// Numbers and other things that are only shown.
impl Answer for Value {
    fn heard(self) -> Result<Self, &'static str> {
        Ok(match self {
            Value::String(s) => Value::String(plain(&s, usize::MAX)),
            Value::Array(a) => Value::Array(a.heard()?),
            Value::Object(o) => {
                let each = |(k, v): (String, Value)| Some((plain(&k, usize::MAX), v.heard().ok()?));
                Value::Object(o.into_iter().filter_map(each).collect())
            }
            v => v,
        })
    }
}

impl Answer for Refs {
    fn heard(self) -> Result<Self, &'static str> {
        let id = self.id.len() == 32 && self.id.bytes().all(|b| b.is_ascii_hexdigit());
        right(id, ID)?;
        branch(&self.head)?;
        for (name, tip) in &self.branches {
            branch(name)?;
            right(is_id(tip), ID)?;
        }
        state(&self.locks)?;
        Ok(self)
    }
}

impl Answer for Fetched {
    fn heard(mut self) -> Result<Self, &'static str> {
        self.refs = self.refs.heard()?;
        Ok(self)
    }
}

impl Answer for FileLock {
    fn heard(mut self) -> Result<Self, &'static str> {
        path(&self.path)?;
        (self.by, self.note) = (by(&self.by), plain(&self.note, NOTE));
        Ok(self)
    }
}

impl Answer for Locks {
    fn heard(mut self) -> Result<Self, &'static str> {
        state(&self.tip)?;
        self.locks = self.locks.heard()?;
        Ok(self)
    }
}

/// A log is only shown, so one bad line does not hide the others: a path that
/// could not be one is a word there.
impl Answer for LockEvent {
    fn heard(mut self) -> Result<Self, &'static str> {
        if path(&self.path).is_err() {
            self.path = plain(&self.path, 4096);
        }
        self.action = plain(&self.action, NAME);
        (self.by, self.holder) = (by(&self.by), self.holder.as_ref().map(by));
        (self.reason, self.note) = (plain(&self.reason, NOTE), plain(&self.note, NOTE));
        self.prev = plain(&self.prev, NAME);
        Ok(self)
    }
}

impl Answer for LockLog {
    fn heard(mut self) -> Result<Self, &'static str> {
        self.events = self.events.heard()?;
        Ok(self)
    }
}

impl Answer for Changed {
    fn heard(self) -> Result<Self, &'static str> {
        self.paths.iter().try_for_each(|p| path(p))?;
        Ok(self)
    }
}

impl Answer for Upload {
    fn heard(self) -> Result<Self, &'static str> {
        Ok(self)
    }
}

impl Answer for Pushed {
    fn heard(mut self) -> Result<Self, &'static str> {
        right(is_id(&self.tip), ID)?;
        self.outcome = plain(&self.outcome, NAME);
        self.yes_brought = self.yes_brought.iter().map(|y| plain(y, NOTE)).collect();
        Ok(self)
    }
}

impl Answer for BranchAt {
    fn heard(mut self) -> Result<Self, &'static str> {
        right(is_id(&self.tip), ID)?;
        for e in &mut self.ends {
            right(is_id(&e.tip), ID)?;
            e.by = plain(&e.by, NAME);
        }
        Ok(self)
    }
}

const QUEUE: &str = "a landing queue that no repository can have";

impl Answer for QueueEntry {
    fn heard(self) -> Result<Self, &'static str> {
        let mut e = self.shown().map_err(|_| QUEUE)?;
        e.by = by(&e.by);
        Ok(e)
    }
}

impl Answer for QueueStatus {
    fn heard(self) -> Result<Self, &'static str> {
        let mut s = self.cleaned().map_err(|_| QUEUE)?;
        (s.waiting, s.recent) = (s.waiting.heard()?, s.recent.heard()?);
        s.paused.iter_mut().for_each(|p| p.by = by(&p.by));
        Ok(s)
    }
}

impl Answer for QueueLog {
    fn heard(mut self) -> Result<Self, &'static str> {
        let all = self.events.into_iter().map(|e| -> Result<_, &'static str> {
            let mut e = e.cleaned().map_err(|_| QUEUE)?;
            (e.by, e.entry) = (by(&e.by), e.entry.map(Answer::heard).transpose()?);
            e.pause.iter_mut().for_each(|p| p.by = by(&p.by));
            Ok(e)
        });
        self.events = all.collect::<Result<_, _>>()?;
        Ok(self)
    }
}

/// `text` is a piece of JSON: whoever puts the pieces together cleans what is
/// in it (`Repo::know_queue`).
impl Answer for QueuePart {
    fn heard(self) -> Result<Self, &'static str> {
        state(&self.tip)?;
        state(&self.records)?;
        right(self.commits.iter().all(|c| is_id(c)), ID)?;
        Ok(self)
    }
}

impl Answer for LanderIs {
    fn heard(self) -> Result<Self, &'static str> {
        // It goes into commits.
        right(by(&self.by) == self.by, "a name nobody can have")?;
        Ok(self)
    }
}

impl Answer for Took {
    fn heard(self) -> Result<Self, &'static str> {
        Ok(self)
    }
}

/// Several lines at most this long are shown of what an agent or a runner says.
const WORDS: usize = 64 << 10;

/// Like [`plain`], for text of several lines.
fn lines(s: &str) -> String {
    let one = |l: &str| plain(l, WORDS);
    s.lines().map(one).collect::<Vec<_>>().join("\n")
}

impl Answer for RunEnd {
    fn heard(mut self) -> Result<Self, &'static str> {
        right(self.commit.as_ref().is_none_or(|c| is_id(c)), ID)?;
        (self.outcome, self.words) = (plain(&self.outcome, NAME), lines(&self.words));
        Ok(self)
    }
}

impl Answer for RunIs {
    fn heard(mut self) -> Result<Self, &'static str> {
        branch(&self.branch)?;
        self.repository = account(&self.repository);
        self.state = account(&self.state);
        self.runner = self.runner.map(|r| account(&r));
        self.facts = self.facts.map(|b| lines(&b));
        self.more.retain(|m| crate::ring::is_name(m));
        self.web = self.web.map(|w| account(&w));
        self.github = self.github.map(|g| account(&g));
        self.why = self.why.map(|w| plain(&w, NOTE));
        self.end = self.end.map(Answer::heard).transpose()?;
        Ok(self)
    }
}

/// A line of JSON for the harness: whoever reads it there takes it apart. A
/// line break would make two of it.
impl Answer for RunSaid {
    fn heard(self) -> Result<Self, &'static str> {
        let one = self.text.as_ref().is_none_or(|t| !t.contains(['\n', '\r']));
        right(one, "a message that is more than one")?;
        Ok(self)
    }
}

/// JSON again: whoever shows it takes it apart, and cleans it then.
impl Answer for RunNotes {
    fn heard(self) -> Result<Self, &'static str> {
        let fits = self.text.len() <= NOTED && self.total <= NOTED as u64;
        right(fits, "a transcript that is too long")?;
        Ok(self)
    }
}

impl Answer for RunNext {
    fn heard(self) -> Result<Self, &'static str> {
        let one = self
            .next
            .as_ref()
            .is_none_or(|(_, t)| !t.contains(['\n', '\r']));
        right(one, "a message that is more than one")?;
        Ok(self)
    }
}

impl Answer for RunOrders {
    fn heard(mut self) -> Result<Self, &'static str> {
        if let Some(o) = &self.take {
            branch(&o.from)?;
            branch(&o.branch)?;
            // They become names of folders, and go into commits.
            let names = [&o.repository, &o.person, &o.wish.agent];
            right(
                names.into_iter().all(|n| crate::ring::is_name(n)),
                "a name nobody can have",
            )?;
        }
        self.end.iter_mut().for_each(|e| e.1 = plain(&e.1, NOTE));
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn heard<T: Answer>(v: Value) -> Result<T, &'static str> {
        serde_json::from_value::<T>(v).unwrap().heard()
    }

    /// T600: who signed is a host's word, so it is a name or it is not said.
    #[test]
    fn t600_who_signed_is_a_name() {
        let entry = |who: &str| {
            json!({ "id": 1, "branch": "b", "commit": "a".repeat(64), "onto": "main",
                "by": {}, "added": 1, "turn": 1, "state": "waiting", "signed_by": who })
        };
        let said = |who: &str| heard::<QueueEntry>(entry(who)).unwrap().signed_by;
        assert_eq!(said("ann").as_deref(), Some("ann"));
        for bad in ["\u{1b}[2Jann", "ann\nbob", "", "\u{202e}ann"] {
            assert_eq!(said(bad), None, "{bad:?}");
        }
    }

    /// T614: which tools a run has besides is a host's word too.
    #[test]
    fn t614_what_a_run_has_besides_are_names() {
        let v = json!({ "run": 1, "repository": "g", "branch": "agent/x", "state": "working",
            "asked": 1, "more": ["language", "\u{1b}[2J", "a\nb", "", "debug"] });
        assert_eq!(heard::<RunIs>(v).unwrap().more, ["language", "debug"]);
    }

    /// T410: words lose what does harm and nothing else; data is refused, never
    /// turned into something else.
    #[test]
    fn t410_words_are_cleaned_and_data_is_refused() {
        let bad = "Jos\u{e9} \u{1b}[2J\u{9b}1m\r\n\u{2028}\u{202e}\u{200b}\u{e0041}日本 🎨";
        let good = "Jos\u{e9} 1m日本 🎨";
        let id = "a".repeat(64);
        let lock =
            |path: &str| json!({ "path": path, "by": { "person": bad }, "since": 1, "note": bad });
        let l: Locks =
            heard(json!({ "tip": id, "locks": [lock("art/é 🎨.png")], "more": false })).unwrap();
        assert_eq!(l.locks[0].path, "art/é 🎨.png");
        assert_eq!(l.locks[0].note, good);
        assert_eq!(l.locks[0].by.person.as_deref(), Some(good));
        for path in [
            "a\nb",
            "a\u{202e}b",
            "../a",
            ".git/config",
            "a\u{1b}[2J",
            "",
        ] {
            assert!(heard::<FileLock>(lock(path)).is_err(), "{path:?}");
            assert!(heard::<Changed>(json!({ "paths": ["a", path] })).is_err());
            let e = json!({ "time": 1, "action": bad, "path": path, "by": {}, "holder": { "agent": bad }, "reason": bad });
            let e: LockEvent = heard(e).unwrap();
            assert!(!e.path.contains(crate::text::is_hidden), "{e:?}");
            assert_eq!((&e.action[..], &e.reason[..]), (good, good));
        }
        let refs = |id: &str, head: &str, branch: &str, tip: &str, locks: &str| {
            heard::<Refs>(
                json!({ "id": id, "head": head, "branches": { branch: tip }, "locks": locks }),
            )
            .is_ok()
        };
        let r = "0f".repeat(16);
        assert!(refs(&r, "main", "sc/private-files", &id, ""));
        assert!(refs(&r, "main", "main", &id, &id));
        assert!(!refs(bad, "main", "main", &id, &id));
        assert!(!refs(&r, bad, "main", &id, &id));
        assert!(!refs(&r, "main", bad, &id, &id));
        assert!(!refs(&r, "main", "main", bad, &id));
        assert!(!refs(&r, "main", "main", &id, bad));
        let pushed = |tip: &str| {
            heard::<Pushed>(json!({ "outcome": bad, "tip": tip, "commits": 1, "objects": 1 }))
        };
        assert_eq!(pushed(&id).unwrap().outcome, good);
        assert!(pushed(bad).is_err());
        let ended = |tip: &str| {
            let end = json!({ "tip": tip, "by": bad, "time": 1 });
            heard::<BranchAt>(json!({ "tip": id, "only_there": 1, "ends": [end] }))
        };
        assert_eq!(ended(&id).unwrap().ends[0].by, good);
        assert!(ended(bad).is_err());
        assert!(heard::<LanderIs>(json!({ "by": { "person": "ada" } })).is_ok());
        assert!(heard::<LanderIs>(json!({ "by": { "person": bad } })).is_err());
        let v: Value = heard(json!({ bad: [bad, 1, { "a": bad }] })).unwrap();
        assert_eq!(v, json!({ good: [good, 1, { "a": good }] }));
    }
}
