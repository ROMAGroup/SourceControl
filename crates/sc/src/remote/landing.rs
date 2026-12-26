//! Landing on a host's branches: `sc land` and the landing queue
//! (docs/queue.md, "On a host"). The host does it with its own copy and by its
//! own rules; the name on everything is the token's.

use super::{Remote, RemoteError, Result, Which};
use crate::crypto::Key;
use crate::host::{Client, HostError};
use crate::repo::{
    By, Far, Live, QueueEntry, QueueEvent, QueueStatus, Repo, RepoError, SEALED, SyncResult,
};
use crate::sync::{Ask, FaultKind, LanderIs, Pushed, QueueLog, QueuePart, Refs, Took};
use crate::vault::Vault;
use std::sync::Mutex;
use std::time::Duration;

impl Remote {
    fn entry(&self, ask: &Ask) -> Result<QueueEntry> {
        self.run(async |c: &mut Client| Ok(c.ask(ask).await?))
    }

    /// The repository's id there.
    pub fn repository_id(&self) -> Result<String> {
        Ok(self.refs()?.id)
    }

    /// The commit `branch` is at in `repo`.
    fn tip_of(repo: &Repo, branch: &str) -> Result<String> {
        let tip = repo.branches()?.remove(branch);
        let none = || RepoError::Usage(format!("no branch named {branch:?} here"));
        Ok(tip.ok_or_else(none)?)
    }

    /// [`Repo::land`] on the host: `branch`, pushed before, goes onto `onto`
    /// there.
    pub fn land(&self, repo: &Repo, branch: &str, onto: &str) -> Result<SyncResult> {
        let ask = Ask::Land {
            repository: self.repository.clone(),
            branch: branch.into(),
            tip: Remote::tip_of(repo, branch)?,
            onto: onto.into(),
        };
        let done: Pushed = self.run(async |c: &mut Client| Ok(c.ask(&ask).await?))?;
        Ok(SyncResult {
            branch: onto.into(),
            outcome: match done.outcome.as_str() {
                "up-to-date" => "up-to-date",
                "fast-forward" => "fast-forward",
                _ => "landed",
            },
            tip: Some(done.tip),
            commits: done.commits,
            objects: done.objects,
            private: 0,
            private_skipped: 0,
            no_place: 0,
            locked: None,
            notes: Vec::new(),
        })
    }

    /// Puts `branch`, pushed before, in line for `onto`: [`Repo::queue_add`].
    pub fn queue_add(
        &self,
        repo: &Repo,
        branch: &str,
        onto: &str,
        note: &str,
    ) -> Result<QueueEntry> {
        self.queue_add_as(repo, branch, onto, note, None)
    }

    /// [`Repo::queue_add_as`]. The key stays here.
    pub fn queue_add_as(
        &self,
        repo: &Repo,
        branch: &str,
        onto: &str,
        note: &str,
        key: Option<&Key>,
    ) -> Result<QueueEntry> {
        let commit = Remote::tip_of(repo, branch)?;
        self.entry(&Ask::QueueAdd {
            repository: self.repository.clone(),
            branch: branch.into(),
            vouch: repo.vouch(key, branch, &commit, onto)?,
            commit,
            onto: onto.into(),
            note: note.into(),
        })
    }

    /// [`Repo::queue_status`], as much of it as fits in one answer.
    pub fn queue_status(&self, onto: &str) -> Result<QueueStatus> {
        self.queue(&Ask::Queue {
            repository: self.repository.clone(),
            onto: onto.into(),
        })
    }

    fn queue(&self, ask: &Ask) -> Result<QueueStatus> {
        self.run(async |c: &mut Client| Ok(c.ask(ask).await?))
    }

    /// [`Repo::queue_entry`].
    pub fn queue_entry(&self, id: u64) -> Result<QueueEntry> {
        self.entry(&Ask::QueueEntry {
            repository: self.repository.clone(),
            id,
        })
    }

    /// [`Repo::queue_remove`].
    pub fn queue_remove(&self, id: u64) -> Result<QueueEntry> {
        self.entry(&Ask::QueueRemove {
            repository: self.repository.clone(),
            id,
        })
    }

    /// [`Repo::queue_first`].
    pub fn queue_first(&self, id: u64) -> Result<QueueEntry> {
        self.entry(&Ask::QueueFirst {
            repository: self.repository.clone(),
            id,
        })
    }

    /// [`Repo::queue_pause`].
    pub fn queue_pause(&self, onto: &str, why: Option<&str>) -> Result<QueueStatus> {
        self.queue(&Ask::QueuePause {
            repository: self.repository.clone(),
            onto: onto.into(),
            why: why.map(String::from),
        })
    }

    /// [`Repo::queue_events`].
    pub fn queue_events(&self) -> Result<Vec<QueueEvent>> {
        self.run(async |c: &mut Client| {
            let mut all: Vec<QueueEvent> = Vec::new();
            loop {
                let ask = Ask::QueueLog {
                    repository: self.repository.clone(),
                    from: all.len(),
                };
                let part: QueueLog = c.ask(&ask).await?;
                if part.more && part.events.is_empty() {
                    return Err(HostError::Strange("a log without an end").into());
                }
                all.extend(part.events);
                if !part.more {
                    return Ok(all);
                }
            }
        })
    }
}

/// A host's repository as a lander on this computer works with it
/// ([`Lander::start_far`](crate::repo::Lander::start_far)).
pub struct Landing {
    /// For what the lander waits for.
    host: Mutex<Remote>,
    /// For saying that it works, also while something large is on its way.
    beats: Mutex<Remote>,
    /// What it calls itself there ([`Repo::lander_name`]).
    lander: String,
    v: Mutex<Option<Vault>>,
    /// Which approvals and results the copy has.
    records: Mutex<String>,
}

/// A lander tries again by itself, and has to notice that it is to stop.
const SHORT: [Duration; 3] = [
    Duration::from_millis(200),
    Duration::from_secs(1),
    Duration::from_secs(3),
];

/// What an error of the way or the host means to a lander.
fn told(e: RemoteError) -> RepoError {
    match e {
        RemoteError::Repo(e) => e,
        RemoteError::Host(HostError::Fault(f)) if f.kind == FaultKind::Refused => {
            RepoError::Host(f.message)
        }
        e if e.again().is_some() => RepoError::Away(e.to_string()),
        e => RepoError::Setup(e.to_string()),
    }
}

impl Landing {
    /// For the lander called `lander`. `v` opens the private files, if the
    /// repository has any.
    pub fn new(host: Remote, lander: String, v: Option<Vault>) -> Landing {
        Landing {
            beats: Mutex::new(host.clone().with_pauses(Vec::new())),
            host: Mutex::new(host.with_pauses(SHORT.to_vec())),
            lander,
            v: Mutex::new(v),
            records: Mutex::default(),
        }
    }

    /// Asks for the queue unless it is the one `copy` has.
    async fn queue(c: &mut Client, repository: &str, copy: &Repo) -> Result<(QueuePart, String)> {
        let (known, mut text) = (copy.queue_tip()?, String::new());
        let mut before: Option<String> = None;
        for _ in 0..100_000 {
            let ask = Ask::QueueTable {
                repository: repository.into(),
                known: known.clone(),
                from: text.len(),
            };
            let part: QueuePart = c.ask(&ask).await?;
            if before.as_ref().is_some_and(|t| *t != part.tip) {
                (before, text) = (None, String::new());
                continue;
            }
            text += &part.text;
            if part.more && part.text.is_empty() || text.len() > 64 << 20 {
                return Err(HostError::Strange("a queue without an end").into());
            }
            if !part.more {
                return Ok((part, text));
            }
            before = Some(part.tip);
        }
        Err(RepoError::Away("the queue changes too fast to be read".into()).into())
    }

    fn renew(&self, copy: &Repo) -> Result<()> {
        let host = self.host.lock().expect("host");
        let (refs, part, text) = host.run(async |c: &mut Client| {
            // In this order: what is in line is on a branch by then.
            let (part, text) = Landing::queue(c, &host.repository, copy).await?;
            let refs: Refs = c
                .ask(&Ask::Refs {
                    repository: host.repository.clone(),
                })
                .await?;
            host.refresh_locks(c, copy, &refs.locks).await;
            Ok((refs, part, text))
        })?;
        let v = self.v.lock().expect("vault");
        let mut branches = refs.branches;
        if v.is_none() {
            branches.remove(SEALED);
        }
        let mut records = self.records.lock().expect("records");
        if copy.branches()? != branches || *records != part.records {
            let sealed = v.is_some();
            let parcel = host.fetch_also(copy, Which::All { sealed }, &part.commits)?;
            let nobody = By::default();
            host.open_private(copy, &parcel, &nobody, v.as_ref())?;
            copy.mirror(&parcel, &part.commits)?;
            let _ = copy.drop_parcel();
            *records = part.records;
        }
        if !text.is_empty() {
            copy.know_queue(text.as_bytes())?;
        }
        Ok(())
    }
}

impl Far for Landing {
    fn refresh(&self, copy: &Repo) -> std::result::Result<(), RepoError> {
        self.renew(copy).map_err(told)
    }

    fn change(
        &self,
        copy: &Repo,
        onto: &str,
        last: &str,
        events: Vec<QueueEvent>,
    ) -> std::result::Result<bool, RepoError> {
        let host = self.host.lock().expect("host");
        let ask = Ask::LanderChange {
            repository: host.repository.clone(),
            lander: self.lander.clone(),
            onto: onto.into(),
            last: last.into(),
            events,
        };
        let done = host.run(async |c: &mut Client| {
            let took: Took = c.ask(&ask).await?;
            let (_, text) = Landing::queue(c, &host.repository, copy).await?;
            if !text.is_empty() {
                copy.know_queue(text.as_bytes())?;
            }
            Ok(took.took)
        });
        // It is never the entry's fault when the host takes no word of it.
        done.map_err(|e| match told(e) {
            RepoError::Host(why) => RepoError::Setup(format!("the host says: {why}")),
            e => e,
        })
    }

    fn push(&self, bench: &Repo, branch: &str, by: &By) -> std::result::Result<(), RepoError> {
        let (host, v) = (
            self.host.lock().expect("host"),
            self.v.lock().expect("vault"),
        );
        let done = host.push_with(bench, branch, by, v.as_ref());
        done.map(|_| ()).map_err(told)
    }

    fn beat(&self, live: Option<&Live>) -> std::result::Result<By, RepoError> {
        let host = self.beats.lock().expect("host");
        let ask = Ask::LanderBeat {
            repository: host.repository.clone(),
            lander: self.lander.clone(),
            live: live.cloned(),
        };
        let is: Result<LanderIs> = host.run(async |c: &mut Client| Ok(c.ask(&ask).await?));
        is.map(|i| i.by).map_err(told)
    }
}
