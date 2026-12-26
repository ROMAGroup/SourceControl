//! Landing pushed branches, and the queue for it (docs/queue.md, "On a host").
//! The rules are the repository's own ([`sc::repo`]); this only says who asks:
//! the token's account, whatever the client says. The host runs no checks.

use crate::accounts::Permission;
use crate::places;
use crate::server::{Bye, Conn};
use crate::transfer::Trouble;
use sc::lockfile::Held;
use sc::packet::Kind;
use sc::repo::{By, Live, Repo, RepoError};
use sc::sync::{Ask, LOG, LanderIs, PAGE, Pushed, QueueLog, QueuePart, Took};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A lander that says nothing for so long is gone.
const SILENT: Duration = Duration::from_secs(60);

/// The landers at work on other computers, one for each repository at most.
#[derive(Default)]
pub(crate) struct Landers(Mutex<HashMap<i64, AtWork>>);

struct AtWork {
    /// What it calls itself while it runs.
    lander: String,
    account: i64,
    /// In words.
    whose: String,
    heard: Instant,
    /// Keeps away one that works on the host itself.
    _held: Held,
}

fn refused(why: String) -> Trouble {
    Trouble::Repo(RepoError::Usage(why))
}

impl Landers {
    /// Forgets those that went silent.
    fn tidy(&self) {
        let mut all = self.0.lock().expect("landers");
        all.retain(|_, l| l.heard.elapsed() < SILENT);
    }

    /// `lander` says that it works here, or that it leaves.
    fn beat(
        &self,
        id: i64,
        r: &Repo,
        account: i64,
        by: &By,
        lander: &str,
        live: Option<&Live>,
    ) -> Result<(), Trouble> {
        let mut all = self.0.lock().expect("landers");
        match all.get_mut(&id) {
            Some(l) if l.lander == lander && l.account == account => l.heard = Instant::now(),
            Some(l) => {
                let by = &l.whose;
                return Err(refused(match live {
                    Some(_) => format!(
                        "a lander is already at work here, {by}'s; if it ended without a word, try again in a minute"
                    ),
                    None => format!("the lander at work here is {by}'s"),
                }));
            }
            None if live.is_none() => return Ok(()),
            None => {
                let held = r.hold_lander()?.ok_or_else(|| {
                    refused("a lander is already at work on the host itself".into())
                })?;
                let new = AtWork {
                    lander: lander.into(),
                    account,
                    whose: by.display(),
                    heard: Instant::now(),
                    _held: held,
                };
                all.insert(id, new);
            }
        }
        r.tell_live(live)?;
        if live.is_none() {
            all.remove(&id);
        }
        Ok(())
    }

    /// `lander` changes the line: like a beat, but it says nothing of what it
    /// does.
    fn works(
        &self,
        id: i64,
        r: &Repo,
        account: i64,
        by: &By,
        lander: &str,
        onto: &str,
    ) -> Result<(), Trouble> {
        let known = self.0.lock().expect("landers").contains_key(&id);
        let live = Live {
            onto: onto.into(),
            ..Default::default()
        };
        match known {
            true => self.is(id, account, lander),
            false => self.beat(id, r, account, by, lander, Some(&live)),
        }
    }

    /// Whether this one is the one at work.
    fn is(&self, id: i64, account: i64, lander: &str) -> Result<(), Trouble> {
        let all = self.0.lock().expect("landers");
        match all.get(&id) {
            Some(l) if l.lander == lander && l.account == account => Ok(()),
            _ => Err(refused("another lander works here now".into())),
        }
    }
}

/// Up to `most` bytes of `raw`, which is JSON, from `from` on, between two
/// characters; and whether there are more.
fn piece(raw: &[u8], from: usize, most: usize) -> Option<(String, bool)> {
    let text = std::str::from_utf8(raw).ok()?.get(from..)?;
    let mut end = most.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Some((text[..end].to_string(), end < text.len()))
}

impl Conn {
    pub(crate) async fn landing(&mut self, s: u32, ask: Ask) -> Result<(), Bye> {
        use Permission::{Push, Read};
        self.h.landers.tidy();
        match ask {
            Ask::Land {
                repository,
                branch,
                tip,
                onto,
            } => {
                self.on(s, &repository, Push, move |r, by| {
                    let (outcome, tip) = r.land_pushed(&branch, &tip, &onto, by)?;
                    Ok(Pushed {
                        outcome: outcome.into(),
                        tip,
                        commits: 0,
                        objects: 0,
                        no_place: 0,
                        yes_brought: vec![],
                    })
                })
                .await
            }
            Ask::Queue { repository, onto } => {
                self.on(s, &repository, Read, move |r, _| {
                    r.queue_status_within(&onto, PAGE)
                })
                .await
            }
            Ask::QueueEntry { repository, id } => {
                self.on(s, &repository, Read, move |r, _| r.queue_entry(id))
                    .await
            }
            Ask::QueueLog { repository, from } => {
                let (w, p) = self.may(s, &repository, Read).await?;
                self.heavy(s, &w, &p)?;
                self.on(s, &repository, Read, move |r, _| {
                    let (events, more) = r.queue_events_from(from, LOG)?;
                    Ok(QueueLog { events, more })
                })
                .await
            }
            Ask::QueueAdd {
                repository,
                branch,
                commit,
                onto,
                note,
                vouch,
            } => {
                self.on(s, &repository, Push, move |r, by| {
                    r.queue_put(&branch, &commit, &onto, &note, by, vouch)
                })
                .await
            }
            Ask::QueueRemove { repository, id } => {
                self.on(s, &repository, Push, move |r, by| r.queue_remove(id, by))
                    .await
            }
            Ask::QueueFirst { repository, id } => {
                self.on(s, &repository, Push, move |r, by| r.queue_first(id, by))
                    .await
            }
            Ask::QueuePause {
                repository,
                onto,
                why,
            } => {
                self.on(s, &repository, Push, move |r, by| {
                    r.queue_pause(&onto, why.as_deref(), by)?;
                    r.queue_status_within(&onto, PAGE)
                })
                .await
            }
            Ask::QueueTable {
                repository,
                known,
                from,
            } => {
                self.on(s, &repository, Read, move |r, _| {
                    let (commits, records) = r.queue_waits()?;
                    let (tip, raw) = r.queue_table()?;
                    let (text, more) = match known == tip {
                        true => Default::default(),
                        // Quotes take twice the room in an answer.
                        false => piece(&raw, from, PAGE / 2).unwrap_or_default(),
                    };
                    Ok(QueuePart {
                        tip,
                        commits,
                        records,
                        text,
                        more,
                    })
                })
                .await
            }
            // A lander merges and pushes with the rights of its token. Here it
            // only gets a word in what everyone sees of the queue.
            Ask::LanderBeat {
                repository,
                lander,
                live,
            } => {
                let (w, p) = self.may(s, &repository, Push).await?;
                let (by, who) = (w.by(), w.by());
                self.work(s, move |h| {
                    let r = places::open(&h.dir, p.id)?;
                    h.landers
                        .beat(p.id, &r, w.account, &who, &lander, live.as_ref())
                })
                .await?;
                self.say(Kind::Answer, s, &LanderIs { by }).await
            }
            Ask::LanderChange {
                repository,
                lander,
                onto,
                last,
                events,
            } => {
                let (w, p) = self.may(s, &repository, Push).await?;
                self.heavy(s, &w, &p)?;
                let by = w.by();
                let took = self
                    .work(s, move |h| {
                        let r = places::open(&h.dir, p.id)?;
                        // Nobody else's, that is: a host that was started again
                        // has not heard of any yet.
                        h.landers.works(p.id, &r, w.account, &by, &lander, &onto)?;
                        Ok(r.queue_from_lander(&by, &onto, &last, events)?)
                    })
                    .await?;
                self.say(Kind::Answer, s, &Took { took }).await
            }
            _ => Err(Bye::Silent),
        }
    }

    /// Answers with what `f` makes of the repository, for who may do `p` there.
    async fn on<T: Serialize + Send + 'static>(
        &mut self,
        s: u32,
        repository: &str,
        p: Permission,
        f: impl FnOnce(&Repo, &By) -> Result<T, RepoError> + Send + 'static,
    ) -> Result<(), Bye> {
        let (w, place) = self.may(s, repository, p).await?;
        // Whoever waits for a landing asks every few seconds: only what
        // changes something counts as work.
        let mut turn = None;
        if p != Permission::Read {
            self.heavy(s, &w, &place)?;
            turn = Some(self.a_turn(s).await?);
        }
        let by = w.by();
        let done = self
            .work(s, move |h| Ok(f(&places::open(&h.dir, place.id)?, &by)?))
            .await?;
        drop(turn);
        self.say(Kind::Answer, s, &done).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t365_a_lander_that_went_silent_makes_room() {
        let t = tempfile::tempdir().unwrap();
        let r = Repo::init_bare(t.path(), None).unwrap();
        let (all, live, by) = (Landers::default(), Live::default(), By::default());
        let beat = |account, name: &str| {
            all.tidy();
            all.beat(1, &r, account, &by, name, Some(&live)).is_ok()
        };
        let silent = |t: Duration| {
            let mut all = all.0.lock().unwrap();
            all.get_mut(&1).unwrap().heard = Instant::now().checked_sub(t).unwrap();
        };
        assert!(beat(1, "a"));
        silent(SILENT - Duration::from_secs(10));
        assert!(!beat(2, "b"), "it may be on its way");
        assert!(beat(1, "a"), "and is heard again");
        assert!(all.0.lock().unwrap()[&1].heard.elapsed() < SILENT / 2);
        silent(Duration::from_secs(61));
        assert!(beat(2, "b"));
        // It cannot go on as if nothing had happened.
        assert!(!beat(1, "a"));
        assert!(all.works(1, &r, 1, &by, "a", "main").is_err());
        assert!(all.works(1, &r, 2, &by, "b", "main").is_ok());
        // And one at work on the host itself keeps the others away.
        assert!(r.hold_lander().unwrap().is_none(), "theirs is held");
        assert!(all.beat(1, &r, 2, &by, "b", None).is_ok());
        let _here = r.hold_lander().unwrap().unwrap();
        assert!(!beat(1, "a"));
        assert!(all.works(1, &r, 1, &by, "a", "main").is_err());
    }
}
