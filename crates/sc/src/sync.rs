//! What a client and the host say to each other over a [`crate::transport`]
//! connection (docs/host.md, "The conversation"). Both sides use these types,
//! so they cannot disagree about a message.
//!
//! The client sends a [`Hello`] and gets a [`Welcome`]. Then it sends one
//! [`Ask`] at a time and gets an answer or a [`Fault`], on the same stream id.

use crate::packet::{Frame, Kind, PacketError};
use crate::repo::{By, Ended, FileLock, Live, LockEvent, QueueEvent};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::fmt;

/// Ids in one offer at most: half a frame, so that the reply fits as well,
/// with 8 bytes more for each.
pub const OFFER: usize = 16 << 10;

/// Commits in one [`Kind::Told`] at most, for the same reason.
pub const TELL: usize = OFFER / 2;

/// Payload of a message with objects at most. Far below what a frame could
/// hold: a message counts only when all of it arrived, so on a bad connection
/// small ones get further, and they take less memory.
pub const PART: usize = 256 << 10;

/// The version of this conversation. A host refuses one it does not know.
pub const PROTOCOL: u32 = 1;

/// First frame from the client.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    /// [`PROTOCOL`].
    pub protocol: u32,
    /// The token to sign in with. Without one, only [`Ask::Health`] and
    /// [`Ask::Ready`] are answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl fmt::Debug for Hello {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let token = self.token.as_ref().map(|_| "(hidden)");
        f.debug_struct("Hello")
            .field("protocol", &self.protocol)
            .field("token", &token)
            .finish()
    }
}

/// The host's reply to a [`Hello`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Welcome {
    /// [`PROTOCOL`].
    pub protocol: u32,
    /// The account the token belongs to: the name everything goes under.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub who: Option<String>,
    /// When the token stops working, in ms since 1970.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<i64>,
    /// From when on the host makes another in its place ([`Ask::Renew`]), if
    /// it ever does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renews: Option<i64>,
}

/// A request.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "ask", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Ask {
    /// Is anyone there?
    Health {},
    /// Can the host do its work now? Answered with [`Ready`].
    Ready {},
    /// The host's own numbers, for a host admin.
    Numbers {},
    /// Uses up an invite: from then on `token` works. The only request that
    /// changes something without a sign-in. Answered with [`Signed`].
    Join {
        /// The invite's code.
        code: String,
        /// A new token, chosen by the client. So an answer that was lost can
        /// be asked for again.
        token: String,
        /// What this computer is called in the list of tokens; the invite's
        /// label if nothing is said.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Makes `token`, new, work in place of the one that signed in, which
    /// goes on until a day after `token` was used. Asked again after a lost
    /// answer, for the same token, it answers the same. Answered with
    /// [`Signed`].
    Renew {
        /// As in [`Ask::Join`].
        token: String,
    },
    /// The sign-ins of the person who signed in and of their agents, those
    /// that work first. A token and those it was renewed from are one.
    /// Answered with a list of [`TokenLine`].
    Tokens {},
    /// Ends one of those now, and what it was renewed from or by: a computer
    /// was lost, say.
    Revoke {
        /// Its number.
        id: i64,
    },
    /// The repositories this token can see. Answered with [`Repositories`].
    Repositories {},
    /// A repository's branches. Answered with [`Refs`].
    Refs {
        /// Which repository.
        repository: String,
    },
    /// Which files are locked. Answered with [`Locks`], a part at a time.
    Locks {
        /// Which repository.
        repository: String,
        /// Those after this path; all from "" on.
        after: String,
    },
    /// Every lock, unlock and break. Answered with [`LockLog`], likewise.
    LockLog {
        /// Which repository.
        repository: String,
        /// From this line on, 0 being the oldest.
        from: usize,
    },
    /// Locks files for the one who signed in, all or none. Answered with
    /// [`Changed`]. The host cannot tell which names are private: the client
    /// never sends one.
    Lock {
        /// Which repository.
        repository: String,
        /// The files.
        paths: Vec<String>,
        /// Why.
        note: String,
    },
    /// Lets go of own locks; with a reason also of others'. Answered with
    /// [`Changed`].
    Unlock {
        /// Which repository.
        repository: String,
        /// The files.
        paths: Vec<String>,
        /// Why someone else's lock is broken.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Takes a branch away. What is on no other branch stays in the
    /// repository, and [`Ask::RestoreBranch`] brings it back. Answered with
    /// [`BranchAt`]; asked again after a lost answer, with the same.
    RemoveBranch {
        /// Which repository.
        repository: String,
        /// The branch.
        branch: String,
        /// The commit it is at, as the client knows it.
        tip: String,
    },
    /// Puts a removed branch back where it was. Answered with [`BranchAt`].
    RestoreBranch {
        /// Which repository.
        repository: String,
        /// The branch.
        branch: String,
        /// The commit it was at, of a removal before the last one: 12
        /// characters or more. (A host that does not know this word refuses
        /// the request, and brings nothing else back.)
        #[serde(default, skip_serializing_if = "Option::is_none")]
        at: Option<String>,
    },
    /// Merges a pushed branch into another, if that settles nothing a person or
    /// test should look at (`sc land`). Answered with [`Pushed`].
    Land {
        /// Which repository.
        repository: String,
        /// The branch.
        branch: String,
        /// The commit it is at, as the client knows it.
        tip: String,
        /// The branch to move.
        onto: String,
    },
    /// The landing queue. Answered with a
    /// [`QueueStatus`](crate::repo::QueueStatus).
    Queue {
        /// Which repository.
        repository: String,
        /// The branch things land on.
        onto: String,
    },
    /// All of one entry of it. Answered with a
    /// [`QueueEntry`](crate::repo::QueueEntry), as the next three.
    QueueEntry {
        /// Which repository.
        repository: String,
        /// Its number.
        id: u64,
    },
    /// Puts a pushed branch in line, for the one who signed in.
    QueueAdd {
        /// Which repository.
        repository: String,
        /// The branch.
        branch: String,
        /// The commit it is at, as the client knows it.
        commit: String,
        /// The branch it is for.
        onto: String,
        /// A word to everyone.
        note: String,
        /// Signed by who may, where the branch's rules name them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vouch: Option<crate::gov::Vouch>,
    },
    /// Takes an entry out.
    QueueRemove {
        /// Which repository.
        repository: String,
        /// Its number.
        id: u64,
    },
    /// Puts an entry at the front.
    QueueFirst {
        /// Which repository.
        repository: String,
        /// Its number.
        id: u64,
    },
    /// Stops the line, or without a reason lets it go on. Answered as
    /// [`Ask::Queue`].
    QueuePause {
        /// Which repository.
        repository: String,
        /// The branch things land on.
        onto: String,
        /// Why.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        why: Option<String>,
    },
    /// Everything that happened to it. Answered with [`QueueLog`], a part at a
    /// time.
    QueueLog {
        /// Which repository.
        repository: String,
        /// From this change on, 0 being the oldest.
        from: usize,
    },
    /// All of the queue, for a lander. Answered with [`QueuePart`].
    QueueTable {
        /// Which repository.
        repository: String,
        /// The state the client knows ([`QueuePart::tip`]).
        known: String,
        /// Bytes of the present one it has already.
        from: usize,
    },
    /// "I land what waits here", said again and again while it is so. Answered
    /// with [`LanderIs`]. Another one is refused meanwhile.
    LanderBeat {
        /// Which repository.
        repository: String,
        /// What the lander calls itself, the same whenever it runs.
        lander: String,
        /// What it does now; nothing when it leaves.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        live: Option<Live>,
    },
    /// What the lander did with the queue. Answered with [`Took`].
    LanderChange {
        /// Which repository.
        repository: String,
        /// As in [`Ask::LanderBeat`].
        lander: String,
        /// The branch it lands on.
        onto: String,
        /// The state of the queue it decided on.
        last: String,
        /// The changes, in order.
        events: Vec<QueueEvent>,
    },
    /// What a repository holds that the client lacks. Answered with
    /// [`Fetched`]; then the host offers objects, and says of which commits it
    /// has approvals and check results ([`Kind::Told`]). The client says after
    /// each what it wants, and after an `End` from the host come the wanted
    /// ones ([`Kind::Part`], [`Kind::Records`]) and an answer.
    Fetch {
        /// Only these branches; if none is named, all but the one with the
        /// encrypted private files.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        branches: Vec<String>,
        /// That one too.
        #[serde(default)]
        sealed: bool,
        /// Which repository.
        repository: String,
        /// Commits the client has: its branches' tips.
        have: Vec<String>,
        /// Commits in the landing queue, with all approvals and results they
        /// have now. What is not in it is left out.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        also: Vec<String>,
    },
    /// Announces a push. Answered with [`Upload`]. Then the client offers
    /// objects, gets back which are wanted and from which byte on
    /// ([`crate::packet::want_list`]), says in the same way of which commits
    /// it has approvals and check results, sends what is wanted of both, and
    /// ends with [`Ask::Finish`] on the same stream.
    Push {
        /// Which repository.
        repository: String,
        /// The id its clones share. An empty repository takes it on.
        id: String,
        /// The branch to move.
        branch: String,
        /// To which commit.
        tip: String,
        /// How many objects will be offered, and their bytes: room is kept
        /// for them.
        objects: u64,
        /// See `objects`.
        bytes: u64,
        /// Room for the approvals and check results that will be named.
        #[serde(default)]
        records: u64,
    },
    /// Everything was sent: judge it and move the branch. Answered with
    /// [`Pushed`].
    Finish {
        /// From [`Upload`].
        upload: i64,
        /// Chosen by the client for this one `sc push`. The same one again,
        /// after a lost answer, is done once and gets the same answer.
        attempt: String,
    },
    /// Starts an agent run on one of the host's runners (docs/runs.md).
    /// Answered with [`RunIs`].
    RunStart {
        /// Which repository.
        repository: String,
        /// Chosen by the client; the same one again is the same run.
        attempt: String,
        /// What it is to do and may reach.
        wish: RunWish,
    },
    /// How a run is. Answered with [`RunIs`].
    RunLook {
        /// Its number.
        run: i64,
    },
    /// The newest runs of the person who asks. Answered with a list of
    /// [`RunIs`].
    Runs {},
    /// Ends a run: what it did goes to its branch. Answered with [`RunIs`].
    RunStop {
        /// Its number.
        run: i64,
        /// Throw its work away, at once.
        #[serde(default)]
        discard: bool,
    },
    /// A message of the harness to the run's tools. Answered with [`RunSaid`];
    /// without a text, ask the same again.
    RunAsk {
        /// Its number.
        run: i64,
        /// 1, 2, 3 and so on. The same one again is the same message.
        n: u64,
        /// One line of JSON-RPC.
        text: String,
    },
    /// The transcript of a run from byte `from` on: what its tools were asked
    /// and answered. Answered with [`RunNotes`].
    RunRead {
        /// Its number.
        run: i64,
        /// 0, or where the last piece ended.
        from: u64,
    },
    /// "I am here", from a runner, all the time. Answered with [`RunOrders`],
    /// after a while if there are none.
    RunTake {
        /// Chosen when the runner was started. While one is there, another
        /// with the same sign-in gets nothing.
        here: String,
        /// The one before it on that computer, which is over: this one takes
        /// its place at once.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<String>,
        /// How many more runs it takes now.
        room: u32,
        /// How long one may last there, in minutes.
        minutes: u32,
        /// Those it has.
        have: Vec<i64>,
    },
    /// From the runner that has it: the run is ready. Answered with nothing.
    RunBegan {
        /// As in [`Ask::RunTake`]: a copy of the sign-in is not enough.
        here: String,
        /// Its number.
        run: i64,
        /// What the agent should know of the project there: its words, not
        /// ours.
        facts: String,
        /// Tools it has there besides those of every run, by the word of the
        /// runner's owner.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        more: Vec<String>,
    },
    /// From the runner: what the tools said last, and what is next? Answered
    /// with [`RunNext`], after a while without one.
    RunWork {
        /// As in [`Ask::RunTake`].
        here: String,
        /// Its number.
        run: i64,
        /// The number of the last message it answered; 0 for none.
        done: u64,
        /// That answer.
        text: String,
    },
    /// From the runner: from byte `at` on, the run's transcript is `text`, and
    /// what was there is gone. Answered with nothing.
    RunNoted {
        /// As in [`Ask::RunTake`].
        here: String,
        /// Its number.
        run: i64,
        /// Its end until now, or 0 when it was rewritten: to hide something.
        at: u64,
        /// Whole lines, each one JSON.
        text: String,
    },
    /// From the runner: it is over. Answered with nothing.
    RunOver {
        /// As in [`Ask::RunTake`].
        here: String,
        /// Its number.
        run: i64,
        /// How it ended.
        end: RunEnd,
    },
}

/// Longest message to a run's tools, and longest answer: with what JSON puts
/// around its quotes, both fit in a frame.
pub const SAID: usize = 400 << 10;

/// Longest transcript of a run that a host keeps, in bytes.
pub const NOTED: usize = 1 << 20;

/// What an agent run is to do, and how much of what its runner allows it is to
/// get: these only take away.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunWish {
    /// The task, in words.
    pub task: String,
    /// What the agent is called, and in its commits.
    pub agent: String,
    /// Its model, for the history.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    /// The branch to start from; the main one if none is named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    /// Files only: no commands.
    #[serde(default)]
    pub confined: bool,
    /// `off`, `listed` or `open`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<String>,
    /// `off`, `public` or `account`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    /// Only these hosts on the web.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hosts: Vec<String>,
    /// Longest it may last.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minutes: Option<u32>,
}

/// An agent run, for the person it works for.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunIs {
    /// Its number on this host.
    pub run: i64,
    /// Which repository.
    pub repository: String,
    /// The branch its work goes to.
    pub branch: String,
    /// `waiting` for a runner, `starting`, `working`, `ending` or `over`.
    pub state: String,
    /// The runner that has it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runner: Option<String>,
    /// When it was asked for, in ms since 1970.
    pub asked: i64,
    /// When its time is up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<i64>,
    /// It has no commands: files only.
    #[serde(default)]
    pub confined: bool,
    /// What it was to get of the web and of GitHub, as in [`RunWish`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web: Option<String>,
    /// See `web`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub github: Option<String>,
    /// What its runner says of the project, once it works.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub facts: Option<String>,
    /// Tools it has besides those of every run, as its runner says.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub more: Vec<String>,
    /// The number of the last message to its tools. None until its runner told
    /// the host, which may have been started anew.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub said: Option<u64>,
    /// Why it ends or ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// How it ended, by the runner's word.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<RunEnd>,
}

/// How a run ended.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RunEnd {
    /// `done`, `no changes`, `failed`, `refused`, `stopped` or `timed out`.
    pub outcome: String,
    /// The agent's closing words, or why it failed.
    pub words: String,
    /// The commit with its work, on its branch here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
}

/// The answer to [`Ask::RunAsk`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunSaid {
    /// What the tools say; "" to a message that has no answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

/// The answer to [`Ask::RunRead`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunNotes {
    /// A piece of it: whole lines.
    pub text: String,
    /// How long all of it is now.
    pub total: u64,
}

/// The answer to [`Ask::RunTake`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunOrders {
    /// A run to begin.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub take: Option<RunOrder>,
    /// Those to end, each with why: their work goes to their branch.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub end: Vec<(i64, String)>,
    /// Those that are over: end them now, nothing of them is taken any more.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub over: Vec<RunGone>,
}

/// A run that is over while its runner still had it.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunGone {
    /// Its number.
    pub run: i64,
    /// Whoever started it threw its work away. Otherwise the runner keeps what
    /// was done, for its owner alone.
    #[serde(default)]
    pub discard: bool,
}

/// A run for a runner to begin.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunOrder {
    /// Its number.
    pub run: i64,
    /// Which repository.
    pub repository: String,
    /// What to sign in with for this run: good for reading that repository
    /// and moving `branch`, until the run is over. The host keeps its hash.
    pub pass: String,
    /// Who it works for.
    pub person: String,
    /// The branch to start from.
    pub from: String,
    /// The branch its work goes to.
    pub branch: String,
    /// When its time is up, counted from now, in ms.
    pub left: i64,
    /// What was asked for.
    pub wish: RunWish,
}

impl fmt::Debug for RunOrder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RunOrder")
            .field("run", &self.run)
            .field("repository", &self.repository)
            .field("branch", &self.branch)
            .finish_non_exhaustive()
    }
}

/// The answer to [`Ask::RunWork`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RunNext {
    /// The next message and its number.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next: Option<(u64, String)>,
}

impl fmt::Debug for Ask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Some hold a token.
        let v = serde_json::to_value(self).unwrap_or_default();
        write!(f, "Ask({})", v["ask"].as_str().unwrap_or("?"))
    }
}

/// The answer to [`Ask::Join`] and [`Ask::Renew`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Signed {
    /// The account's name.
    pub who: String,
    /// When the new token stops working, in ms since 1970.
    pub expires: i64,
}

/// A token without its secret.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TokenLine {
    /// Its number.
    pub id: i64,
    /// Whose: the person or one of their agents.
    pub account: String,
    /// What it is for.
    pub label: String,
    /// `works`, `expired` or `revoked`; of an invite `invite` until it is used,
    /// then `used`.
    pub state: String,
    /// Works until, in ms since 1970.
    pub expires: i64,
    /// Last used, to within an hour.
    pub last_used: Option<i64>,
    /// Of the one asking.
    pub this: bool,
}

/// The answer to [`Ask::Push`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Upload {
    /// Its number. An upload that was cut off goes on under the same one.
    pub upload: i64,
}

/// The answer to [`Ask::Finish`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Pushed {
    /// `pushed`, `created` or `up-to-date`.
    pub outcome: String,
    /// The branch's tip there now.
    pub tip: String,
    /// New commits there.
    pub commits: usize,
    /// New objects there.
    pub objects: usize,
    /// Approvals and check results that found no place there.
    #[serde(default)]
    pub no_place: usize,
    /// Commits of others that came with it and carry a yes to making files
    /// public.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub yes_brought: Vec<String>,
}

/// The answer to [`Ask::RemoveBranch`] and [`Ask::RestoreBranch`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BranchAt {
    /// The commit it was at, or is at again.
    pub tip: String,
    /// How many commits up to there are on no other branch.
    pub only_there: usize,
    /// Where else it was when it was removed before, after a restore that did
    /// not say which it meant.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ends: Vec<Ended>,
}

/// The first answer to [`Ask::Fetch`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fetched {
    /// The repository as it is now.
    #[serde(flatten)]
    pub refs: Refs,
    /// How many objects will be offered. The client takes no more than that.
    pub objects: u64,
    /// Bytes of all of them; likewise.
    pub bytes: u64,
}

/// The answer to [`Ask::Refs`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Refs {
    /// The repository's id.
    pub id: String,
    /// Its main branch.
    pub head: String,
    /// Every branch and its tip.
    pub branches: BTreeMap<String, String>,
    /// Names the state of its file locks: who knows this one need not ask.
    #[serde(default)]
    pub locks: String,
}

/// Payload of an answer with a part of a list, about.
pub const PAGE: usize = 256 << 10;

/// The same for a log. All of it is read for each part, so there are few.
pub const LOG: usize = 8 << 20;

/// The answer to [`Ask::Locks`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Locks {
    /// As [`Refs::locks`]. Another one than in the part before: begin again.
    pub tip: String,
    /// By path.
    pub locks: Vec<FileLock>,
    /// Whether to ask for those after the last of these.
    pub more: bool,
}

/// The answer to [`Ask::LockLog`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockLog {
    /// Oldest first.
    pub events: Vec<LockEvent>,
    /// Whether there are later ones.
    pub more: bool,
}

/// The answer to [`Ask::QueueLog`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueueLog {
    /// Oldest first.
    pub events: Vec<QueueEvent>,
    /// Whether there are later ones.
    pub more: bool,
}

/// The answer to [`Ask::QueueTable`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuePart {
    /// Names this state of the queue. Another one than in the part before:
    /// begin again.
    pub tip: String,
    /// The commits in line.
    pub commits: Vec<String>,
    /// Names the approvals and results those have now.
    pub records: String,
    /// A piece of the queue as JSON; nothing if it is the one the client knows.
    pub text: String,
    /// Whether there is more of it.
    pub more: bool,
}

/// The answer to [`Ask::LanderBeat`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LanderIs {
    /// The account it signed in with: whose name is on what it lands.
    pub by: By,
}

/// The answer to [`Ask::LanderChange`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Took {
    /// `false`: the queue is at another state now, and nothing was changed.
    pub took: bool,
}

/// The answer to [`Ask::Lock`] and [`Ask::Unlock`].
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Changed {
    /// The files, as they are spelled in the lock.
    pub paths: Vec<String>,
}

/// Whether the host can work, and if not, which parts cannot. Only words,
/// since anyone may ask.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Ready {
    /// Everything works.
    pub ready: bool,
    /// Which parts do not.
    pub not: Vec<String>,
}

/// The repositories a token can see.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Repositories {
    /// Name and permission key.
    pub repositories: Vec<(String, String)>,
}

/// Why a request was not done.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum FaultKind {
    /// No token, or one that does not work (any more).
    SignIn,
    /// Signed in, and not allowed.
    NotAllowed,
    /// No such repository, or none this token may know of.
    Unknown,
    /// Too much asked for; wait as long as [`Fault::retry_ms`] says.
    TooMuch,
    /// The host has too much to do; wait likewise.
    Busy,
    /// The request makes no sense to this host.
    BadRequest,
    /// The repository's rules or a size limit say no.
    Refused,
    /// The host is stopping; connect again later.
    Stopping,
    /// Something failed inside the host. Its own log says what.
    Internal,
}

/// The payload of an error frame.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fault {
    /// What kind.
    pub kind: FaultKind,
    /// For a person.
    pub message: String,
    /// How long to wait before the next try.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retry_ms: Option<u64>,
}

impl Fault {
    /// A fault without a waiting time. One that names thousands of files is
    /// cut: too long for a message, it would arrive as no reason at all.
    pub fn new(kind: FaultKind, message: impl Into<String>) -> Fault {
        const LONGEST: usize = 8 << 10;
        let mut message = message.into();
        if message.len() > LONGEST {
            let more = message.len() - LONGEST;
            message.truncate(message.floor_char_boundary(LONGEST));
            message += &format!("... ({more} more bytes)");
        }
        Fault {
            kind,
            message,
            retry_ms: None,
        }
    }
}

/// A frame with `v` as JSON.
pub fn frame<T: Serialize>(kind: Kind, stream: u32, v: &T) -> Result<Frame, PacketError> {
    // Our own types always serialise; an empty payload fails on the other side.
    Frame::new(kind, stream, serde_json::to_vec(v).unwrap_or_default())
}

/// Reads a frame's JSON.
pub fn read<T: DeserializeOwned>(f: &Frame) -> Option<T> {
    serde_json::from_slice(&f.payload).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t345_a_hello_never_prints_its_token_and_unknown_words_are_refused() {
        let h = Hello {
            protocol: 1,
            token: Some("sct_secret".into()),
        };
        assert!(!format!("{h:?}").contains("secret"));
        let read = |s: &str| {
            let f = Frame::new(Kind::Ask, 1, s.as_bytes().to_vec()).unwrap();
            read::<Ask>(&f)
        };
        assert_eq!(read(r#"{"ask":"health"}"#), Some(Ask::Health {}));
        for bad in [
            r#"{"ask":"format-disk"}"#,
            r#"{"ask":"health","and":"more"}"#,
            "",
            "[]",
            "{}",
        ] {
            assert_eq!(read(bad), None, "{bad}");
        }
    }
}
