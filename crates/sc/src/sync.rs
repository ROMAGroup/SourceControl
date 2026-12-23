//! What a client and the host say to each other over a [`crate::transport`]
//! connection (docs/host.md, "The conversation"). Both sides use these types,
//! so they cannot disagree about a message.
//!
//! The client sends a [`Hello`] and gets a [`Welcome`]. Then it sends one
//! [`Ask`] at a time and gets an answer or a [`Fault`], on the same stream id.

use crate::packet::{Frame, Kind, PacketError};
use crate::repo::{FileLock, LockEvent, Records};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::fmt;

/// Ids in one offer at most: half a frame, so that the reply fits as well,
/// with 8 bytes more for each.
pub const OFFER: usize = 16 << 10;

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
    /// goes on for a day. Answered with [`Signed`].
    Renew {
        /// As in [`Ask::Join`].
        token: String,
    },
    /// The tokens of the person who signed in and of their agents. Answered
    /// with a list of [`TokenLine`].
    Tokens {},
    /// Ends one of those now: a computer was lost, say.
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
    /// What a repository holds that the client lacks. Answered with
    /// [`Fetched`]; then the host offers objects, the client says which it wants after
    /// each offer, and after an `End` from the host come the wanted ones and
    /// a [`Vec<Records>`](Records) as an answer.
    Fetch {
        /// Only these branches; all if none is named.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        branches: Vec<String>,
        /// Which repository.
        repository: String,
        /// Commits the client has: its branches' tips.
        have: Vec<String>,
    },
    /// Announces a push. Answered with [`Upload`]. Then the client offers
    /// objects, gets back which are wanted and from which byte on
    /// ([`crate::packet::want_list`]), sends those, and ends with
    /// [`Ask::Finish`] on the same stream.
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
    },
    /// Everything was sent: judge it and move the branch. Answered with
    /// [`Pushed`].
    Finish {
        /// From [`Upload`].
        upload: i64,
        /// Chosen by the client for this one `sc push`. The same one again,
        /// after a lost answer, is done once and gets the same answer.
        attempt: String,
        /// Approvals and check results that go with the commits.
        records: Vec<Records>,
    },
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
    /// The one asking.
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
    /// A fault without a waiting time.
    pub fn new(kind: FaultKind, message: impl Into<String>) -> Fault {
        Fault {
            kind,
            message: message.into(),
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
    fn t245_a_hello_never_prints_its_token_and_unknown_words_are_refused() {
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
