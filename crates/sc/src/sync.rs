//! What a client and the host say to each other over a [`crate::transport`]
//! connection (docs/host.md, "The conversation"). Both sides use these types,
//! so they cannot disagree about a message.
//!
//! The client sends a [`Hello`] and gets a [`Welcome`]. Then it sends one
//! [`Ask`] at a time and gets an answer or a [`Fault`], on the same stream id.

use crate::packet::{Frame, Kind, PacketError};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fmt;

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
}

/// A request.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "ask", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Ask {
    /// Is anyone there?
    Health {},
    /// Can the host do its work now? Answered with [`Ready`].
    Ready {},
    /// The host's own numbers, for a host admin.
    Numbers {},
    /// The repositories this token can see. Answered with [`Repositories`].
    Repositories {},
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
