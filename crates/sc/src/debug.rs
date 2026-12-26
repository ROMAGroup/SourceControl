//! Debugging (docs/debug.md, threats T470 to T478): a program stops where
//! someone wants it to, goes on step by step, and shows what its variables
//! hold, with the debuggers the person already has.
//!
//! Debugging runs the project's program, so it is held to what starting it
//! is held to (`jobs`): it gets the project's environment, an agent's runs
//! in its sandbox or not at all, and the values of secrets are hidden in
//! whatever comes back. On top of that:
//!
//! - nothing starts by itself: each session is one that somebody asked for,
//!   with a command they saw;
//! - [`adapters`] says which debugger is started. No file of the project
//!   can name another, attach to a program that runs already, or have one
//!   started on another computer;
//! - a debugger is spoken to over its input and output, or over a socket
//!   that only this account can open. No port is opened;
//! - what a debugger says is the program's word: sizes have limits, places
//!   are checked, text is cleaned, and it can ask for nothing.

pub mod adapters;
mod prints;
mod relay;
pub(crate) mod talk;

pub use relay::relay;
pub use talk::{Debug, Heard, MARK};

/// What is wrong.
#[derive(Debug, thiserror::Error)]
pub enum DebugError {
    /// Something to fix.
    #[error("{0}")]
    Usage(String),
    /// The project's environment on this computer.
    #[error(transparent)]
    Env(#[from] crate::env::EnvError),
    /// The build before it.
    #[error(transparent)]
    Job(#[from] crate::jobs::JobError),
    /// A file to show.
    #[error(transparent)]
    Language(#[from] crate::language::LanguageError),
    /// The person's own folder.
    #[error(transparent)]
    Access(#[from] crate::access::AccessError),
    /// Files and programs.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

type Result<T> = std::result::Result<T, DebugError>;

fn usage<T>(m: impl Into<String>) -> Result<T> {
    Err(DebugError::Usage(m.into()))
}
