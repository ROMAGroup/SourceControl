//! SourceControl's host: the program on a machine of your own that keeps the
//! shared repositories and lets people and agents reach them. How it works,
//! how to run it and what is not done yet: `docs/host.md`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accounts;
pub mod backup;
pub mod clock;
pub mod db;
pub mod dir;
pub mod error;
pub mod gate;
pub mod jobs;
mod landing;
pub mod limits;
mod log;
pub mod places;
pub mod quota;
pub mod record;
pub mod runs;
mod schema;
pub mod server;
pub mod setup;
mod transfer;
pub mod uploads;
pub mod whole;

pub use error::DbError;
