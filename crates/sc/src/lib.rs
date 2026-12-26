//! SourceControl: ROMA's version control system, built for AI agents first.
//!
//! This crate holds the security foundation the rest of the system builds on:
//! sealing and keys ([`crypto`]), the encrypted [`vault`], the wire format
//! ([`packet`]) and TLS [`transport`], the public/private [`policy`] with its
//! secret [`scan`]ner, env-only [`config`], and the HTML [`report`].
//! Design and threat model: `docs/design.md`, `docs/security/`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod access;
pub mod agent;
pub mod audit;
mod boxed;
pub mod config;
pub mod crypto;
pub mod debug;
pub mod env;
pub mod files;
pub mod github;
pub mod gov;
pub mod heard;
pub mod hide;
pub mod host;
pub mod hosts;
pub mod integrity;
pub mod jobs;
pub mod language;
pub(crate) mod licence;
pub mod lockfile;
pub mod merge;
pub mod net;
pub mod origin;
pub mod own;
pub mod packet;
mod pattern;
pub mod policy;
mod python_stdlib;
pub mod remote;
pub mod repo;
pub mod report;
pub mod ring;
pub mod runner;
pub mod running;
pub mod scan;
pub(crate) mod speaker;
pub mod started;
pub mod sync;
pub mod text;
pub mod transport;
pub mod vault;
pub mod web;
pub(crate) mod within;
