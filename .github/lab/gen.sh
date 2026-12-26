#!/bin/bash
# gen.sh <relay.rs> <outdir>
set -e
o=$2; mkdir -p $o/src/debug
cat > $o/Cargo.toml <<'T'
[package]
name = "lab"
version = "0.1.0"
edition = "2024"
[dependencies]
socket2 = { version = "0.6", features = ["all"] }
getrandom = "0.4"
tempfile = "3"
[target.'cfg(windows)'.dependencies]
filedescriptor = "0.8.3"
[workspace]
T
cat > $o/src/lib.rs <<'T'
#![allow(dead_code)]
pub mod env { pub fn private_dir(d: &std::path::Path) -> crate::debug::Result<()> { std::fs::create_dir_all(d)?; Ok(()) } }
pub mod started { pub fn program(n: impl AsRef<std::ffi::OsStr>) -> std::process::Command { std::process::Command::new(n) } }
pub mod crypto { pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() } }
pub mod debug {
    pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
    pub fn usage<T>(m: impl Into<String>) -> Result<T> { Err(m.into().into()) }
    mod relay;
    pub use relay::relay;
}
T
cat $1 lab.rs > $o/src/debug/relay.rs
