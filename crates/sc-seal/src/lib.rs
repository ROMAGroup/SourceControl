//! XChaCha20-Poly1305 as `sc::crypto` uses it, and nothing else. The cipher is
//! generic code, which is built where it is used: in `sc`, that was without
//! optimisation in every test. This crate is built with it (`Cargo.toml` of the
//! workspace). Nonces, versions and what goes with them are `sc::crypto`'s.
#![forbid(unsafe_code)]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

/// `msg` encrypted, with its tag behind it. `None`: it is too long.
pub fn encrypt(key: &[u8; 32], nonce: [u8; 24], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let msg = Payload { msg, aad };
    cipher.encrypt(&XNonce::from(nonce), msg).ok()
}

/// Reverses [`encrypt`]. `None` if the key, the nonce, the `aad` or any byte
/// differs.
pub fn decrypt(key: &[u8; 32], nonce: [u8; 24], aad: &[u8], msg: &[u8]) -> Option<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let msg = Payload { msg, aad };
    cipher.decrypt(&XNonce::from(nonce), msg).ok()
}
