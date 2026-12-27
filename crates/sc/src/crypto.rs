//! Thin wrappers over audited primitives. Nothing here is new cryptography:
//! XChaCha20-Poly1305 (RustCrypto) for sealing, HKDF-SHA256 for subkeys and
//! BLAKE3 (keyed mode) for private object ids. See `docs/security/crypto.md`.

use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// Length of every key in this crate, in bytes.
pub const KEY_LEN: usize = 32;
/// Length of an XChaCha20 nonce, in bytes.
pub const NONCE_LEN: usize = 24;
/// Length of a Poly1305 tag, in bytes.
pub const TAG_LEN: usize = 16;
/// First byte of every sealed message. Bump it if the format ever changes.
pub const SEAL_VERSION: u8 = 1;
/// Bytes added to a plaintext by [`seal`].
pub const SEAL_OVERHEAD: usize = 1 + NONCE_LEN + TAG_LEN;

/// Errors from sealing and opening.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// The operating system's random number generator failed.
    #[error("system random number generator failed")]
    Random,
    /// Wrong key, wrong context, or the data was changed. Deliberately vague.
    #[error("decryption failed: wrong key or data was tampered with")]
    Open,
    /// The sealed data uses a format version this build does not know.
    #[error("unknown sealed-data version {0}")]
    Version(u8),
    /// Key material had the wrong length.
    #[error("key must be {KEY_LEN} bytes")]
    KeyLength,
}

/// A 256-bit secret key. Wiped from memory on drop and never printed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Key([u8; KEY_LEN]);

impl Key {
    /// A fresh key from the operating system's CSPRNG.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut k = [0u8; KEY_LEN];
        getrandom::fill(&mut k).map_err(|_| CryptoError::Random)?;
        Ok(Key(k))
    }

    /// Builds a key from exactly [`KEY_LEN`] bytes.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, CryptoError> {
        let arr: [u8; KEY_LEN] = bytes.try_into().map_err(|_| CryptoError::KeyLength)?;
        Ok(Key(arr))
    }

    /// Raw key bytes. Only for writing a key file; never log them.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }

    /// Derives an independent subkey with HKDF-SHA256 (RFC 5869).
    /// `context` must be a fixed, unique label per use.
    pub fn derive(&self, context: &str) -> Key {
        let hk = Hkdf::<Sha256>::new(Some(b"romagroup-sourcecontrol-v1"), &self.0);
        let mut out = [0u8; KEY_LEN];
        // HKDF-SHA256 can output up to 255*32 bytes, so 32 always fits.
        hk.expand(context.as_bytes(), &mut out)
            .expect("32-byte HKDF output is always valid");
        Key(out)
    }
}

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(<redacted>)")
    }
}

/// Encrypts and authenticates `plaintext`, binding it to `aad`.
///
/// Output: `version(1) || nonce(24) || ciphertext || tag(16)`. The nonce is
/// random; 192-bit nonces make random generation safe for any realistic
/// number of messages under one key.
pub fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Random)?;
    let ct = sc_seal::encrypt(&key.0, nonce, aad, plaintext).ok_or(CryptoError::Open)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(SEAL_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

/// Reverses [`seal`]. Fails if the key, the `aad` or any byte differs.
pub fn open(key: &Key, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>, CryptoError> {
    if sealed.len() < SEAL_OVERHEAD {
        return Err(CryptoError::Open);
    }
    if sealed[0] != SEAL_VERSION {
        return Err(CryptoError::Version(sealed[0]));
    }
    let nonce: [u8; NONCE_LEN] = sealed[1..1 + NONCE_LEN]
        .try_into()
        .map_err(|_| CryptoError::Open)?;
    sc_seal::decrypt(&key.0, nonce, aad, &sealed[1 + NONCE_LEN..]).ok_or(CryptoError::Open)
}

/// A 32-byte object id.
pub type ObjectId = [u8; 32];

/// Id of a public object: plain BLAKE3 of its bytes. Anyone can verify it.
pub fn public_id(data: &[u8]) -> ObjectId {
    *blake3::hash(data).as_bytes()
}

/// Id of a private object: BLAKE3 keyed with a vault subkey, so a server that
/// stores the object cannot confirm a guess of its contents.
pub fn private_id(id_key: &Key, data: &[u8]) -> ObjectId {
    *blake3::keyed_hash(&id_key.0, data).as_bytes()
}

/// Constant-time equality for ids and tags.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Lower-case hex, used for file names and JSON output.
pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(DIGITS[(b >> 4) as usize] as char);
        s.push(DIGITS[(b & 15) as usize] as char);
    }
    s
}

/// Parses lower- or upper-case hex. Returns `None` on any bad character.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let k = Key::generate().unwrap();
        let s = seal(&k, b"ctx", b"hello").unwrap();
        assert_eq!(s.len(), 5 + SEAL_OVERHEAD);
        assert_eq!(open(&k, b"ctx", &s).unwrap(), b"hello");
    }

    #[test]
    fn wrong_key_aad_or_byte_fails() {
        let k = Key::generate().unwrap();
        let other = Key::generate().unwrap();
        let s = seal(&k, b"ctx", b"hello").unwrap();
        assert_eq!(open(&other, b"ctx", &s), Err(CryptoError::Open));
        assert_eq!(open(&k, b"other", &s), Err(CryptoError::Open));
        for i in 1..s.len() {
            let mut t = s.clone();
            t[i] ^= 1;
            assert_eq!(open(&k, b"ctx", &t), Err(CryptoError::Open), "byte {i}");
        }
        let mut v = s.clone();
        v[0] = 9;
        assert_eq!(open(&k, b"ctx", &v), Err(CryptoError::Version(9)));
        assert_eq!(open(&k, b"ctx", &s[..10]), Err(CryptoError::Open));
    }

    /// The published example of XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha-03,
    /// A.3.1). A cipher that is wrong the same way in both directions opens all
    /// that it sealed, and would pass every other test here.
    #[test]
    fn the_cipher_gives_the_published_answer() {
        let to = |from: u8, n: u8| (from..from + n).collect::<Vec<u8>>();
        let text = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
        let aad = [&to(0x50, 4)[..], &to(0xc0, 8)].concat();
        let answer = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb\
                      731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452\
                      2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9\
                      21f9664c97637da9768812f615c68b13b52e\
                      c0875924c1c7987947deafd8780acf49";
        let (key, nonce) = (to(0x80, 32), to(0x40, 24));
        let (k, n) = (key[..].try_into().unwrap(), nonce[..].try_into().unwrap());
        let sealed = sc_seal::encrypt(&k, n, &aad, text).unwrap();
        assert_eq!(hex(&sealed), answer);
        // As it lies in a vault.
        let stored = [&[SEAL_VERSION][..], &nonce, &sealed].concat();
        let key = Key::from_slice(&key).unwrap();
        assert_eq!(open(&key, &aad, &stored).unwrap(), text);
    }

    #[test]
    fn nonces_differ() {
        let k = Key::generate().unwrap();
        let a = seal(&k, b"", b"same").unwrap();
        let b = seal(&k, b"", b"same").unwrap();
        assert_ne!(a[1..25], b[1..25]);
    }

    #[test]
    fn subkeys_are_independent_and_stable() {
        let k = Key::from_slice(&[7u8; 32]).unwrap();
        assert_eq!(k.derive("a").0, k.derive("a").0);
        assert_ne!(k.derive("a").0, k.derive("b").0);
        assert_ne!(k.derive("a").0, k.0);
    }

    #[test]
    fn debug_never_prints_key() {
        let k = Key::from_slice(&[0xAB; 32]).unwrap();
        assert!(!format!("{k:?}").contains("ab"));
        assert!(!format!("{k:?}").contains("171"));
    }

    #[test]
    fn hex_round_trip() {
        assert_eq!(
            unhex(&hex(&[0, 1, 254, 255])).unwrap(),
            vec![0, 1, 254, 255]
        );
        assert!(unhex("zz").is_none());
        assert!(unhex("abc").is_none());
        assert!(unhex("+f").is_none());
    }
}
