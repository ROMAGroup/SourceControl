//! Wire framing for SourceControl traffic. Frames always travel inside TLS 1.3
//! (see [`crate::transport`]); this layer adds no cryptography. It only makes
//! message boundaries explicit and bounds every allocation, so a hostile peer
//! cannot make us read or buffer more than [`MAX_PAYLOAD`] per frame.
//!
//! ```text
//! offset  size  field
//! 0       2     magic "SC"
//! 2       1     version (1)
//! 3       1     kind
//! 4       4     stream id, big endian (lets many transfers share a connection)
//! 8       4     payload length, big endian
//! 12      n     payload
//! ```

/// Frame header length in bytes.
pub const HEADER_LEN: usize = 12;
/// Largest payload a frame may carry. Larger objects are split into chunks.
pub const MAX_PAYLOAD: usize = 1 << 20;
/// Protocol version this build speaks.
pub const VERSION: u8 = 1;
const MAGIC: [u8; 2] = *b"SC";

/// What a frame means. Unknown kinds are rejected, never ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// First frame each side sends; payload is a JSON capability object.
    Hello = 1,
    /// Request for objects; payload is a list of 32-byte ids.
    Want = 2,
    /// Object data; payload is a 32-byte id followed by bytes.
    Object = 3,
    /// Receiver confirms objects; payload is a list of 32-byte ids.
    Ack = 4,
    /// Error report; payload is JSON ([`crate::sync::Fault`]).
    Error = 5,
    /// Liveness check; payload echoed back in [`Kind::Pong`].
    Ping = 6,
    /// Reply to [`Kind::Ping`].
    Pong = 7,
    /// Sender is done with this stream.
    End = 8,
    /// A request; payload is JSON ([`crate::sync::Ask`]).
    Ask = 9,
    /// What a request is answered with; payload is JSON.
    Answer = 10,
    /// Objects the sender could send; payload is a list of 32-byte ids. The
    /// other side replies with a [`Kind::Want`] of those it lacks.
    Offer = 11,
    /// Pieces of objects; see [`crate::sync::pieces`].
    Part = 12,
    /// Commits for which the sender has approvals or check results; see
    /// [`told_list`]. The other side replies with a [`Kind::Want`] of those of
    /// which it has others or none.
    Told = 13,
    /// Those of some commits; payload is JSON
    /// (a list of [`crate::repo::Records`]).
    Records = 14,
    /// The beginning of an answer too long for one frame; the rest follows on
    /// the same stream, and its last piece as a [`Kind::Answer`].
    More = 15,
}

impl Kind {
    fn from_u8(b: u8) -> Option<Kind> {
        Some(match b {
            1 => Kind::Hello,
            2 => Kind::Want,
            3 => Kind::Object,
            4 => Kind::Ack,
            5 => Kind::Error,
            6 => Kind::Ping,
            7 => Kind::Pong,
            8 => Kind::End,
            9 => Kind::Ask,
            10 => Kind::Answer,
            11 => Kind::Offer,
            12 => Kind::Part,
            13 => Kind::Told,
            14 => Kind::Records,
            15 => Kind::More,
            _ => return None,
        })
    }
}

/// One decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Frame type.
    pub kind: Kind,
    /// Stream this frame belongs to.
    pub stream: u32,
    /// Payload bytes, at most [`MAX_PAYLOAD`].
    pub payload: Vec<u8>,
}

/// Why a byte sequence is not a valid frame. Any of these should close the
/// connection: after a framing error the byte stream cannot be trusted.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PacketError {
    /// First two bytes were not "SC".
    #[error("bad magic")]
    Magic,
    /// Peer speaks a version we don't.
    #[error("unsupported protocol version {0}")]
    Version(u8),
    /// Unknown frame kind.
    #[error("unknown frame kind {0}")]
    Kind(u8),
    /// Declared payload is larger than allowed.
    #[error("payload of {0} bytes exceeds the limit")]
    TooLarge(u32),
    /// More bytes fed than one maximum frame; drain frames between feeds.
    #[error("decoder buffer full")]
    BufferFull,
    /// Object frame shorter than its 32-byte id.
    #[error("object frame missing its id")]
    ShortObject,
}

impl Frame {
    /// Builds a frame, refusing payloads over [`MAX_PAYLOAD`].
    pub fn new(kind: Kind, stream: u32, payload: Vec<u8>) -> Result<Frame, PacketError> {
        if payload.len() > MAX_PAYLOAD {
            return Err(PacketError::TooLarge(
                payload.len().min(u32::MAX as usize) as u32
            ));
        }
        Ok(Frame {
            kind,
            stream,
            payload,
        })
    }

    /// Builds an [`Kind::Object`] frame: id then data.
    pub fn object(stream: u32, id: &[u8; 32], data: &[u8]) -> Result<Frame, PacketError> {
        let mut p = Vec::with_capacity(32 + data.len());
        p.extend_from_slice(id);
        p.extend_from_slice(data);
        Frame::new(Kind::Object, stream, p)
    }

    /// Splits an [`Kind::Object`] payload into id and data.
    pub fn object_parts(&self) -> Result<([u8; 32], &[u8]), PacketError> {
        if self.kind != Kind::Object || self.payload.len() < 32 {
            return Err(PacketError::ShortObject);
        }
        let mut id = [0u8; 32];
        id.copy_from_slice(&self.payload[..32]);
        Ok((id, &self.payload[32..]))
    }

    /// Appends the encoded frame to `out`.
    pub fn encode_into(&self, out: &mut Vec<u8>) {
        out.reserve(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&MAGIC);
        out.push(VERSION);
        out.push(self.kind as u8);
        out.extend_from_slice(&self.stream.to_be_bytes());
        // Payload length was checked in `new`, so it fits in u32.
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
    }

    /// The encoded frame as a new buffer.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        self.encode_into(&mut v);
        v
    }
}

/// Bytes in front of each piece in a [`Kind::Part`] frame.
pub const PIECE_HEADER: usize = 32 + 8 + 8 + 4;

/// Some of an object's stored bytes. One [`Kind::Part`] frame holds as many
/// pieces as fit, so many small objects cost one frame.
///
/// ```text
/// 32 id, 8 size of the whole object, 8 where this piece begins,
/// 4 its length (all big endian), then its bytes
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece<'a> {
    /// The object.
    pub id: [u8; 32],
    /// Size of all of it.
    pub total: u64,
    /// Where this piece begins.
    pub from: u64,
    /// Its bytes.
    pub bytes: &'a [u8],
}

impl Piece<'_> {
    /// Appends this piece to a payload.
    pub fn put(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.total.to_be_bytes());
        out.extend_from_slice(&self.from.to_be_bytes());
        // A frame, and so a piece, is at most MAX_PAYLOAD long.
        out.extend_from_slice(&(self.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(self.bytes);
    }
}

/// Reads the pieces of a [`Kind::Part`] payload. `None` if any of it does not
/// read, or a piece reaches past the end of its object.
pub fn pieces(mut p: &[u8]) -> Option<Vec<Piece<'_>>> {
    let mut out = Vec::new();
    while !p.is_empty() {
        let (id, rest) = p.split_first_chunk::<32>()?;
        let (total, rest) = rest.split_first_chunk::<8>()?;
        let (from, rest) = rest.split_first_chunk::<8>()?;
        let (len, rest) = rest.split_first_chunk::<4>()?;
        let (total, from) = (u64::from_be_bytes(*total), u64::from_be_bytes(*from));
        let len = u32::from_be_bytes(*len) as usize;
        let (bytes, rest) = rest.split_at_checked(len)?;
        // An empty piece would let a frame hold twenty thousand of them that
        // bring nothing.
        if bytes.is_empty() || from.checked_add(len as u64)? > total {
            return None;
        }
        out.push(Piece {
            id: *id,
            total,
            from,
            bytes,
        });
        p = rest;
    }
    Some(out)
}

/// Reads a payload that is a list of ids, as hex.
pub fn ids(p: &[u8]) -> Option<Vec<String>> {
    let (all, []) = p.as_chunks::<32>() else {
        return None;
    };
    Some(all.iter().map(|b| crate::crypto::hex(b)).collect())
}

/// A payload that lists `ids`; `None` if one is not an id.
pub fn id_list(ids: &[String]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(ids.len() * 32);
    for i in ids {
        out.extend(crate::crypto::unhex(i).filter(|b| b.len() == 32)?);
    }
    Some(out)
}

/// A payload that lists commits, each with the name of its records; `None` if
/// one of either is not an id.
pub fn told_list(all: &[(String, String)]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(all.len() * 64);
    for id in all.iter().flat_map(|(commit, name)| [commit, name]) {
        out.extend(crate::crypto::unhex(id).filter(|b| b.len() == 32)?);
    }
    Some(out)
}

/// Reads a [`told_list`].
pub fn told(p: &[u8]) -> Option<Vec<(String, String)>> {
    let (all, []) = p.as_chunks::<64>() else {
        return None;
    };
    let hex = crate::crypto::hex;
    Some(all.iter().map(|b| (hex(&b[..32]), hex(&b[32..]))).collect())
}

/// A payload that says which objects are wanted, and from which byte on: more
/// than 0 for one of which the receiver has the beginning. `None` if an id is
/// none.
pub fn want_list(wants: &[(String, u64)]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(wants.len() * 40);
    for (id, from) in wants {
        out.extend(crate::crypto::unhex(id).filter(|b| b.len() == 32)?);
        out.extend(from.to_be_bytes());
    }
    Some(out)
}

/// Reads a [`want_list`].
pub fn wants(p: &[u8]) -> Option<Vec<(String, u64)>> {
    let (all, []) = p.as_chunks::<40>() else {
        return None;
    };
    let one = |b: &[u8; 40]| {
        let (id, from) = b.split_first_chunk::<32>()?;
        Some((
            crate::crypto::hex(id),
            u64::from_be_bytes(from.try_into().ok()?),
        ))
    };
    all.iter().map(one).collect()
}

/// Parsed header. Validated before any payload byte is buffered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Frame type.
    pub kind: Kind,
    /// Stream id.
    pub stream: u32,
    /// Payload length, already checked against [`MAX_PAYLOAD`].
    pub len: usize,
}

/// Parses and validates a 12-byte header.
pub fn parse_header(h: &[u8; HEADER_LEN]) -> Result<Header, PacketError> {
    if h[..2] != MAGIC {
        return Err(PacketError::Magic);
    }
    if h[2] != VERSION {
        return Err(PacketError::Version(h[2]));
    }
    let kind = Kind::from_u8(h[3]).ok_or(PacketError::Kind(h[3]))?;
    let stream = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    let len = u32::from_be_bytes([h[8], h[9], h[10], h[11]]);
    if len as usize > MAX_PAYLOAD {
        return Err(PacketError::TooLarge(len));
    }
    Ok(Header {
        kind,
        stream,
        len: len as usize,
    })
}

/// Incremental decoder for a byte stream. Feed it whatever arrived; take out
/// whole frames. Buffers at most one header plus one maximum payload.
#[derive(Default)]
pub struct Decoder {
    buf: Vec<u8>,
}

impl Decoder {
    /// An empty decoder.
    pub fn new() -> Decoder {
        Decoder::default()
    }

    /// Adds received bytes. Refuses to hold more than one maximum frame
    /// (header plus [`MAX_PAYLOAD`]); call [`Decoder::next_frame`] until it
    /// returns `Ok(None)` before feeding more.
    pub fn feed(&mut self, bytes: &[u8]) -> Result<(), PacketError> {
        if self.buf.len() + bytes.len() > HEADER_LEN + MAX_PAYLOAD {
            return Err(PacketError::BufferFull);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Returns the next whole frame, `Ok(None)` if more bytes are needed, or
    /// an error if the stream is invalid. Validates the header before waiting
    /// for the payload, so an oversized length fails at once.
    pub fn next_frame(&mut self) -> Result<Option<Frame>, PacketError> {
        if self.buf.len() < HEADER_LEN {
            if self.buf.len() >= 2 && self.buf[..2] != MAGIC {
                return Err(PacketError::Magic);
            }
            return Ok(None);
        }
        let mut h = [0u8; HEADER_LEN];
        h.copy_from_slice(&self.buf[..HEADER_LEN]);
        let hdr = parse_header(&h)?;
        if self.buf.len() < HEADER_LEN + hdr.len {
            return Ok(None);
        }
        let payload = self.buf[HEADER_LEN..HEADER_LEN + hdr.len].to_vec();
        self.buf.drain(..HEADER_LEN + hdr.len);
        Ok(Some(Frame {
            kind: hdr.kind,
            stream: hdr.stream,
            payload,
        }))
    }

    /// Bytes buffered but not yet returned as a frame.
    pub fn pending(&self) -> usize {
        self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn round_trip_and_split_delivery() {
        let a = Frame::new(Kind::Hello, 0, b"{}".to_vec()).unwrap();
        let b = Frame::object(7, &[9; 32], b"data").unwrap();
        let mut bytes = a.encode();
        b.encode_into(&mut bytes);
        let mut d = Decoder::new();
        let mut got = Vec::new();
        for byte in bytes {
            d.feed(&[byte]).unwrap();
            while let Some(f) = d.next_frame().unwrap() {
                got.push(f);
            }
        }
        assert_eq!(got, vec![a, b.clone()]);
        assert_eq!(b.object_parts().unwrap(), ([9; 32], &b"data"[..]));
        assert_eq!(d.pending(), 0);
    }

    #[test]
    fn rejects_bad_headers() {
        let good = Frame::new(Kind::Ping, 1, vec![]).unwrap().encode();
        let mut m = good.clone();
        m[0] = b'X';
        assert_eq!(decode_one(&m), Err(PacketError::Magic));
        let mut v = good.clone();
        v[2] = 2;
        assert_eq!(decode_one(&v), Err(PacketError::Version(2)));
        let mut k = good.clone();
        k[3] = 0;
        assert_eq!(decode_one(&k), Err(PacketError::Kind(0)));
        let mut l = good.clone();
        l[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(decode_one(&l), Err(PacketError::TooLarge(u32::MAX)));
    }

    #[test]
    fn oversized_payload_refused_at_build() {
        assert!(Frame::new(Kind::Object, 0, vec![0; MAX_PAYLOAD + 1]).is_err());
        assert!(Frame::new(Kind::Object, 0, vec![0; MAX_PAYLOAD]).is_ok());
    }

    fn decode_one(b: &[u8]) -> Result<Option<Frame>, PacketError> {
        let mut d = Decoder::new();
        d.feed(b).unwrap();
        d.next_frame()
    }

    proptest! {
        #[test]
        fn decoder_never_panics(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let mut d = Decoder::new();
            d.feed(&data).unwrap();
            for _ in 0..data.len() + 1 {
                match d.next_frame() {
                    Ok(Some(f)) => prop_assert!(f.payload.len() <= MAX_PAYLOAD),
                    Ok(None) | Err(_) => break,
                }
            }
        }

        #[test]
        fn pieces_never_panic_and_never_reach_past_their_object(data in proptest::collection::vec(any::<u8>(), 0..4096)) {
            for p in pieces(&data).unwrap_or_default() {
                prop_assert!(!p.bytes.is_empty() && p.from + p.bytes.len() as u64 <= p.total);
            }
            let _ = ids(&data);
        }

        #[test]
        fn pieces_round_trip(all in proptest::collection::vec(
            (any::<[u8; 32]>(), 0u64..1 << 40, 0u64..1 << 40, proptest::collection::vec(any::<u8>(), 1..300)), 0..8),
            cut in 0usize..40) {
            let mut raw = Vec::new();
            let all: Vec<Piece> = all.iter().map(|(id, from, more, bytes)| Piece {
                id: *id, total: from + bytes.len() as u64 + more, from: *from, bytes,
            }).collect();
            all.iter().for_each(|p| p.put(&mut raw));
            prop_assert_eq!(pieces(&raw), Some(all.clone()));
            // Cut short anywhere inside the last one, it is refused whole.
            if cut > 0 && !all.is_empty() {
                prop_assert_eq!(pieces(&raw[..raw.len() - cut.min(all[all.len() - 1].bytes.len() + 40)]).is_some(), false);
            }
        }

        #[test]
        fn any_valid_frame_round_trips(kind in 1u8..=12, stream: u32,
                                       payload in proptest::collection::vec(any::<u8>(), 0..2048)) {
            let f = Frame::new(Kind::from_u8(kind).unwrap(), stream, payload).unwrap();
            prop_assert_eq!(decode_one(&f.encode()).unwrap(), Some(f));
        }
    }
}
