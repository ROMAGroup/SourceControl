//! Messages as language servers and debug adapters send them: a header with
//! the length, an empty line, JSON. What comes in is a program's word that
//! may be the opened project's: every size has a limit (T444).

use serde_json::Value;
use std::io::{self, BufRead, Read, Write};

/// Longest header.
const HEAD_MAX: usize = 8 << 10;
/// Longest message of a language server.
pub const BODY_MAX: usize = 16 << 20;

/// Writes one message.
pub fn write(to: &mut impl Write, v: &Value) -> io::Result<()> {
    let body = v.to_string();
    write!(to, "Content-Length: {}\r\n\r\n{body}", body.len())?;
    to.flush()
}

fn bad(why: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, why)
}

/// Reads one message of at most `longest` bytes; `None` at the end. An error is one of the other side:
/// nothing after it can be trusted to start where a message starts.
pub fn read(from: &mut impl BufRead, longest: usize) -> io::Result<Option<Value>> {
    let mut head = 0;
    let mut length = None;
    loop {
        let mut line = vec![];
        let left = HEAD_MAX - head;
        let n = from
            .by_ref()
            .take(left as u64 + 1)
            .read_until(b'\n', &mut line)?;
        head += n;
        if n == 0 && head == 0 {
            return Ok(None);
        }
        if head > HEAD_MAX {
            return Err(bad("a message with a header that is too long"));
        }
        if !line.ends_with(b"\n") {
            return Err(bad("it stopped in the middle of a message"));
        }
        let line = line.trim_ascii();
        if line.is_empty() {
            // Some send an empty line between messages.
            if length.is_none() && head <= 2 {
                head = 0;
                continue;
            }
            break;
        }
        let text = std::str::from_utf8(line).map_err(|_| bad("a header that is no text"))?;
        let (k, v) = text
            .split_once(':')
            .ok_or_else(|| bad("something that is no message (does it print to its output?)"))?;
        if k.trim().eq_ignore_ascii_case("content-length") {
            let v = v.trim();
            let digits = !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit());
            let n = v.parse::<usize>().ok().filter(|_| digits);
            let n = n.ok_or_else(|| bad("a length that is none"))?;
            if length.replace(n).is_some_and(|was| was != n) {
                return Err(bad("a message with two lengths"));
            }
        }
    }
    let length = length.ok_or_else(|| bad("a message without a length"))?;
    if length > longest {
        return Err(bad("a message that is too large"));
    }
    // Room as it comes: a length alone costs nothing.
    let mut body = vec![];
    from.by_ref().take(length as u64).read_to_end(&mut body)?;
    if body.len() < length {
        return Err(bad("it stopped in the middle of a message"));
    }
    // Deeply nested JSON is an error of serde_json's.
    serde_json::from_slice(&body)
        .map(Some)
        .map_err(|_| bad("a message that is no JSON"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use serde_json::json;

    fn all(raw: &[u8]) -> (Vec<Value>, Option<String>) {
        let mut from = raw;
        let mut v = vec![];
        loop {
            match read(&mut from, BODY_MAX) {
                Ok(Some(m)) => v.push(m),
                Ok(None) => return (v, None),
                Err(e) => return (v, Some(e.to_string())),
            }
        }
    }

    #[test]
    fn what_is_written_is_read() {
        let mut raw = vec![];
        let v = [json!({"a": "é\r\n"}), json!([1, 2]), json!(null)];
        for x in &v {
            write(&mut raw, x).unwrap();
        }
        assert_eq!(all(&raw), (v.to_vec(), None));
        // Other headers, other letters, an empty line between.
        let raw = b"\r\ncontent-LENGTH:2\r\nContent-Type: x\r\n\r\n{}";
        assert_eq!(all(raw), (vec![json!({})], None));
    }

    #[test]
    fn t444_a_server_cannot_send_what_is_no_message() {
        let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
        for (raw, why) in [
            (b"Hello, I am a server\n".to_vec(), "no message"),
            (b"Content-Length: -1\r\n\r\n{}".to_vec(), "length that is"),
            (b"Content-Length: +2\r\n\r\n{}".to_vec(), "length that is"),
            (b"Content-Length: 99999999999\r\n\r\n".to_vec(), "too large"),
            (b"Content-Length: 5\r\n\r\n{}".to_vec(), "in the middle"),
            (
                b"Content-Length: 2\r\nContent-Length: 3\r\n\r\n{}".to_vec(),
                "two lengths",
            ),
            (b"Content-Type: x\r\n\r\n{}".to_vec(), "without a length"),
            (b"Content-Length: 2\r\n\r\n{]".to_vec(), "no JSON"),
            (vec![b'a'; 1 << 20], "header that is too long"),
            (b"Content-Le".to_vec(), "in the middle"),
            (b"\xff\xfe: 1\n".to_vec(), "no text"),
            (
                format!("Content-Length: {}\r\n\r\n{deep}", deep.len()).into_bytes(),
                "no JSON",
            ),
        ] {
            let (v, said) = all(&raw);
            assert!(v.is_empty());
            let said = said.expect("an error");
            assert!(said.contains(why), "{said} is not about {why}");
        }
    }

    proptest! {
        #[test]
        fn t444_anything_is_read_to_an_end(raw in proptest::collection::vec(any::<u8>(), 0..600)) {
            all(&raw);
            let mut framed = b"Content-Length: 40\r\n\r\n".to_vec();
            framed.extend(&raw);
            all(&framed);
        }
    }
}
