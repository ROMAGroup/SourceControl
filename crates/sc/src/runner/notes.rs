//! The transcript of a run, on its way to the person who started it
//! (docs/runs.md, T610 to T612): what goes to the host each time that there
//! is more of it.
//!
//! The run's own `sc` keeps it as every open run's (`agent::note_call`), with
//! secrets hidden, and hides one again when it becomes known later. So what was
//! sent is compared with what is there, and sent anew when it changed.

use crate::sync::{NOTED, SAID};
use serde_json::{Value, json};

/// The longest text in what a tool was asked that is sent whole, in letters. A
/// file that it wrote is on the branch.
const TEXT: usize = 2000;
/// And all of what it was asked, in bytes.
const ASKED: usize = 16 << 10;
/// The last line of one that is longer than a host keeps.
const CUT: &str = "{\"cut\":true}\n";

/// What of a transcript was sent.
pub struct Notes {
    /// The bytes of the original that are done, and their hash.
    done: usize,
    was: blake3::Hash,
    /// How long what was sent is.
    sent: usize,
    full: bool,
}

impl Default for Notes {
    fn default() -> Notes {
        Notes {
            done: 0,
            was: blake3::hash(b""),
            sent: 0,
            full: false,
        }
    }
}

impl Notes {
    /// The pieces to send now that `all` is the transcript: from which byte of
    /// what the host has, and the text.
    pub fn of(&mut self, all: &[u8]) -> Vec<(u64, String)> {
        let same = all
            .get(..self.done)
            .is_some_and(|a| blake3::hash(a) == self.was);
        let anew = !same;
        if anew {
            *self = Notes::default();
        }
        let from = self.sent;
        let mut new = String::new();
        while !self.full
            && let Some(n) = all[self.done..].iter().position(|b| *b == b'\n')
        {
            let l = shorter(&all[self.done..self.done + n]);
            if self.sent + l.len() + CUT.len() > NOTED {
                self.full = true;
                new += CUT;
                break;
            }
            self.done += n + 1;
            self.sent += l.len();
            new += &l;
        }
        self.was = blake3::hash(&all[..self.done]);
        let mut out = pieces(from as u64, &new);
        if anew && out.is_empty() {
            out.push((0, String::new()));
        }
        out
    }
}

/// `text`, which begins at `at`, in pieces of whole lines that fit in a message.
fn pieces(mut at: u64, text: &str) -> Vec<(u64, String)> {
    let mut out: Vec<(u64, String)> = vec![];
    for l in text.split_inclusive('\n') {
        match out.last_mut() {
            Some((_, p)) if p.len() + l.len() <= SAID => *p += l,
            _ => out.push((at, l.into())),
        }
        at += l.len() as u64;
    }
    out
}

/// A line of it with long texts shortened; nothing, if it is none.
fn shorter(line: &[u8]) -> String {
    let Ok(mut v) = serde_json::from_slice::<Value>(line) else {
        return String::new();
    };
    if let Some(asked) = v.get_mut("asked") {
        cut(asked);
        let long = asked.to_string().len();
        if long > ASKED {
            *asked = json!(format!("(left out: {long} bytes)"));
        }
    }
    format!("{v}\n")
}

fn cut(v: &mut Value) {
    match v {
        Value::String(s) => {
            if let Some((i, _)) = s.char_indices().nth(TEXT) {
                let all = s.chars().count();
                s.truncate(i);
                *s += &format!("\n[shortened; it was {all} letters]");
            }
        }
        Value::Array(a) => a.iter_mut().for_each(cut),
        Value::Object(o) => o.values_mut().for_each(cut),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What the host has after these pieces.
    fn put(have: &mut String, new: Vec<(u64, String)>) {
        for (at, t) in new {
            assert!(t.len() <= SAID && (at == 0 || at == have.len() as u64));
            have.truncate(at as usize);
            *have += &t;
        }
    }

    fn line(n: usize, text: &str) -> String {
        json!({"time": n, "tool": "run", "asked": {"command": text}, "ok": true, "answer": "a"})
            .to_string()
            + "\n"
    }

    /// T612: what was hidden after it was sent is gone from what was sent.
    #[test]
    fn t612_what_is_hidden_later_is_sent_anew() {
        let (mut n, mut have) = (Notes::default(), String::new());
        let mut all = line(1, "echo hunter2hunter2");
        put(&mut have, n.of(all.as_bytes()));
        all += &line(2, "ls");
        let more = n.of(all.as_bytes());
        assert_eq!(more.len(), 1);
        assert_eq!(more[0].0, have.len() as u64, "only what is new");
        put(&mut have, more);
        assert_eq!(have, all);
        assert_eq!(n.of(all.as_bytes()), [], "nothing new");
        all = all.replace("hunter2hunter2", "[secret A]");
        put(&mut have, n.of(all.as_bytes()));
        assert_eq!(have, all);
        // Also where all of it is as long as it was.
        all = all.replace("[secret A]", "[secret B]");
        put(&mut have, n.of(all.as_bytes()));
        assert_eq!(have, all);
        put(&mut have, n.of(b""));
        assert_eq!(have, "");
    }

    /// T611: a transcript never grows past what a host keeps, and says so.
    #[test]
    fn t611_a_long_transcript_is_cut_and_says_so() {
        let (mut n, mut have) = (Notes::default(), String::new());
        let long = "x".repeat(300 << 10);
        let mut all = line(0, &long);
        put(&mut have, n.of(all.as_bytes()));
        assert!(have.len() < 3000 && have.contains("it was 307200 letters"));
        // Many short ones are as long.
        let many: Vec<_> = (0..20_000).collect();
        all += &format!("{}\n", json!({"asked": many, "tool": "run"}));
        put(&mut have, n.of(all.as_bytes()));
        assert!(have.len() < 4000 && have.contains("left out"), "{have}");
        for i in 0..600 {
            all += &line(i, &"é".repeat(1999));
            put(&mut have, n.of(all.as_bytes()));
        }
        assert!(have.len() <= NOTED && have.len() > NOTED - 8000);
        assert!(have.ends_with(CUT) && have.matches("\"cut\"").count() == 1);
        // At once it is the same.
        let mut again = String::new();
        put(&mut again, Notes::default().of(all.as_bytes()));
        assert!(have == again);
        // A line that is not all there yet waits, and what is none is left out.
        let (mut n, mut have) = (Notes::default(), String::new());
        put(&mut have, n.of(b"{\"time\":1"));
        assert_eq!(have, "");
        put(&mut have, n.of(b"{\"time\":1}\nnone\n{\"time\":2}\n"));
        assert_eq!(have, "{\"time\":1}\n{\"time\":2}\n");
    }
}
