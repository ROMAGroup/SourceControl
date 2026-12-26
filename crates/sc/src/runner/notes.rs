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
/// And what the tool is called: a harness may ask for one that there is not.
const TOOL: usize = 100;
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

/// How often a host may refuse a piece before it gets no more.
const REFUSED: u32 = 5;

/// What a host should have, kept by the runner until the run is over: a piece
/// that did not get there would leave no place for all that follow.
#[derive(Default)]
pub struct Held {
    all: String,
    /// The host has all but the last piece.
    there: bool,
    refused: u32,
}

impl Held {
    /// From byte `at` on it is `text`: sends that with `send`, or all of it when
    /// something of it is missing there.
    pub fn put(&mut self, at: u64, text: &str, send: impl FnMut(u64, String) -> bool) {
        let at = usize::try_from(at).unwrap_or(usize::MAX);
        // The run's `sc` is ours, and says where it goes on.
        if at.saturating_add(text.len()) > NOTED || !self.all.is_char_boundary(at) {
            return;
        }
        self.all.truncate(at);
        self.all += text;
        let new = match self.there {
            true => vec![(at as u64, text.into())],
            false => self.whole(),
        };
        self.send(new, send);
    }

    /// Once more what is missing, now that no more comes.
    pub fn end(&mut self, send: impl FnMut(u64, String) -> bool) {
        if !self.there {
            self.send(self.whole(), send);
        }
    }

    /// Also when that is nothing, and something else is there.
    fn whole(&self) -> Vec<(u64, String)> {
        match self.all.is_empty() {
            true => vec![(0, String::new())],
            false => pieces(0, &self.all),
        }
    }

    fn send(&mut self, new: Vec<(u64, String)>, mut send: impl FnMut(u64, String) -> bool) {
        if self.refused >= REFUSED {
            return;
        }
        self.there = new.into_iter().all(|(at, t)| send(at, t));
        self.refused += u32::from(!self.there);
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
        cut(asked, TEXT);
        let long = asked.to_string().len();
        if long > ASKED {
            *asked = json!(format!("(left out: {long} bytes)"));
        }
    }
    if let Some(tool) = v.get_mut("tool") {
        cut(tool, TOOL);
    }
    format!("{v}\n")
}

fn cut(v: &mut Value, letters: usize) {
    match v {
        Value::String(s) => {
            if let Some((i, _)) = s.char_indices().nth(letters) {
                let all = s.chars().count();
                s.truncate(i);
                *s += &format!("\n[shortened; it was {all} letters]");
            }
        }
        Value::Array(a) => a.iter_mut().for_each(|v| cut(v, letters)),
        Value::Object(o) => o.values_mut().for_each(|v| cut(v, letters)),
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

    /// T611: a piece that the host did not take comes with the next one, and
    /// the last one once more; a host that takes none is not asked for ever.
    #[test]
    fn t611_a_piece_that_was_lost_comes_again() {
        let (mut held, mut host) = (Held::default(), String::new());
        let mut step = |held: &mut Held, at: u64, t: &str, works: bool| {
            let send = |at: u64, t: String| {
                if works {
                    assert!(at == 0 || at == host.len() as u64);
                    host.truncate(at as usize);
                    host += &t;
                }
                works
            };
            match t {
                "end" => held.end(send),
                _ => held.put(at, t, send),
            }
            host.clone()
        };
        assert_eq!(step(&mut held, 0, "a\n", true), "a\n");
        assert_eq!(step(&mut held, 2, "b\n", false), "a\n");
        assert_eq!(step(&mut held, 4, "c\n", true), "a\nb\nc\n");
        assert_eq!(step(&mut held, 6, "d\n", true), "a\nb\nc\nd\n");
        assert_eq!(step(&mut held, 8, "e\n", false), "a\nb\nc\nd\n");
        assert_eq!(step(&mut held, 0, "end", true), "a\nb\nc\nd\ne\n");
        // Rewritten to nothing, which did not get there at first.
        step(&mut held, 0, "", false);
        assert_eq!(step(&mut held, 0, "end", true), "");
        let mut asked = 0;
        let mut held = Held::default();
        for i in 0..100 {
            held.put(2 * i, "x\n", |_, _| {
                asked += 1;
                false
            });
        }
        assert_eq!(asked, REFUSED);
    }

    /// T611: a tool that there is not may be asked for by any name.
    #[test]
    fn t611_a_line_fits_in_a_message_whatever_was_asked() {
        // Six bytes each as JSON, and less than ends a transcript.
        let long = "\u{1}".repeat(SAID / 6);
        let l = json!({"time": 1, "tool": long, "asked": {"a": long}, "ok": false, "answer": "no"});
        let new = Notes::default().of(format!("{l}\n").as_bytes());
        assert!(new.len() == 1 && new[0].1.contains("shortened"), "{new:?}");
        assert!(new[0].1.len() < ASKED, "{}", new[0].1.len());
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
