//! Line-level three-way merge and readable diffs for text files.

use similar::{Algorithm, DiffTag, TextDiff, capture_diff_slices};

struct Hunk<'a> {
    /// Replace `base[start..end]` ...
    start: usize,
    end: usize,
    /// ... with `side[new_start..new_end]`.
    new_start: usize,
    new_end: usize,
    side: &'a [&'a str],
}

impl<'a> Hunk<'a> {
    fn lines(&self) -> &'a [&'a str] {
        &self.side[self.new_start..self.new_end]
    }
}

fn lines(s: &str) -> Vec<&str> {
    s.split_inclusive('\n').collect()
}

fn hunks<'a>(base: &[&str], side: &'a [&'a str]) -> Vec<Hunk<'a>> {
    let mut out: Vec<Hunk<'a>> = Vec::new();
    for op in capture_diff_slices(Algorithm::Myers, base, side) {
        let (tag, old, new) = op.as_tag_tuple();
        if tag == DiffTag::Equal {
            continue;
        }
        match out.last_mut() {
            // A delete followed by an insert at the same place is one hunk.
            Some(h) if h.end == old.start && h.new_end == new.start => {
                h.end = old.end;
                h.new_end = new.end;
            }
            _ => out.push(Hunk {
                start: old.start,
                end: old.end,
                new_start: new.start,
                new_end: new.end,
                side,
            }),
        }
    }
    out
}

fn apply(base: &[&str], hs: &[&Hunk], start: usize, end: usize) -> String {
    let mut out = String::new();
    let mut pos = start;
    for h in hs {
        for l in &base[pos..h.start] {
            out.push_str(l);
        }
        for l in h.lines() {
            out.push_str(l);
        }
        pos = h.end;
    }
    for l in &base[pos..end] {
        out.push_str(l);
    }
    out
}

fn push_block(out: &mut String, s: &str) {
    out.push_str(s);
    if !s.is_empty() && !s.ends_with('\n') {
        out.push('\n');
    }
}

/// Merges `ours` and `theirs`, both edited from `base`. Returns the result
/// and how many conflicts it holds; each conflict is written between
/// `<<<<<<< ours` / `=======` / `>>>>>>> <theirs_name>` markers.
pub fn merge3(base: &str, ours: &str, theirs: &str, theirs_name: &str) -> (String, usize) {
    let b = lines(base);
    let o = lines(ours);
    let t = lines(theirs);
    let ho = hunks(&b, &o);
    let ht = hunks(&b, &t);
    let (mut i, mut j) = (0, 0);
    let mut pos = 0;
    let mut out = String::new();
    let mut conflicts = 0;
    while i < ho.len() || j < ht.len() {
        // Start a cluster at the earliest hunk.
        let take_ours = j >= ht.len() || (i < ho.len() && ho[i].start <= ht[j].start);
        let first = if take_ours { &ho[i] } else { &ht[j] };
        let (s, mut e) = (first.start, first.end);
        let mut co: Vec<&Hunk> = Vec::new();
        let mut ct: Vec<&Hunk> = Vec::new();
        // Grow the cluster while a hunk from either side starts inside or at its end.
        loop {
            if i < ho.len()
                && (ho[i].start < e
                    || ho[i].start == s
                    || (ho[i].start == e && !ct.is_empty() && co.is_empty()))
            {
                e = e.max(ho[i].end);
                co.push(&ho[i]);
                i += 1;
            } else if j < ht.len()
                && (ht[j].start < e
                    || ht[j].start == s
                    || (ht[j].start == e && !co.is_empty() && ct.is_empty()))
            {
                e = e.max(ht[j].end);
                ct.push(&ht[j]);
                j += 1;
            } else {
                break;
            }
        }
        for l in &b[pos..s] {
            out.push_str(l);
        }
        let ro = apply(&b, &co, s, e);
        let rt = apply(&b, &ct, s, e);
        if ct.is_empty() {
            out.push_str(&ro);
        } else if co.is_empty() || ro == rt {
            out.push_str(&rt);
        } else {
            conflicts += 1;
            out.push_str("<<<<<<< ours\n");
            push_block(&mut out, &ro);
            out.push_str("=======\n");
            push_block(&mut out, &rt);
            out.push_str(&format!(">>>>>>> {theirs_name}\n"));
        }
        pos = e;
    }
    for l in &b[pos..] {
        out.push_str(l);
    }
    (out, conflicts)
}

/// Unified diff of two texts with three lines of context.
pub fn unified(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    TextDiff::from_lines(old, new)
        .unified_diff()
        .context_radius(3)
        .header(old_name, new_name)
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn independent_edits_merge_cleanly() {
        let base = "a\nb\nc\nd\ne\n";
        let ours = "A\nb\nc\nd\ne\n";
        let theirs = "a\nb\nc\nd\nE\n";
        assert_eq!(
            merge3(base, ours, theirs, "t"),
            ("A\nb\nc\nd\nE\n".into(), 0)
        );
    }

    #[test]
    fn same_edit_on_both_sides_is_not_a_conflict() {
        let (m, n) = merge3("a\nb\n", "a\nX\n", "a\nX\n", "t");
        assert_eq!((m.as_str(), n), ("a\nX\n", 0));
    }

    #[test]
    fn overlapping_edits_conflict_with_markers() {
        let (m, n) = merge3("a\nb\nc\n", "a\nOURS\nc\n", "a\nTHEIRS\nc\n", "feature");
        assert_eq!(n, 1);
        assert_eq!(
            m,
            "a\n<<<<<<< ours\nOURS\n=======\nTHEIRS\n>>>>>>> feature\nc\n"
        );
    }

    #[test]
    fn inserts_and_deletes() {
        let base = "1\n2\n3\n4\n5\n6\n";
        let ours = "1\n3\n4\n5\n6\n"; // deleted 2
        let theirs = "1\n2\n3\n4\n5\n6\n7\n"; // appended 7
        assert_eq!(
            merge3(base, ours, theirs, "t"),
            ("1\n3\n4\n5\n6\n7\n".into(), 0)
        );
        let (m, n) = merge3("", "x\n", "y\n", "t");
        assert_eq!(n, 1, "{m}");
    }

    #[test]
    fn missing_final_newline_keeps_markers_on_their_own_lines() {
        let (m, n) = merge3("a", "b", "c", "t");
        assert_eq!(n, 1);
        assert_eq!(m, "<<<<<<< ours\nb\n=======\nc\n>>>>>>> t\n");
    }
}
