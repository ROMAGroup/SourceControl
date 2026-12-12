//! Line-level three-way merge and readable diffs for text files.

// Our own line diff, not a library's: a red-team pass found `similar`
// 2.7.0's Myers output reporting wrong positions on inputs with repeated
// lines, which made a "clean" merge rewrite lines (RT-H13). This is a plain
// longest-common-subsequence diff: slower on huge inputs, simple to check.

/// Largest LCS table (cells) before giving up on a fine diff. Beyond it the
/// whole changed middle is one hunk, which can only make more conflicts,
/// never a wrong clean merge.
const MAX_CELLS: usize = 16 << 20;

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

/// Pairs `(i, j)` with `a[i] == b[j]`, increasing in both, forming a longest
/// common subsequence (common prefix and suffix always included).
fn matches(a: &[&str], b: &[&str]) -> Vec<(usize, usize)> {
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf]
    {
        suf += 1;
    }
    let (ma, mb) = (&a[pre..a.len() - suf], &b[pre..b.len() - suf]);
    let mut out: Vec<(usize, usize)> = (0..pre).map(|i| (i, i)).collect();
    let (n, m) = (ma.len(), mb.len());
    if n > 0 && m > 0 && (n + 1).saturating_mul(m + 1) <= MAX_CELLS {
        // dp[i][j] = LCS length of ma[i..] and mb[j..].
        let w = m + 1;
        let mut dp = vec![0u32; (n + 1) * w];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * w + j] = if ma[i] == mb[j] {
                    dp[(i + 1) * w + j + 1] + 1
                } else {
                    dp[(i + 1) * w + j].max(dp[i * w + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < n && j < m {
            if ma[i] == mb[j] {
                out.push((pre + i, pre + j));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * w + j] >= dp[i * w + j + 1] {
                i += 1;
            } else {
                j += 1;
            }
        }
    }
    out.extend((0..suf).map(|k| (a.len() - suf + k, b.len() - suf + k)));
    out
}

/// Edits turning `base` into `side`, as maximal hunks between matched lines.
fn hunks<'a>(base: &[&str], side: &'a [&'a str]) -> Vec<Hunk<'a>> {
    let mut out = Vec::new();
    let (mut i, mut j) = (0, 0);
    let mut push = |i0: usize, i1: usize, j0: usize, j1: usize| {
        if i0 < i1 || j0 < j1 {
            out.push(Hunk {
                start: i0,
                end: i1,
                new_start: j0,
                new_end: j1,
                side,
            });
        }
    };
    for (mi, mj) in matches(base, side) {
        push(i, mi, j, mj);
        i = mi + 1;
        j = mj + 1;
    }
    push(i, base.len(), j, side.len());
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

/// One stretch of a merged file.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Piece {
    /// Text both sides agree on (or only one side changed).
    Clean(String),
    /// Both sides changed the same place differently.
    Conflict {
        /// The text before either change.
        base: String,
        /// Our version.
        ours: String,
        /// Their version.
        theirs: String,
    },
}

/// A merged file as data: clean stretches and conflicts, in order.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Merged {
    /// The file, piece by piece.
    pub pieces: Vec<Piece>,
    /// Places where both sides edited the same lines but different words,
    /// merged word by word instead of raising a conflict.
    pub word_merges: usize,
}

impl Merged {
    /// Number of conflicts left.
    pub fn conflicts(&self) -> usize {
        self.pieces
            .iter()
            .filter(|p| matches!(p, Piece::Conflict { .. }))
            .count()
    }
}

/// A three-way merge over any sequence (lines, or words within lines).
/// Returns clean runs and conflicts as `(base, ours, theirs)` texts.
fn merge_seq(b: &[&str], o: &[&str], t: &[&str]) -> Vec<Piece> {
    let ho = hunks(b, o);
    let ht = hunks(b, t);
    let (mut i, mut j) = (0, 0);
    let mut pos = 0;
    let mut out: Vec<Piece> = Vec::new();
    let mut clean = String::new();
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
            clean.push_str(l);
        }
        let ro = apply(b, &co, s, e);
        let rt = apply(b, &ct, s, e);
        if ct.is_empty() {
            clean.push_str(&ro);
        } else if co.is_empty() || ro == rt {
            clean.push_str(&rt);
        } else {
            if !clean.is_empty() {
                out.push(Piece::Clean(std::mem::take(&mut clean)));
            }
            out.push(Piece::Conflict {
                base: b[s..e].concat(),
                ours: ro,
                theirs: rt,
            });
        }
        pos = e;
    }
    for l in &b[pos..] {
        clean.push_str(l);
    }
    if !clean.is_empty() {
        out.push(Piece::Clean(clean));
    }
    out
}

/// Splits text into words, runs of white space and single symbols.
fn tokens(s: &str) -> Vec<&str> {
    #[derive(PartialEq, Clone, Copy)]
    enum K {
        Word,
        Space,
        Sym,
    }
    let kind = |c: char| {
        if c.is_alphanumeric() || c == '_' {
            K::Word
        } else if c.is_whitespace() {
            K::Space
        } else {
            K::Sym
        }
    };
    let chars: Vec<(usize, char)> = s.char_indices().collect();
    let mut out = Vec::new();
    let mut start = 0;
    let mut prev: Option<K> = None;
    for (n, &(i, c)) in chars.iter().enumerate() {
        let mut k = kind(c);
        // A dot or dash between letters or digits belongs to the word, so
        // `23.6.0`, `a.b` and `x-y` are one token each. Merging inside a
        // version number would invent a version neither side wrote
        // (23.6.0 -> 23.7.0 and -> 23.6.1 must not become 23.7.1).
        if (c == '.' || c == '-')
            && n > 0
            && chars[n - 1].1.is_alphanumeric()
            && chars.get(n + 1).is_some_and(|x| x.1.is_alphanumeric())
        {
            k = K::Word;
        }
        if let Some(p) = prev
            && (p != k || k == K::Sym)
        {
            out.push(&s[start..i]);
            start = i;
        }
        prev = Some(k);
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Tries to settle a line conflict word by word. Only for edits in place
/// (the same number of lines on all three sides, none empty), and only if
/// the two sides touched different words; otherwise the conflict stands.
fn word_merge(base: &str, ours: &str, theirs: &str) -> Option<String> {
    let n = lines(base).len();
    if n == 0 || n > 200 || lines(ours).len() != n || lines(theirs).len() != n {
        return None;
    }
    let (b, o, t) = (tokens(base), tokens(ours), tokens(theirs));
    if (b.len() + 1).saturating_mul(o.len().max(t.len()) + 1) > MAX_CELLS {
        return None;
    }
    let pieces = merge_seq(&b, &o, &t);
    let mut out = String::new();
    for p in pieces {
        match p {
            Piece::Clean(s) => out.push_str(&s),
            Piece::Conflict { .. } => return None,
        }
    }
    Some(out)
}

/// Merges `ours` and `theirs`, both edited from `base`, into pieces. Works
/// line by line; where both sides edited the same lines it then tries word
/// by word, so two edits to different words of one line do not conflict.
pub fn merge_pieces(base: &str, ours: &str, theirs: &str) -> Merged {
    let (b, o, t) = (lines(base), lines(ours), lines(theirs));
    let mut m = Merged::default();
    for p in merge_seq(&b, &o, &t) {
        match p {
            Piece::Conflict { base, ours, theirs } => match word_merge(&base, &ours, &theirs) {
                Some(s) => {
                    m.word_merges += 1;
                    m.pieces.push(Piece::Clean(s));
                }
                None => m.pieces.push(Piece::Conflict { base, ours, theirs }),
            },
            clean => m.pieces.push(clean),
        }
    }
    m
}

/// How to settle a conflict when rendering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Take {
    /// Leave conflict markers.
    Markers,
    /// Our version.
    Ours,
    /// Their version.
    Theirs,
    /// Ours, then theirs.
    Both,
}

/// Renders pieces as file text. With [`Take::Markers`], each conflict is
/// written between `<<<<<<< ours` / `=======` / `>>>>>>> <theirs_name>`.
pub fn render(pieces: &[Piece], theirs_name: &str, take: Take) -> String {
    let mut out = String::new();
    for p in pieces {
        match p {
            Piece::Clean(s) => out.push_str(s),
            Piece::Conflict { ours, theirs, .. } => match take {
                Take::Ours => out.push_str(ours),
                Take::Theirs => out.push_str(theirs),
                Take::Both => {
                    push_block(&mut out, ours);
                    out.push_str(theirs);
                }
                Take::Markers => {
                    if !out.is_empty() && !out.ends_with('\n') {
                        out.push('\n');
                    }
                    out.push_str("<<<<<<< ours\n");
                    push_block(&mut out, ours);
                    out.push_str("=======\n");
                    push_block(&mut out, theirs);
                    out.push_str(&format!(">>>>>>> {theirs_name}\n"));
                }
            },
        }
    }
    out
}

/// Merges and renders with conflict markers. Returns the text and how many
/// conflicts it holds.
pub fn merge3(base: &str, ours: &str, theirs: &str, theirs_name: &str) -> (String, usize) {
    let m = merge_pieces(base, ours, theirs);
    (render(&m.pieces, theirs_name, Take::Markers), m.conflicts())
}

/// A line with its 1-based number in its file.
pub type NumberedLine<'a> = (usize, &'a str);

/// Lines removed from `old` and lines added in `new`, each with its
/// 1-based line number in its own file.
pub fn changed_lines<'a>(
    old: &'a str,
    new: &'a str,
) -> (Vec<NumberedLine<'a>>, Vec<NumberedLine<'a>>) {
    let a = lines(old);
    let b = lines(new);
    let mut removed = Vec::new();
    let mut added = Vec::new();
    for h in hunks(&a, &b) {
        removed.extend((h.start..h.end).map(|i| (i + 1, a[i])));
        added.extend((h.new_start..h.new_end).map(|j| (j + 1, b[j])));
    }
    (removed, added)
}

/// Unified diff of two texts with three lines of context.
pub fn unified(old: &str, new: &str, old_name: &str, new_name: &str) -> String {
    let a = lines(old);
    let b = lines(new);
    let hs = hunks(&a, &b);
    if hs.is_empty() {
        return String::new();
    }
    const CTX: usize = 3;
    let mut out = format!("--- {old_name}\n+++ {new_name}\n");
    let line = |out: &mut String, mark: char, l: &str| {
        out.push(mark);
        out.push_str(l);
        if !l.ends_with('\n') {
            out.push_str("\n\\ No newline at end of file\n");
        }
    };
    let mut k = 0;
    while k < hs.len() {
        // Group hunks whose context would overlap.
        let mut g = k;
        while g + 1 < hs.len() && hs[g + 1].start - hs[g].end <= 2 * CTX {
            g += 1;
        }
        let s0 = hs[k].start.saturating_sub(CTX);
        let e0 = (hs[g].end + CTX).min(a.len());
        let ns0 = hs[k].new_start - (hs[k].start - s0);
        let ne0 = hs[g].new_end + (e0 - hs[g].end);
        out.push_str(&format!(
            "@@ -{},{} +{},{} @@\n",
            s0 + 1,
            e0 - s0,
            ns0 + 1,
            ne0 - ns0
        ));
        let mut pos = s0;
        for h in &hs[k..=g] {
            for l in &a[pos..h.start] {
                line(&mut out, ' ', l);
            }
            for l in &a[h.start..h.end] {
                line(&mut out, '-', l);
            }
            for l in h.lines() {
                line(&mut out, '+', l);
            }
            pos = h.end;
        }
        for l in &a[pos..e0] {
            line(&mut out, ' ', l);
        }
        k = g + 1;
    }
    out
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
    fn repeated_lines_merge_without_rewriting_ours() {
        // RT-H13: `similar` 2.7 reported wrong positions here.
        let (m, n) = merge3(
            "b\na\nk1\nk2\nk3\n",
            "a\na\nb\nk1\nk2\nk3\n",
            "b\na\nk1\nk2\nK3\n",
            "t",
        );
        assert_eq!((m.as_str(), n), ("a\na\nb\nk1\nk2\nK3\n", 0));
        assert_eq!(merge3("b\na\n", "a\na\nb\n", "b\na\n", "t").0, "a\na\nb\n");
    }

    #[test]
    fn hunks_rebuild_the_side_exactly() {
        let cases = [
            ("", "a\n"),
            ("a\n", ""),
            ("a\nb\na\nb\n", "b\na\nb\na\n"),
            ("x\ny\nz", "x\nq\nz\n"),
        ];
        for (a, b) in cases {
            let al = lines(a);
            let bl = lines(b);
            let hs = hunks(&al, &bl);
            let refs: Vec<&Hunk> = hs.iter().collect();
            assert_eq!(apply(&al, &refs, 0, al.len()), b, "{a:?} -> {b:?}");
        }
    }

    #[test]
    fn unified_diff_shape() {
        let d = unified("a\nb\nc\n", "a\nB\nc\n", "a/f", "b/f");
        assert_eq!(d, "--- a/f\n+++ b/f\n@@ -1,3 +1,3 @@\n a\n-b\n+B\n c\n");
        assert_eq!(unified("same\n", "same\n", "a", "b"), "");
    }

    #[test]
    fn edits_to_different_words_of_one_line_merge() {
        let base = "let total = price * count;\n";
        let ours = "let total = unit_price * count;\n";
        let theirs = "let total = price * quantity;\n";
        let m = merge_pieces(base, ours, theirs);
        assert_eq!((m.conflicts(), m.word_merges), (0, 1));
        assert_eq!(
            render(&m.pieces, "t", Take::Markers),
            "let total = unit_price * quantity;\n"
        );
        // The same word changed two ways is still a conflict.
        let m = merge_pieces("a = 1;\n", "a = 2;\n", "a = 3;\n");
        assert_eq!(m.conflicts(), 1);
        // A version number is one word: no invented versions.
        let m = merge_pieces(
            "dep = \"23.6.0\"\n",
            "dep = \"23.7.0\"\n",
            "dep = \"23.6.1\"\n",
        );
        assert_eq!(m.conflicts(), 1);
        // Adding or removing lines is never settled by words.
        let m = merge_pieces("x\n", "x1\nmore\n", "x2\n");
        assert_eq!(m.conflicts(), 1);
    }

    #[test]
    fn conflicts_are_data_and_can_be_taken_either_way() {
        let m = merge_pieces("a\nb\nc\n", "a\nO\nc\n", "a\nT T\nc\n");
        assert_eq!(
            m.pieces[1],
            Piece::Conflict {
                base: "b\n".into(),
                ours: "O\n".into(),
                theirs: "T T\n".into()
            }
        );
        assert_eq!(render(&m.pieces, "t", Take::Ours), "a\nO\nc\n");
        assert_eq!(render(&m.pieces, "t", Take::Theirs), "a\nT T\nc\n");
        assert_eq!(render(&m.pieces, "t", Take::Both), "a\nO\nT T\nc\n");
    }

    #[test]
    fn missing_final_newline_keeps_markers_on_their_own_lines() {
        let (m, n) = merge3("a", "b", "c", "t");
        assert_eq!(n, 1);
        assert_eq!(m, "<<<<<<< ours\nb\n=======\nc\n>>>>>>> t\n");
    }
}
