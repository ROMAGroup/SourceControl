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
    fn missing_final_newline_keeps_markers_on_their_own_lines() {
        let (m, n) = merge3("a", "b", "c", "t");
        assert_eq!(n, 1);
        assert_eq!(m, "<<<<<<< ours\nb\n=======\nc\n>>>>>>> t\n");
    }
}
