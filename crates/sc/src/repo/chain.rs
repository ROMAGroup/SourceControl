//! Append-only logs whose every line names the hash of the line before it,
//! so an edited, removed or reordered line shows: the file locks' log and
//! the landing queue's. The caller holds the repository lock.

use super::*;
use std::io::Seek;

pub(super) fn line_hash(line: &[u8]) -> String {
    crypto::hex(blake3::hash(line).as_bytes())
}

fn name_of(p: &Path) -> String {
    let n = p.file_name().unwrap_or(p.as_os_str());
    n.to_string_lossy().into_owned()
}

/// A line of a chained log.
pub(super) trait Chained: Serialize + serde::de::DeserializeOwned {
    /// The hash of the line before it.
    fn prev(&mut self) -> &mut String;
}

/// The whole log, empty when there is none.
pub(super) fn read_raw(p: &Path) -> Result<Vec<u8>> {
    match read_capped(p, MAX_OBJECT) {
        Ok(r) => Ok(r),
        Err(RepoError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(vec![]),
        Err(e) => Err(e),
    }
}

/// The complete lines of a log (a torn last line, left by a crash before
/// its table was written, is not part of the record: RL-11), with the
/// chain checked, each with its own hash.
pub(super) fn parse<E: Chained>(raw: &[u8], p: &Path) -> Result<Vec<(E, String)>> {
    let log = name_of(p);
    let whole = match raw.iter().rposition(|&b| b == b'\n') {
        Some(i) => &raw[..=i],
        None => &[][..],
    };
    let mut prev = String::new();
    let mut out = Vec::new();
    for (n, line) in whole
        .split(|&b| b == b'\n')
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let mut e: E = serde_json::from_slice(line)
            .map_err(|e| RepoError::Corrupt(format!("{log} line {}: {e}", n + 1)))?;
        if *e.prev() != prev {
            return Err(RepoError::Corrupt(format!(
                "{log} line {}: the chain is broken (a line was edited or removed)",
                n + 1
            )));
        }
        prev = line_hash(line);
        out.push((e, prev.clone()));
    }
    Ok(out)
}

/// The hash of the log's last complete line and the length of the
/// complete lines, read from its end only (RL-16).
pub(super) fn tail<E: Chained>(p: &Path) -> Result<(String, u64)> {
    let log = name_of(p);
    let mut f = match fs::File::open(p) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((String::new(), 0)),
        Err(e) => return Err(e.into()),
    };
    if fs::symlink_metadata(p)?.file_type().is_symlink() {
        return Err(RepoError::Corrupt(format!(
            "{log} is a link; it must be a plain file"
        )));
    }
    let len = f.metadata()?.len();
    // A line is far shorter than this.
    let take = len.min(1 << 20);
    f.seek(io::SeekFrom::Start(len - take))?;
    let mut buf = Vec::with_capacity(take as usize);
    f.read_to_end(&mut buf)?;
    let Some(end) = buf.iter().rposition(|&b| b == b'\n') else {
        if take < len {
            return Err(RepoError::Corrupt(format!(
                "{log}: its last 1 MiB holds no complete line"
            )));
        }
        return Ok((String::new(), 0));
    };
    let complete = len - take + end as u64 + 1;
    let body = &buf[..end];
    let start = body.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    if start == 0 && take < len {
        // The last line is longer than the window: read it all.
        let h = parse::<E>(&read_raw(p)?, p)?
            .last()
            .map(|(_, h)| h.clone())
            .unwrap_or_default();
        return Ok((h, complete));
    }
    Ok((line_hash(&body[start..]), complete))
}

/// Appends lines to the log, chained to its last complete line, and
/// flushes. A torn last line (a crash mid-write) is cut off first.
/// Returns the hash of the new last line. It is written the way every file in
/// `.sc` is, through a folder that is held open.
pub(super) fn append<E: Chained>(r: &Repo, p: &Path, events: &mut [E]) -> Result<String> {
    let (mut prev, keep) = tail::<E>(p)?;
    let mut out = Vec::new();
    for e in events.iter_mut() {
        *e.prev() = prev.clone();
        let line = serde_json::to_vec(&e).map_err(|e| RepoError::Corrupt(e.to_string()))?;
        prev = line_hash(&line);
        out.extend_from_slice(&line);
        out.push(b'\n');
    }
    let (dir, at) = (r.inner()?, r.below(p));
    let mut f = dir.append(at)?;
    if keep < f.metadata()?.len() {
        dir.cut(at, keep)?;
    }
    f.write_all(&out)?;
    f.sync_all()?;
    Ok(prev)
}
