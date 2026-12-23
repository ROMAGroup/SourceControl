//! What a person said is no secret, though it looks like one.
//!
//! A history that comes from elsewhere can hold made-up keys that its tests
//! need. Each is one place in one version of one file, and is named so:
//! `COMMIT:PATH:LINE:COLUMN`, where a commit has none yet by the file's
//! contents. A person can name one, or read the list of all of them once and
//! say yes to that list. What is not on it is still refused, also when it
//! comes in later, and an agent can say yes to nothing.
//!
//! The journal keeps every yes with who gave it, and is where it is looked up
//! again: a file that was let into a repository is not asked about again when
//! another branch there takes it over. A change to the file is new.

use super::*;
use crate::scan::{Finding, ScanResult, Severity};

/// Where in a file something looks like a secret: line and column. What
/// starts there may look like more than one kind.
pub(super) type Place = (usize, usize);

/// One place in one version (its id) of a file.
pub(super) type Spot = (String, Place);

/// What a refusal was about, for a person to read through
/// ([`Repo::secrets_found`]). Never what stands there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LooksSecret {
    /// What lets it through. None for one that cannot be named.
    pub name: Option<String>,
    /// The kinds of secret it looks like, or why it has no name.
    pub what: String,
    /// The commit it came with, where there is one.
    pub commit: Option<String>,
    /// Its file.
    pub path: String,
    /// Its line, from 1.
    pub line: usize,
    /// Where on it, from 1.
    pub column: usize,
    /// The first in the list that says the same, this one left out.
    pub same_as: Option<String>,
}

/// What a commit would refuse one file for.
pub(super) struct Secrets {
    /// Where, and what kinds it looks like.
    pub at: BTreeMap<Place, String>,
    /// How many more there were than a scan keeps.
    pub more: usize,
}

impl Secrets {
    pub fn of(r: &ScanResult) -> Secrets {
        let mut at: BTreeMap<Place, String> = BTreeMap::new();
        for f in r.findings.iter().filter(|f| blocks(f)) {
            let kinds = at.entry((f.line, f.column)).or_default();
            if !kinds.is_empty() {
                kinds.push_str(", ");
            }
            kinds.push_str(f.kind);
        }
        Secrets {
            at,
            more: r.more.block,
        }
    }
}

pub(super) fn blocks(f: &Finding) -> bool {
    f.severity == Severity::Block
}

/// `COMMIT:PATH:LINE:COLUMN`. No path holds a `:`.
pub(super) fn split_name(name: &str) -> Option<(&str, &str, Place)> {
    let (id, rest) = name.split_once(':')?;
    let (rest, column) = rest.rsplit_once(':')?;
    let (path, line) = rest.rsplit_once(':')?;
    Some((id, path, (line.parse().ok()?, column.parse().ok()?)))
}

/// As much of an id as a message shows. Two contents that share it can be
/// made in seconds, so a list, which is read now and used later, has whole ids.
pub(super) const SHORT: usize = 12;

/// Most places that are looked for. A history made to have more is refused
/// before it fills the memory.
pub(super) const MOST: usize = if cfg!(test) { 50 } else { 100_000 };

/// How the journal keeps one: its name, its kinds and the version.
pub(super) fn noted(name: &str, kinds: &str, blob: &str) -> String {
    format!("{name} ({kinds}) (contents {blob})")
}

/// The other way round. Notes of an `sc` that kept a shorter id say nothing.
fn read_note(note: &str) -> Option<Spot> {
    let (rest, blob) = note.strip_suffix(')')?.rsplit_once(" (contents ")?;
    let (name, _) = rest.rsplit_once(" (")?;
    is_id(blob).then_some((blob.to_string(), split_name(name)?.2))
}

/// The same as people read it.
pub fn note_text(note: &str) -> String {
    match note.rsplit_once(" (contents ") {
        Some((name, blob)) if blob.is_char_boundary(SHORT) && blob.len() > SHORT => {
            format!("{name} (contents {})", &blob[..SHORT])
        }
        _ => note.to_string(),
    }
}

/// A text in which places are compared.
pub(super) struct Text {
    data: Vec<u8>,
    /// Where its lines start.
    lines: Vec<usize>,
    /// Not UTF-8: a column counts such bytes as what they are shown as, so
    /// where something starts is not known.
    odd: bool,
}

impl Text {
    pub fn new(data: Vec<u8>) -> Text {
        let ends = data.iter().enumerate().filter(|(_, b)| **b == b'\n');
        let lines = std::iter::once(0).chain(ends.map(|(i, _)| i + 1)).collect();
        let odd = std::str::from_utf8(&data).is_err();
        Text { data, lines, odd }
    }

    /// What two places have to share to be shown as one: all from where it
    /// starts that can be part of the value. None where that cannot be told,
    /// or is long: such a one is shown for itself.
    pub fn at(&self, place: Place, what: &str) -> Option<[u8; 32]> {
        const MOST: usize = 16 << 10;
        /// Far more than the scanner reads below a line.
        const BELOW: usize = 4 << 10;
        let start = *self.lines.get(place.0.checked_sub(1)?)?;
        let end = self.lines.get(place.0).copied().unwrap_or(self.data.len());
        let from = start + place.1.checked_sub(1)?;
        if self.odd || from >= end {
            return None;
        }
        let rest = &self.data[from..self.data.len().min(from + MOST)];
        let to = if what.contains("private-key") {
            end_of_key(rest)?
        } else {
            // Not in the middle of a line, which could be that of the value.
            let last = self.lines.partition_point(|l| *l <= end + BELOW);
            self.lines.get(last).copied().unwrap_or(self.data.len()) - from
        };
        let mut h = blake3::Hasher::new();
        h.update(what.as_bytes());
        h.update(&[0]);
        h.update(rest.get(..to)?);
        Some(h.finalize().into())
    }
}

/// Where a private key ends that starts `text`.
fn end_of_key(text: &[u8]) -> Option<usize> {
    let mut at = 0;
    loop {
        at += text[at..].windows(8).position(|w| w == b"-----END")? + 8;
        let name = &text[at..];
        let name = &name[..name.windows(5).position(|w| w == b"-----")?];
        let is = |b: &u8| b.is_ascii_uppercase() || b.is_ascii_digit() || *b == b' ';
        if name.iter().all(is) && name.windows(11).any(|w| w == b"PRIVATE KEY") {
            return Some(at + name.len());
        }
    }
}

/// What was let in here, and how much of it the journal has.
#[derive(Debug, Default)]
pub(super) struct LetIn {
    all: Vec<String>,
    noted: usize,
}

/// The names a person gave with this command.
#[derive(Debug, Clone, Default)]
pub(super) struct Names {
    /// Given one by one.
    pub one: Vec<String>,
    /// Read from a list: it may name more than there is to ask about.
    pub list: Vec<String>,
}

impl Names {
    pub fn is_empty(&self) -> bool {
        self.one.is_empty() && self.list.is_empty()
    }

    /// Each, taken apart, and whether it was given one by one.
    pub fn each(&self) -> impl Iterator<Item = Result<(&str, &str, &str, Place, bool)>> {
        let one = self.one.iter().map(|n| (n, true));
        one.chain(self.list.iter().map(|n| (n, false)))
            .map(|(n, one)| {
                let (id, path, place) = split_name(n).ok_or_else(|| {
                    // A list that is none may be a file of secrets.
                    let what = if one { n } else { "with a list" };
                    RepoError::Usage(format!(
                        "--allow-secret {what}: name one place as the refusal does, COMMIT:PATH:LINE:COLUMN"
                    ))
                })?;
                Ok((n.as_str(), id, path, place, one))
            })
    }
}

impl Repo {
    /// A person says that these may come in, though they look like secrets
    /// (`--allow-secret`). Each is one place in one version of one file,
    /// `COMMIT:PATH:LINE:COLUMN`, as the refusal names it: a yes to one false
    /// alarm says nothing of what stands beside it. An agent cannot.
    pub fn allow_secrets(&mut self, names: Vec<String>) {
        self.let_through.one = names;
    }

    /// The same for a list of them ([`read_list`]), which may also name what
    /// is not asked about any more.
    pub fn allow_listed(&mut self, names: Vec<String>) {
        self.let_through.list = names;
    }

    /// Whether `by` may use [`Repo::allow_secrets`]. The journal keeps who it
    /// was, so there has to be a name.
    pub(super) fn may_allow_secrets(&self, by: &By) -> Result<()> {
        if self.let_through.is_empty() {
            return Ok(());
        }
        if by.agent.is_some() {
            return Err(RepoError::Governance(
                "an agent cannot allow what looks like a secret, nor can what an agent or a check started; a person runs this".into(),
            ));
        }
        if by.person.as_ref().is_none_or(|p| p.trim().is_empty()) {
            return Err(RepoError::Usage(
                "to allow what looks like a secret: the journal keeps who allowed it. Say who you are with --person or SC_PERSON".into(),
            ));
        }
        Ok(())
    }

    /// Refuses a commit for these files, but for what a person says or said
    /// of them. A version that no commit has yet is named by its own id.
    /// `had`: the files of the commits this one follows. The names are about
    /// this commit (`asked`), or were about the import before this merge.
    pub(super) fn settle_secrets(
        &self,
        files: Vec<(&ChangedFile, Secrets)>,
        had: &[&Snapshot],
        asked: bool,
    ) -> Result<()> {
        let mut named: HashMap<Spot, Vec<(&str, &str, bool)>> = HashMap::new();
        for each in self.let_through.each().filter(|_| asked) {
            let (name, id, path, place, one) = each?;
            let at = named.entry((id.to_string(), place)).or_default();
            at.push((path, name, one));
        }
        if files.is_empty() && named.is_empty() {
            return Ok(());
        }
        let answered = self.answered()?;
        let there = self.answered_there()?;
        let mut blocked = Vec::new();
        let mut found = Vec::new();
        let mut alike = Alike::default();
        for (f, secrets) in files {
            let text = f.data.as_ref().map(|d| Text::new(d.to_vec()));
            let before = found.len();
            let old =
                !there.is_empty() && (had.iter()).any(|s| s.values().any(|e| e.key == f.blob));
            for (place, what) in secrets.at {
                let spot = (f.blob.clone(), place);
                if answered.contains(&spot) || old && there.contains(&spot) {
                    continue;
                }
                let name = |id: &str| format!("{id}:{}:{}:{}", f.rel, place.0, place.1);
                if let Some(at) = named.get_mut(&spot) {
                    let all = at.len();
                    at.retain(|(path, ..)| *path != f.rel);
                    if at.len() < all {
                        self.let_in(noted(&name(&f.blob[..SHORT]), &what, &f.blob));
                        continue;
                    }
                }
                if found.len() >= MOST {
                    break;
                }
                let name = can_name(&f.rel).then(|| name(&f.blob));
                let same_as = match (&name, &text) {
                    (Some(n), Some(t)) => alike.of(t.at(place, &what), n),
                    _ => None,
                };
                found.push(LooksSecret {
                    name,
                    what,
                    commit: None,
                    path: f.rel.clone(),
                    line: place.0,
                    column: place.1,
                    same_as,
                });
            }
            if secrets.more > 0 {
                found.push(LooksSecret {
                    name: None,
                    what: format!("{} more", secrets.more),
                    commit: None,
                    path: f.rel.clone(),
                    line: 0,
                    column: 0,
                    same_as: None,
                });
            }
            if found.len() > before {
                blocked.push(f.rel.clone());
            }
        }
        if !blocked.is_empty() {
            self.say_found(found);
            return Err(RepoError::Blocked(blocked));
        }
        let left = named.values().flatten().find(|(_, _, one)| *one);
        match left {
            Some((_, name, _)) => Err(RepoError::Usage(format!(
                "--allow-secret {name}: the commit is not refused for this, so there is nothing to allow"
            ))),
            None => Ok(()),
        }
    }

    /// Notes for the journal of this repository what a person let in.
    pub(super) fn let_in(&self, what: String) {
        self.let_in.lock().expect("let in").all.push(what);
    }

    /// Forgets what was let in and is not in the journal: it did not happen.
    /// Whatever comes next is somebody else's, or about something else.
    pub(super) fn only_noted<T>(&self, done: Result<T>) -> Result<T> {
        self.let_nothing_in();
        done
    }

    fn let_nothing_in(&self) {
        let mut l = self.let_in.lock().expect("let in");
        let noted = l.noted;
        l.all.truncate(noted);
    }

    /// What the journal does not have yet. It has it after this.
    pub(super) fn note_let_in(&self) -> Vec<String> {
        let mut l = self.let_in.lock().expect("let in");
        let new = l.all[l.noted..].to_vec();
        l.noted = l.all.len();
        new
    }

    /// What [`Repo::allow_secrets`] was used for.
    pub fn secrets_let_in(&self) -> Vec<String> {
        self.let_in.lock().expect("let in").all.clone()
    }

    /// Every place the last refusal was about.
    pub fn secrets_found(&self) -> Vec<LooksSecret> {
        self.found.lock().expect("found").clone()
    }

    /// For a repository that is not there any more when somebody asks.
    pub fn share_secrets(&mut self, with: &SecretsAsked) {
        self.found = with.found.clone();
        self.let_in = with.let_in.clone();
    }

    pub(super) fn say_found(&self, all: Vec<LooksSecret>) {
        *self.found.lock().expect("found") = all;
    }

    /// What people let into this repository before, by its journal.
    pub(super) fn answered(&self) -> Result<HashSet<Spot>> {
        let by_a_person = |by: &By| by.agent.is_none() && by.person.is_some();
        let entries = self.journal_entries()?;
        let notes = (entries.iter())
            .filter(|e| by_a_person(&e.by))
            .flat_map(|e| &e.secrets_allowed);
        Ok(notes.filter_map(|n| read_note(n)).collect())
    }

    /// What people let into the shared repository of this working copy. Only
    /// for contents that are in the history here already, as after a pull:
    /// anybody can say which repository is the shared one, so for new contents
    /// it counts for nothing. It is asked again before anything goes there,
    /// and by its own journal.
    pub(super) fn answered_there(&self) -> Result<HashSet<Spot>> {
        match self.remote().and_then(|r| Repo::open(&r).ok()) {
            Some(hub) if !self.bare && hub.id == self.id => hub.answered(),
            _ => Ok(HashSet::new()),
        }
    }
}

/// What [`Repo::secrets_found`] and [`Repo::secrets_let_in`] give, for a
/// repository that [`Repo::share_secrets`] gave it.
#[derive(Debug, Clone, Default)]
pub struct SecretsAsked {
    found: std::sync::Arc<std::sync::Mutex<Vec<LooksSecret>>>,
    let_in: std::sync::Arc<std::sync::Mutex<LetIn>>,
}

impl SecretsAsked {
    /// [`Repo::secrets_found`].
    pub fn found(&self) -> Vec<LooksSecret> {
        self.found.lock().expect("found").clone()
    }

    /// [`Repo::secrets_let_in`].
    pub fn let_in(&self) -> Vec<String> {
        self.let_in.lock().expect("let in").all.clone()
    }
}

/// Finds the first of those that say the same, in the order they are asked
/// about.
#[derive(Default)]
pub(super) struct Alike(HashMap<[u8; 32], String>);

impl Alike {
    pub fn of(&mut self, text: Option<[u8; 32]>, name: &str) -> Option<String> {
        let text = text?;
        match self.0.get(&text) {
            Some(first) => Some(first.clone()),
            None => {
                self.0.insert(text, name.to_string());
                None
            }
        }
    }
}

/// Characters that would let a name in a list pass for something else.
fn is_odd(c: char) -> bool {
    c.is_control() || crate::text::is_format_char(c) || matches!(c, '\u{2028}' | '\u{2029}')
}

/// Whether a person can read in a list, and name, a file called so.
pub(super) fn can_name(path: &str) -> bool {
    !path.contains(is_odd) && !path.contains(':')
}

/// The list that a person reads through and then says yes to.
/// `link` gives the address of a place, if it has one.
pub fn write_list(found: &[LooksSecret], link: impl Fn(&LooksSecret) -> Option<String>) -> String {
    let (same, first): (Vec<_>, Vec<_>) = found.iter().partition(|f| f.same_as.is_some());
    let mut out = format!(
        "# {} place(s) that look like a secret. What stands there is not in this list.\n\
         # Look at each. If one is a real secret, stop: take it out of the history and\n\
         # replace it where it is used. If none is, run the same command again with\n\
         # --allow-secrets-in and this file. A place whose line you take out is refused.\n",
        found.len()
    );
    let mut part = |title: String, all: Vec<&LooksSecret>| {
        if all.is_empty() {
            return;
        }
        out += &format!("\n# {title}\n");
        for f in all {
            let clean: String = f.path.chars().filter(|c| !is_odd(*c)).collect();
            match &f.name {
                Some(n) => {
                    out += &format!("{n}\t{}", f.what);
                    if let Some(l) = &f.same_as {
                        out += &format!("\tthe same as {l}");
                    } else if let Some(l) = link(f) {
                        out += &format!("\t{l}");
                    }
                    out.push('\n');
                }
                None => out += &format!("# cannot be let through: {} in {clean}\n", f.what),
            }
        }
    };
    part(format!("{} different one(s)", first.len()), first);
    part(
        format!(
            "{} that say the same as one above, in another version or file",
            same.len()
        ),
        same,
    );
    out
}

/// The names in such a list. The number of a line that is no part of one: not
/// the line, for it could be any file.
pub fn read_list(text: &str) -> std::result::Result<Vec<String>, usize> {
    let mut out = vec![];
    for (n, line) in text.lines().enumerate() {
        let name = line.split('\t').next().unwrap_or_default().trim();
        if name.is_empty() || name.starts_with('#') {
            continue;
        }
        split_name(name).ok_or(n + 1)?;
        out.push(name.to_string());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> (tempfile::TempDir, Repo) {
        let d = tempfile::tempdir().unwrap();
        let r = Repo::init(d.path()).unwrap();
        fs::write(d.path().join(policy::POLICY_FILE), "public **\n").unwrap();
        (d, r)
    }

    fn note(r: &Repo, agent: Option<&str>, person: Option<&str>, blob: &str) {
        r.journal(&JournalEntry {
            time: 1,
            branch: "main".into(),
            old: None,
            new: None,
            action: "commit".into(),
            by: By {
                person: person.map(String::from),
                agent: agent.map(String::from),
                model: None,
            },
            prev: String::new(),
            secrets_allowed: vec![noted("0123456789ab:p (contents x) (y:2:3", "jwt, x", blob)],
        })
        .unwrap();
    }

    #[test]
    fn only_a_persons_note_answers() {
        let (_d, r) = lab();
        let ids = ["a", "b", "c", "d"].map(|c| c.repeat(64));
        note(&r, None, Some("ann"), &ids[0]);
        note(&r, Some("bot"), Some("ann"), &ids[1]);
        note(&r, None, None, &ids[2]);
        // As an `sc` before this one kept it.
        note(&r, None, Some("ann"), &ids[3][..12]);
        let want = HashSet::from([(ids[0].clone(), (2, 3))]);
        assert_eq!(r.answered().unwrap(), want);
    }

    /// Another repository, though a person set it.
    #[test]
    fn the_shared_repository_is_one_of_the_same() {
        let ((_d, r), (_e, other)) = (lab(), lab());
        note(&other, None, Some("ann"), &"a".repeat(64));
        let local = r.dir.join("local");
        fs::create_dir_all(&local).unwrap();
        fs::write(local.join("remote"), other.root.to_str().unwrap()).unwrap();
        assert!(r.answered_there().unwrap().is_empty());
        let mut same = Repo::open(&other.root).unwrap();
        same.id = r.id.clone();
        assert_eq!(same.answered().unwrap().len(), 1);
    }

    /// None gets this far today: such paths are refused before.
    #[test]
    fn a_path_that_hides_something_has_no_name() {
        assert!(can_name("a b/ü.py"));
        for bad in ["a\nb", "a\u{202e}b", "a\u{2028}b", "a:b"] {
            assert!(!can_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn what_is_said_to_be_the_same_is() {
        let t = |s: &str| Text::new(s.into());
        let at = |s: &str, l, c, what: &str| t(s).at((l, c), what);
        let same = at("x k=1\n", 1, 3, "jwt");
        assert!(same.is_some());
        assert_eq!(at("\nyy k=1\n", 2, 4, "jwt"), same);
        for other in [
            at("x k=1\n", 1, 3, "x"),
            at("x k=2\n", 1, 3, "jwt"),
            at("x k=1\nmore\n", 1, 3, "jwt"),
            at("x k=1\n", 1, 1, "jwt"),
        ] {
            assert!(other.is_some() && other != same);
        }
        // Not known: past the end, or too long to look at.
        assert_eq!(at("x k=1\n", 1, 9, "jwt"), None);
        assert_eq!(at("x k=1\n", 7, 1, "jwt"), None);
        // What the scanner reads is far less.
        let far = |c: &str| format!("k = (\n# {}\n{}{c}\n", "-".repeat(480), "v".repeat(99));
        assert_ne!(at(&far("1"), 1, 1, "x"), at(&far("2"), 1, 1, "x"));
        let long = "a".repeat(20 << 10);
        assert_eq!(at(&long, 1, 1, "jwt"), None);
        assert_eq!(at(&long, 1, 1, "private-key"), None);
        let end = ["-----END RSA ", "PRIVATE KEY-----"].concat();
        let key = |c: &str| format!("-----BEGIN\n-----END of the header-----\n{c}\n{end}");
        let one = at(&key("1"), 1, 1, "private-key");
        assert!(one.is_some());
        assert_ne!(at(&key("2"), 1, 1, "private-key"), one);
        assert_eq!(at(&(key("1") + "\nmore"), 1, 1, "private-key"), one);
    }

    /// Every place that can be named has a yes, and there are more.
    #[test]
    fn a_merge_brings_nothing_that_has_no_name() {
        let (_d, r) = lab();
        let key = ["TOKEN = \"ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5\"\n"].concat();
        for (n, ok) in [(3, true), (crate::scan::MAX_FINDINGS + 1, false)] {
            let full = framed("blob", key.repeat(n).as_bytes());
            let id = crypto::hex(&crypto::public_id(&full));
            r.write_in_order(&[(id.clone(), full)]).unwrap();
            let files = BTreeMap::from([("a".to_string(), id.clone())]);
            let brought = || r.check_files_brought("main", &Snapshot::new(), &files);
            assert!(matches!(brought(), Err(RepoError::Secrets(_))));
            for line in 1..=n.min(crate::scan::MAX_FINDINGS) {
                r.let_in(noted(
                    &format!("0123456789ab:a:{line}:10"),
                    "github-token",
                    &id,
                ));
            }
            r.journal(&JournalEntry {
                time: 1,
                branch: "main".into(),
                old: None,
                new: None,
                action: "push".into(),
                by: By {
                    person: Some("ann".into()),
                    ..Default::default()
                },
                prev: String::new(),
                secrets_allowed: r.note_let_in(),
            })
            .unwrap();
            assert_eq!(brought().is_ok(), ok);
        }
    }

    /// A history that is made to fill the memory is refused before it does.
    #[test]
    fn there_is_a_most() {
        let (_d, r) = lab();
        let git = tempfile::tempdir().unwrap();
        let run = |a: &[&str]| {
            let mut c = std::process::Command::new("git");
            c.arg("-C").arg(git.path()).args(a);
            let who = ["GIT_AUTHOR", "GIT_COMMITTER"];
            for w in who {
                c.env(format!("{w}_NAME"), "Ada")
                    .env(format!("{w}_EMAIL"), "ada@studio.example");
            }
            assert!(c.output().unwrap().status.success(), "{a:?}");
        };
        run(&["init", "-q", "-b", "main"]);
        let key = ["TOKEN = \"ghp_", "aB3dE5fG7hJ9kL1mN3pQ5rS7tV9wX1yZ3bC5\"\n"].concat();
        for n in 0..3 {
            fs::write(git.path().join("a"), key.repeat(MOST - 20 + n)).unwrap();
            run(&["add", "-A"]);
            run(&["-c", "commit.gpgsign=false", "commit", "-q", "-m", "m"]);
        }
        let by = By {
            person: Some("ann".into()),
            ..Default::default()
        };
        let e = r.import_git(git.path(), &ImportOpts::default(), &by, None);
        assert!(matches!(e, Err(RepoError::Blocked(_))));
        let found = r.secrets_found();
        // Two versions, and that there is more.
        assert_eq!(found.len(), 2 * MOST - 40 + 1 + 1);
        assert!(found.last().unwrap().name.is_none());
    }
}
