//! What one run of a runner may take of the computer's memory and processes,
//! and the end of all that is left of it: a control group of Linux (version
//! 2), which no command of its agent can leave or widen (T467): those are in a
//! sandbox that has no way to it. The program that starts them could, if it
//! got loose, since it is the runner's user (docs/runs.md).
//!
//! systemd gives a service a part of the tree that is its own (`Delegate=yes`,
//! docs/runs.md). A group that has groups below it may hold no programs
//! itself, so the runner moves into one beside those of its runs.

use super::Settings;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const TOP: &str = "/sys/fs/cgroup";
/// Where the runner itself is.
const OWN: &str = "runner";
const RUN: &str = "run-";

/// The group of one run.
#[derive(Debug)]
pub struct Group(PathBuf);

/// This program's part of the tree below `top`, by what it says of itself in
/// `said` (`/proc/self/cgroup`).
fn part(top: &Path, said: &str) -> Option<PathBuf> {
    let p = said.lines().find_map(|l| l.strip_prefix("0::/"))?;
    let p = top.join(p);
    // It moved there earlier.
    let up = p.file_name().is_some_and(|n| n == OWN);
    Some(if up { p.parent()?.to_path_buf() } else { p })
}

fn here() -> Option<PathBuf> {
    part(
        Path::new(TOP),
        &fs::read_to_string("/proc/self/cgroup").ok()?,
    )
}

/// Makes this program's part ready for groups with limits, or says why that
/// cannot be.
pub fn ours() -> Result<(), String> {
    let at = here().ok_or("this system has no control groups of version 2")?;
    ready(&at, std::process::id())
}

fn ready(at: &Path, me: u32) -> Result<(), String> {
    let list = |f: &str| fs::read_to_string(at.join(f)).unwrap_or_default();
    let has = |f: &str, c: &str| list(f).split_whitespace().any(|w| w == c);
    for c in ["memory", "pids"] {
        if !has("cgroup.controllers", c) {
            return Err(format!("its control group {} has no {c:?}", at.display()));
        }
    }
    let how = |e: io::Error| {
        format!(
            "its control group {} is not its own ({e}): start it as the service in docs/runs.md does, or with `systemd-run --user --scope -p Delegate=yes`",
            at.display()
        )
    };
    let own = at.join(OWN);
    if !own.is_dir() {
        fs::create_dir(&own).map_err(how)?;
    }
    fs::write(own.join("cgroup.procs"), me.to_string()).map_err(how)?;
    for c in ["memory", "pids"] {
        if !has("cgroup.subtree_control", c) {
            fs::write(at.join("cgroup.subtree_control"), format!("+{c}")).map_err(how)?;
        }
    }
    Ok(())
}

/// Ends what an earlier runner for `host` in this group left.
pub(super) fn clear(host: &str) {
    let Some(at) = here() else { return };
    for e in fs::read_dir(at).into_iter().flatten().flatten() {
        if e.file_name()
            .to_string_lossy()
            .starts_with(&format!("{RUN}{host}-"))
        {
            let g = Group(e.path());
            g.kill();
            g.remove();
        }
    }
}

impl Group {
    /// For the run called `id`, with what `s` lets it have.
    pub(super) fn new(id: &str, s: &Settings) -> io::Result<Group> {
        let at = here().ok_or(io::ErrorKind::NotFound)?;
        Group::below(&at, id, s)
    }

    fn below(at: &Path, id: &str, s: &Settings) -> io::Result<Group> {
        let g = Group(at.join(format!("{RUN}{id}")));
        fs::create_dir(&g.0)?;
        let set = |f: &str, v: String| fs::write(g.0.join(f), v);
        set("memory.max", (s.memory_gb << 30).to_string())?;
        // Or it would go on on the disk, and slow down everyone. There is no
        // such file without swap space.
        match set("memory.swap.max", "0".into()) {
            Err(e)
                if e.kind() != io::ErrorKind::NotFound
                    && e.kind() != io::ErrorKind::PermissionDenied =>
            {
                return Err(e);
            }
            _ => {}
        }
        set("pids.max", s.processes.to_string())?;
        Ok(g)
    }

    /// Puts a program in it, and with it all that it starts from then on.
    pub(super) fn add(&self, pid: u32) -> io::Result<()> {
        fs::write(self.0.join("cgroup.procs"), pid.to_string())
    }

    /// Ends every program in it, those in groups below too.
    pub(super) fn kill(&self) {
        let _ = fs::write(self.0.join("cgroup.kill"), "1");
    }

    /// Takes the group away, once the system let go of what was in it.
    pub(super) fn remove(&self) {
        let until = Instant::now() + Duration::from_secs(10);
        while fs::remove_dir(&self.0).is_err() && self.0.exists() && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn t467_the_part_of_the_tree_is_found_again() {
        let top = Path::new("/top");
        let of = |s: &str| part(top, s);
        let a = Some(PathBuf::from("/top/system.slice/x.service"));
        assert_eq!(of("4:memory:/old\n0::/system.slice/x.service\n"), a);
        assert_eq!(of("0::/system.slice/x.service/runner\n"), a);
        assert_eq!(of("4:memory:/old\n"), None);
        assert_eq!(of("0::/\n"), Some(PathBuf::from("/top/")));
    }

    /// With plain files in place of the kernel's: what is written where.
    #[test]
    fn t467_a_run_gets_its_limits_before_it_gets_a_program() {
        let t = tempfile::tempdir().unwrap();
        let at = t.path();
        assert!(ready(at, 7).unwrap_err().contains("memory"));
        fs::write(at.join("cgroup.controllers"), "cpu memory pids\n").unwrap();
        ready(at, 7).unwrap();
        let read = |f: &str| fs::read_to_string(at.join(f)).unwrap();
        assert_eq!(read("runner/cgroup.procs"), "7");
        assert_eq!(read("cgroup.subtree_control"), "+pids");
        let s = Settings {
            memory_gb: 2,
            processes: 50,
            ..Settings::default()
        };
        let g = Group::below(at, "studio-3", &s).unwrap();
        assert_eq!(read("run-studio-3/memory.max"), (2u64 << 30).to_string());
        assert_eq!(read("run-studio-3/pids.max"), "50");
        g.add(9).unwrap();
        g.kill();
        assert_eq!(read("run-studio-3/cgroup.procs"), "9");
        assert_eq!(read("run-studio-3/cgroup.kill"), "1");
        // Another of that name is not made on top of it.
        assert!(Group::below(at, "studio-3", &s).is_err());
    }
}
