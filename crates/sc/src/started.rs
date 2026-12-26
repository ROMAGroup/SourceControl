//! Every program that `sc` starts, and for whom.
//!
//! Some things `sc` lets only a person do: let a secret or an exposure
//! through, approve, sign, change a queue. It goes by who is acting, which an
//! agent's setup says (`--agent`, `SC_AGENT`). A check gets no `SC_` setting,
//! so `sc` in a check of an agent took itself for a person's, and the agent
//! could write that check. So whatever `sc` starts is told, in a variable of
//! its own, that no person is at it: it acts for the agent that `sc` acted
//! for, or for none by name. What that starts inherits it.
//!
//! It is as good as `SC_AGENT` is: a program that takes the variable away is
//! a person again (T56).

use std::ffi::OsStr;
use std::path::Path;
use std::process::Command;
use std::sync::OnceLock;

/// Set for all that `sc` starts. No `SC_` name: none of those goes along.
pub const STARTED_FOR: &str = "SOURCECONTROL_STARTED_FOR";

/// Who acts where `sc` started something for a person: not that person.
const NOBODY: &str = "started by sc";

static AGENT: OnceLock<String> = OnceLock::new();

/// Says once, at the start, which agent this `sc` acts for.
pub fn acts_for(agent: Option<String>) {
    if let Some(a) = agent.filter(|a| !a.trim().is_empty()) {
        let _ = AGENT.set(a);
    }
}

/// The agent to act for when another `sc` started this one, directly or not.
pub fn agent() -> Option<String> {
    let said = std::env::var_os(STARTED_FOR)?;
    let said = said.to_string_lossy();
    // There, but empty: still not a person.
    Some(match said.trim() {
        "" => NOBODY.into(),
        a => a.into(),
    })
}

/// Has this program stand in its own folder. An editor has it running all
/// day, and on Windows nobody can rename or delete the folder that a program
/// stands in. For one that knows its project by its whole path by now.
pub fn stand_aside() -> std::io::Result<()> {
    match std::env::current_exe()?.parent() {
        Some(d) => std::env::set_current_dir(d),
        None => Ok(()),
    }
}

/// A program to start. The only way to one in this crate.
pub fn program(name: impl AsRef<OsStr>) -> Command {
    let mut c = Command::new(name);
    tell(&mut c, None);
    c
}

/// Says to `c` whom it is started for: `agent`, or else who this `sc` acts
/// for. Clearing its variables takes that away too, and others can be set in
/// its place: whoever does either says it again, last.
pub fn tell(c: &mut Command, agent: Option<&str>) {
    c.env(STARTED_FOR, name(agent));
}

/// What [`tell`] says.
pub fn name(agent: Option<&str>) -> &str {
    let agent = agent.filter(|a| !a.trim().is_empty());
    agent.unwrap_or_else(|| AGENT.get().map_or(NOBODY, |a| a))
}

/// A check or an audit: a command line for the system's shell, with nothing
/// to read and without our settings. Every `SC_` variable (where the vault
/// is, keys) stays behind, so the code under test cannot read them.
pub(crate) fn shell(command: &str) -> Command {
    let mut c;
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // By its full path: a folder that a project puts first on PATH may
        // hold a `cmd` of its own.
        let own = std::env::var_os("SystemRoot")
            .map(|d| Path::new(&d).join("System32").join("cmd.exe"))
            .filter(|p| p.is_file());
        c = program(own.unwrap_or_else(|| "cmd".into()));
        // `/S` takes off the first and the last quote and nothing else;
        // without it a command with two quoted parts loses quotes it needs.
        c.raw_arg(format!("/S /C \"{command}\""));
    }
    #[cfg(not(windows))]
    {
        // By its full path: a folder that a project puts first on PATH may
        // hold an `sh` of its own.
        let own = Path::new("/bin/sh");
        c = program(if own.exists() { own } else { "sh".as_ref() });
        c.arg("-c").arg(command);
    }
    for (k, _) in std::env::vars_os() {
        if k.to_string_lossy().to_ascii_uppercase().starts_with("SC_") {
            c.env_remove(k);
        }
    }
    c.stdin(std::process::Stdio::null());
    c
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    /// A program started another way would not know that it is no person.
    #[test]
    fn only_this_file_starts_programs() {
        let mut todo = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut found = vec![];
        while let Some(d) = todo.pop() {
            for e in fs::read_dir(d).unwrap() {
                let p = e.unwrap().path();
                if p.is_dir() {
                    todo.push(p);
                    continue;
                }
                let text = fs::read_to_string(&p).unwrap();
                let ours = text.split("mod tests {").next().unwrap();
                if ours.contains("Command::new(") || ours.contains("process::Command as") {
                    found.push(p.file_name().unwrap().to_owned());
                }
            }
        }
        assert_eq!(found, ["started.rs"]);
    }
}
