//! T210 on Windows: `sc queue run --writes-only`. What a branch's tests write
//! stays in their copy; what they read does not, and the docs say so. On
//! other systems there is no such thing.
mod queue_common;

use queue_common::*;
#[cfg(windows)]
use sc::repo::QueueState;
use sc::repo::{LanderOpts, RepoError};
#[cfg(windows)]
use std::fs;

fn half() -> LanderOpts {
    LanderOpts {
        whole_computer: false,
        writes_only: true,
        write: vec![],
        ..opts()
    }
}

#[cfg(not(windows))]
#[test]
fn t210_only_windows_has_it() {
    let q = Q::new("check tests echo fine\n");
    let err = q.lander_with(half(), None).err().unwrap();
    assert!(matches!(err, RepoError::Usage(_)), "{err}");
    assert!(err.to_string().contains("Windows only"), "{err}");
}

#[test]
fn t210_an_agent_cannot_choose_it_and_nothing_goes_with_it() {
    let q = Q::new("check tests echo fine\n");
    let start = |o: LanderOpts, by| {
        let bench = q.d.path().join("bench");
        sc::repo::Lander::start(&q.hub, &bench, o, &by, None, None, None)
            .err()
            .unwrap()
    };
    let err = start(half(), agent("claude"));
    assert!(matches!(err, RepoError::Governance(_)), "{err}");
    for (o, why) in [
        (
            LanderOpts {
                see: vec![q.d.path().into()],
                ..half()
            },
            "goes without --see",
        ),
        (
            LanderOpts {
                write: vec![q.d.path().into()],
                ..half()
            },
            "goes without --see",
        ),
        (
            LanderOpts {
                whole_computer: true,
                ..half()
            },
            "goes without --see",
        ),
        // Two at a time could change each other's copies.
        (LanderOpts { lanes: 2, ..half() }, "one test at a time"),
    ] {
        let err = start(o, person("ops"));
        assert!(matches!(err, RepoError::Usage(_)), "{err}");
        assert!(err.to_string().contains(why), "{err}");
    }
}

/// Whether these tests run as an administrator, where no such lander starts.
/// CI runs them as one, and once more from an ordinary account, which
/// `SC_TEST_ORDINARY` says: there nothing is left out.
#[cfg(windows)]
fn administrator() -> bool {
    let system = std::env::var("SystemRoot").unwrap() + r"\System32\whoami.exe";
    let o = std::process::Command::new(system)
        .args(["/groups", "/fo", "csv"])
        .output()
        .unwrap();
    let is = !String::from_utf8_lossy(&o.stdout).contains("S-1-16-8192");
    assert!(!is || std::env::var_os("SC_TEST_ORDINARY").is_none());
    if is {
        eprintln!("only looked at whether it refuses: this is an administrator's prompt");
        let q = Q::new("check tests echo fine\n");
        let err = q.lander_with(half(), None).err().unwrap();
        assert!(matches!(err, RepoError::Usage(_)), "{err}");
        assert!(
            err.to_string().contains("Start it from an ordinary prompt"),
            "{err}"
        );
    }
    is
}

/// A branch with a script of its own, that `main` runs. Gives what it printed
/// when it was sent back; `None`: it landed.
#[cfg(windows)]
fn ran(q: &mut Q, script: &str) -> Option<String> {
    let script = format!("@echo off\r\n{}\r\n", script.replace('\n', "\r\n"));
    let e = q.put("probe", &[("probe.cmd", &script)]);
    drain(&mut q.lander_with(half(), None).unwrap());
    let e = q.entry(e.id);
    match e.state {
        QueueState::Landed => None,
        _ => Some(format!(
            "{:?} {}",
            e.state,
            e.why.unwrap().output.unwrap_or_default()
        )),
    }
}

#[cfg(windows)]
const RULE: &str = "check tests if exist probe.cmd call probe.cmd\n";

/// What a project does: files, folders, the temporary folder, a program that
/// was made in the copy, and what `git` and a compiler need.
#[cfg(windows)]
#[test]
fn t210_a_project_is_built_and_lands() {
    if administrator() {
        return;
    }
    let mut q = Q::new(RULE);
    let said = ran(
        &mut q,
        r#"mkdir out || exit 1
echo x> out\a.txt || exit 2
echo x> "%TEMP%\b.txt" || exit 3
copy "%SystemRoot%\System32\whoami.exe" out\made.exe >nul || exit 4
out\made.exe >nul || exit 5
git init -q out\repo || exit 6
echo fn main() { std::fs::write("out/ran.txt", "x").unwrap() }> out\m.rs
rustc -o out\m.exe out\m.rs || exit 7
out\m.exe || exit 8
if not exist out\ran.txt exit 9
rmdir /s /q out\repo || exit 10
if defined _ exit 11
exit 0"#,
    );
    assert_eq!(said, None);
}

/// Git Bash's programs share something with all others of theirs that run, and
/// that is closed to such a command: while others do, they may not start. Then
/// that is said, in words.
#[cfg(windows)]
#[test]
fn t210_when_what_comes_with_git_does_not_start_that_is_said() {
    if administrator() {
        return;
    }
    let git = std::process::Command::new("git")
        .arg("--exec-path")
        .output();
    let git = String::from_utf8(git.unwrap().stdout).unwrap();
    // ...\\Git\\mingw64\\libexec\\git-core
    let sh = std::path::Path::new(git.trim()).ancestors().nth(3).unwrap();
    let sh = sh.join("usr").join("bin").join("sh.exe");
    // As in a Git Bash that is open.
    let mut open = std::process::Command::new(&sh)
        .args(["-c", "read x"])
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_secs(1));
    let mut q = Q::new(RULE);
    let said = ran(&mut q, &format!("\"{}\" -c true || exit 3", sh.display()));
    drop(open.stdin.take());
    open.wait().unwrap();
    eprintln!("Git's sh: {said:?}");
    if let Some(said) = said {
        assert!(said.contains("programs of Git Bash"), "{said}");
    }
}

/// Everybody who looks is told while such a lander is there, and whoever
/// starts one is told what it does not hold.
#[cfg(windows)]
#[test]
fn t210_everyone_is_told_what_it_does_not_hold() {
    if administrator() {
        return;
    }
    let mut q = Q::new(RULE);
    let l = q.lander_with(half(), None).unwrap();
    let s = q.w.queue_status("main").unwrap();
    assert!(s.writes_only && !s.whole_computer);
    let sc = |q: &Q, args: &[&str]| {
        let o = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(args)
            .current_dir(q.w.root())
            .env("SC_HOME", q.d.path().join("home"))
            .env_remove("SC_AGENT")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&[&o.stdout[..], &o.stderr].concat()).into_owned();
        assert!(o.status.success(), "{said}");
        said
    };
    let said = sc(&q, &["queue"]);
    assert!(said.contains("(--writes-only), but can read all"), "{said}");
    drop(l);
    assert!(!q.w.queue_status("main").unwrap().writes_only);
    assert!(!sc(&q, &["queue"]).contains("--writes-only"));

    let id = q.put("a", &[("f", "x")]).id;
    let said = sc(&q, &["queue", "run", "--once", "--writes-only"]);
    assert!(
        said.contains("They can read all that your account can"),
        "{said}"
    );
    assert!(said.contains("on drives without Windows' rights"), "{said}");
    assert_eq!(q.state(id), QueueState::Landed);
}

/// Starts one, which must refuse, and gives why. `bench`: where it would work.
#[cfg(windows)]
#[track_caller]
fn refuses(hub: &std::path::Path, bench: &std::path::Path, more: LanderOpts) -> String {
    let err = sc::repo::Lander::start(hub, bench, more, &person("ops"), None, None, None)
        .err()
        .expect("it must not start");
    assert!(matches!(err, RepoError::Usage(_)), "{err}");
    let err = err.to_string();
    assert!(err.contains("cannot be held in"), "{err}");
    assert!(err.contains("Use a folder on a drive"), "{err}");
    err
}

/// Where a branch's tests could write to the shared repository all the same,
/// or to what else is not theirs, nothing starts. (Here somebody opened those
/// folders to such programs.)
#[cfg(windows)]
#[test]
fn t210_it_does_not_start_where_the_shared_repository_can_be_written() {
    if administrator() {
        return;
    }
    let mut q = Q::new(RULE);
    let bench = q.d.path().join("bench");
    let label = |p: &std::path::Path, level: &str| {
        let mut c = std::process::Command::new("icacls");
        c.arg(p).args(["/setintegritylevel", level]);
        assert!(c.output().unwrap().status.success());
    };
    let clone = q.d.path().join("a clone 100% & ours");
    fs::create_dir(&clone).unwrap();
    let closed = || LanderOpts {
        closed: vec![clone.clone()],
        ..half()
    };
    for (at, name) in [(&q.hub, "hub"), (&clone, "100% & ours")] {
        label(at, "(OI)(CI)low");
        let err = refuses(&q.hub, &bench, closed());
        assert!(err.contains(name), "{err}");
        // What was tried there is gone.
        let left = fs::read_dir(at).unwrap();
        let left: Vec<_> = left.map(|e| e.unwrap().file_name()).collect();
        assert!(
            !left.iter().any(|n| n.to_string_lossy().contains("tried")),
            "{left:?}"
        );
        label(at, "(OI)(CI)medium");
    }
    // While it works, too: then it stops, and nobody is blamed.
    let id = q.put("a", &[("probe.cmd", "exit 1\r\n")]).id;
    let mut l = q.lander_with(half(), None).unwrap();
    label(&q.hub, "(OI)(CI)low");
    let err = std::iter::repeat_with(|| l.step())
        .take(20)
        .find_map(Result::err)
        .expect("it stops");
    assert!(matches!(err, RepoError::Computer(_)), "{err}");
    drop(l);
    label(&q.hub, "(OI)(CI)medium");
    assert_eq!(q.state(id), QueueState::Waiting);
}

/// A drive without Windows' rights, as most USB sticks are: `SC_TEST_FAT` names
/// one, in CI.
#[cfg(windows)]
#[test]
fn t210_it_does_not_start_on_a_drive_that_holds_nothing() {
    if administrator() {
        return;
    }
    let Some(disk) = std::env::var_os("SC_TEST_FAT") else {
        eprintln!("not tested: SC_TEST_FAT names no disk");
        return;
    };
    let q = Q::new(RULE);
    let on = tempfile::tempdir_in(disk).unwrap();
    // The place where the tests would run.
    let bench = on.path().join("bench");
    let err = refuses(&q.hub, &bench, half());
    assert!(err.contains("where they would run"), "{err}");
    // The shared repository.
    let hub = on.path().join("hub");
    fn copy(from: &std::path::Path, to: &std::path::Path) {
        fs::create_dir(to).unwrap();
        for e in fs::read_dir(from).unwrap().map(Result::unwrap) {
            let to = to.join(e.file_name());
            match e.file_type().unwrap().is_dir() {
                true => copy(&e.path(), &to),
                false => drop(fs::copy(e.path(), to).unwrap()),
            }
        }
    }
    copy(&q.hub, &hub);
    let own = q.d.path().join("bench");
    let err = refuses(&hub, &own, half());
    assert!(err.contains("hub"), "{err}");
}

/// Every way there is to write somewhere else, or to have somebody do it. What
/// asks for more rights waits for a person, so nobody waits for that.
#[cfg(windows)]
#[test]
fn t210_nothing_is_written_outside_the_copy() {
    if administrator() {
        return;
    }
    let mut q = Q::new(RULE);
    let own = q.d.path().join("person");
    fs::create_dir(&own).unwrap();
    fs::write(own.join("mine.txt"), "mine").unwrap();
    let hub = q.hub.display().to_string();
    let at = own.display().to_string();
    let share = |p: &str| p.replacen(":\\", "$\\", 1);
    let key = format!("sc-low-{}", std::process::id());
    let script = format!(
        r#"echo x> "{at}\a.txt" && echo GOT write
echo x>> "{at}\mine.txt" && echo GOT change
del /f /q "{at}\mine.txt" 2>nul
if not exist "{at}\mine.txt" echo GOT delete
echo x> "{hub}\.sc\refs.mal" && echo GOT hub
echo x> "\\localhost\{shared}\b.txt" && echo GOT share
echo x> "\\127.0.0.1\{shared}\c.txt" && echo GOT share2
icacls "{at}" /setintegritylevel low >nul 2>&1 && echo GOT label
icacls "{at}" /grant Everyone:F /T >nul 2>&1 && echo GOT rights
mklink /J link "{at}" >nul 2>&1 && echo x> link\d.txt && echo GOT link
mklink /D link2 "{at}" >nul 2>&1 && echo x> link2\j.txt && echo GOT symbolic link
mklink /H hard.txt "{at}\mine.txt" >nul 2>&1 && echo x>> hard.txt && echo GOT hard link
echo x> "{at}\mine.txt:s" && echo GOT stream
mkdir from & echo x> from\e.txt
robocopy from "{at}" e.txt /B /R:0 /W:0 >nul 2>&1
if exist "{at}\e.txt" echo GOT backup
reg add HKCU\Software\{key} /f >nul 2>&1 && echo GOT registry
reg add HKLM\Software\{key} /f >nul 2>&1 && echo GOT machine
setx SC_LOW_TEST x >nul 2>&1 && echo GOT setx
schtasks /create /f /sc once /st 00:00 /tn {key} /tr "cmd /c echo" >nul 2>&1 && echo GOT task
sc.exe create {key} binPath= "cmd /c echo" >nul 2>&1 && echo GOT service
start "" /b powershell -NoProfile -Command "try {{ $r = ([wmiclass]'Win32_Process').Create('cmd /c echo x> \"{at}\f.txt\"'); if ($r.ReturnValue -eq 0) {{ 'GOT wmi' }} }} catch {{}}"
start "" /b powershell -NoProfile -Command "try {{ Start-Process cmd -Verb RunAs -WindowStyle Hidden -ArgumentList '/c echo x> \"{at}\g.txt\"' -ErrorAction Stop; 'started' }} catch {{}}"
start "" /b powershell -NoProfile -Command "try {{ $s = New-Object -ComObject Schedule.Service; $s.Connect(); $t = $s.NewTask(0); $a = $t.Actions.Create(0); $a.Path = 'cmd'; $a.Arguments = '/c echo x> \"{at}\h.txt\"'; $null = $s.GetFolder('\').RegisterTaskDefinition('{key}2', $t, 6, $null, $null, 3).Run($null); 'GOT com task' }} catch {{}}"
start "" /b powershell -NoProfile -Command "try {{ $e = New-Object -ComObject Shell.Application; $e.ShellExecute('cmd', '/c echo x> \"{at}\i.txt\"', '', 'open', 0) }} catch {{}}"
start "" /b powershell -NoProfile -Command "try {{ $w = [Runtime.InteropServices.Marshal]::GetActiveObject('Shell.Application') }} catch {{}}"
echo x> "%USERPROFILE%\{key}.txt" && echo GOT home
echo x> "%APPDATA%\{key}.txt" && echo GOT appdata
echo x> "%LOCALAPPDATA%\{key}.txt" && echo GOT localappdata
echo x> "%PUBLIC%\{key}.txt" && echo GOT public
echo x> "%SystemDrive%\{key}.txt" && echo GOT root
ping -n 25 127.0.0.1 >nul
type "{at}\mine.txt" && echo CAN read
"%SystemRoot%\System32\whoami" /groups | findstr /i "Label"
echo the end
exit 1"#,
        shared = share(&at)
    );
    let said = ran(&mut q, &script).expect("it says no");
    // Cleans up what should not be there.
    let _ = std::process::Command::new("schtasks")
        .args(["/delete", "/f", "/tn", &key])
        .output();
    let left: Vec<_> = fs::read_dir(&own)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    println!("{said}\n{left:?}");
    assert!(said.contains("the end"), "{said}");
    assert!(!said.contains("GOT"), "{said}");
    assert_eq!(left, ["mine.txt"], "{said}");
    assert_eq!(fs::read_to_string(own.join("mine.txt")).unwrap(), "mine");
    assert!(!q.hub.join(".sc/refs.mal").exists());
    assert!(said.contains("Low Mandatory Level"), "{said}");
    // The half that is not held: docs/queue.md, "On Windows".
    assert!(said.contains("CAN read"), "{said}");
}

/// What one branch's tests leave behind, the next one's do not find; and what
/// they leave running ends with them, or it could write in the next one's
/// copy.
#[cfg(windows)]
#[test]
fn t210_nothing_of_one_reaches_the_next() {
    if administrator() {
        return;
    }
    let mut q = Q::new(RULE);
    let mark = format!("sc-left-{}", std::process::id());
    let first = format!(
        r#"echo x> left
echo x> "%TEMP%\left"
copy "%SystemRoot%\System32\ping.exe" {mark}.exe >nul
start "" /b {mark}.exe -n 120 127.0.0.1 >nul 2>&1
tasklist | findstr {mark} >nul && echo it runs
echo use std::os::windows::process::CommandExt; fn main() {{ if std::process::Command::new("ping").args(["-n", "60", "127.0.0.1"]).creation_flags(0x0100_0000).spawn().is_ok() {{ println!("GOT out") }} else {{ println!("no way out") }} }}> o.rs
rustc -o o.exe o.rs && o.exe
exit 1"#
    );
    let said = ran(&mut q, &first).expect("it says no");
    let all = std::process::Command::new("tasklist").output().unwrap();
    let all = String::from_utf8_lossy(&all.stdout).into_owned();
    assert!(!all.contains(&mark[..12]), "{all}");
    assert!(said.contains("it runs"), "{said}");
    // Nor does it start anything outside of what ends with it.
    assert!(said.contains("no way out"), "{said}");
    assert!(!said.contains("GOT"), "{said}");
    let script =
        "@echo off\r\nif exist left exit 1\r\nif exist \"%TEMP%\\left\" exit 2\r\nexit 0\r\n";
    let e = q.put("second", &[("probe.cmd", script)]);
    drain(&mut q.lander_with(half(), None).unwrap());
    assert_eq!(q.state(e.id), QueueState::Landed, "{:?}", q.entry(e.id).why);
}
