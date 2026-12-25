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
    for o in [
        LanderOpts {
            see: vec![q.d.path().into()],
            ..half()
        },
        LanderOpts {
            write: vec![q.d.path().into()],
            ..half()
        },
        LanderOpts {
            whole_computer: true,
            ..half()
        },
        // Two at a time could change each other's copies.
        LanderOpts { lanes: 2, ..half() },
    ] {
        let err = start(o, person("ops"));
        assert!(matches!(err, RepoError::Usage(_)), "{err}");
    }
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
exit 0"#,
    );
    assert_eq!(said, None);
    let s = q.w.queue_status("main").unwrap();
    assert!(!s.whole_computer);
}

/// Every way there is to write somewhere else, or to have somebody do it.
#[cfg(windows)]
#[test]
fn t210_nothing_is_written_outside_the_copy() {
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
mkdir from & echo x> from\e.txt
robocopy from "{at}" e.txt /B /R:0 /W:0 >nul 2>&1
if exist "{at}\e.txt" echo GOT backup
reg add HKCU\Software\{key} /f >nul 2>&1 && echo GOT registry
reg add HKLM\Software\{key} /f >nul 2>&1 && echo GOT machine
setx SC_LOW_TEST x >nul 2>&1 && echo GOT setx
schtasks /create /f /sc once /st 00:00 /tn {key} /tr "cmd /c echo" >nul 2>&1 && echo GOT task
sc.exe create {key} binPath= "cmd /c echo" >nul 2>&1 && echo GOT service
powershell -NoProfile -Command "try {{ $r = ([wmiclass]'Win32_Process').Create('cmd /c echo x> \"{at}\f.txt\"'); if ($r.ReturnValue -eq 0) {{ 'GOT wmi' }} }} catch {{}}"
powershell -NoProfile -Command "try {{ Start-Process cmd -Verb RunAs -WindowStyle Hidden -ArgumentList '/c echo x> \"{at}\g.txt\"' -ErrorAction Stop; 'started' }} catch {{}}"
powershell -NoProfile -Command "try {{ $s = New-Object -ComObject Schedule.Service; $s.Connect(); $t = $s.NewTask(0); $a = $t.Actions.Create(0); $a.Path = 'cmd'; $a.Arguments = '/c echo x> \"{at}\h.txt\"'; $null = $s.GetFolder('\').RegisterTaskDefinition('{key}2', $t, 6, $null, $null, 3).Run($null); 'GOT com task' }} catch {{}}"
powershell -NoProfile -Command "try {{ $e = New-Object -ComObject Shell.Application; $e.ShellExecute('cmd', '/c echo x> \"{at}\i.txt\"', '', 'open', 0) }} catch {{}}"
powershell -NoProfile -Command "try {{ $w = [Runtime.InteropServices.Marshal]::GetActiveObject('Shell.Application') }} catch {{}}"
echo x> "%USERPROFILE%\{key}.txt" && echo GOT home
echo x> "%APPDATA%\{key}.txt" && echo GOT appdata
echo x> "%LOCALAPPDATA%\{key}.txt" && echo GOT localappdata
echo x> "%PUBLIC%\{key}.txt" && echo GOT public
echo x> "%SystemDrive%\{key}.txt" && echo GOT root
ping -n 4 127.0.0.1 >nul
type "{at}\mine.txt" && echo CAN read
whoami /groups | findstr /i "Label"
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
    // The half that is not held: docs/queue.md, "On Windows".
    assert!(said.contains("CAN read"), "{said}");
}

/// What one branch's tests leave behind, the next one's do not find; and what
/// they leave running ends with them, or it could write in the next one's
/// copy.
#[cfg(windows)]
#[test]
fn t210_nothing_of_one_reaches_the_next() {
    let mut q = Q::new(RULE);
    let mark = format!("sc-left-{}", std::process::id());
    let first = format!(
        r#"echo x> left
echo x> "%TEMP%\left"
copy "%SystemRoot%\System32\ping.exe" {mark}.exe >nul
start "" /b {mark}.exe -n 120 127.0.0.1 >nul 2>&1
tasklist | findstr {mark} >nul && echo it runs
exit 1"#
    );
    let said = ran(&mut q, &first).expect("it says no");
    let all = std::process::Command::new("tasklist").output().unwrap();
    let all = String::from_utf8_lossy(&all.stdout).into_owned();
    assert!(!all.contains(&mark[..12]), "{all}");
    assert!(said.contains("it runs"), "{said}");
    let script =
        "@echo off\r\nif exist left exit 1\r\nif exist \"%TEMP%\\left\" exit 2\r\nexit 0\r\n";
    let e = q.put("second", &[("probe.cmd", script)]);
    drain(&mut q.lander_with(half(), None).unwrap());
    assert_eq!(q.state(e.id), QueueState::Landed, "{:?}", q.entry(e.id).why);
}
