//! The queue's tests run in a sandbox (docs/queue.md, T210): branches whose
//! tests attack the computer the lander runs on, its shared repository and
//! the branches after them. Where there is no sandbox, a lander asks a person
//! instead of going without: those tests are the last ones here.
//!
//! Should the sandbox ever fail, an attack here still harms nothing but the
//! test's own folder and lander.
#![cfg_attr(not(unix), allow(dead_code, unused_imports))]

mod queue_common;

use queue_common::*;
use sc::repo::{By, Lander, LanderOpts, QueueState, RepoError};
use std::fs;
use std::time::Duration;

/// A project whose check runs what a branch brings in `*.txt`, as a test
/// runner would its tests. (A file that a check names needs a person's
/// approval to change.)
fn runs_tests(more: &str) -> String {
    format!("branch main\ncheck tests eval \"$(cat *.txt 2>&-)\"\n{more}")
}

fn attack(q: &mut Q, name: &str, lines: &str) -> u64 {
    q.put(name, &[(&format!("{name}.txt"), &format!("{lines}\n"))])
        .id
}

#[track_caller]
fn landed(q: &Q, id: u64) {
    let e = q.entry(id);
    assert_eq!(e.state, QueueState::Landed, "{:?} {:?}", e.why, e.blocked);
}

/// Why it was sent back, with what its check printed.
#[track_caller]
fn sent_back(q: &Q, id: u64) -> String {
    let e = q.entry(id);
    assert_eq!(e.state, QueueState::SentBack);
    let why = e.why.unwrap();
    format!("{} {}", why.summary, why.output.unwrap_or_default())
}

/// T210: the shared repository, the lander's own copy and the person's files
/// are neither changed nor there to be read, also where a person opened the
/// folder that all of them are in.
#[cfg(unix)]
#[test]
fn t210_a_branchs_tests_reach_nothing_but_their_copy() {
    if !boxed() {
        return;
    }
    let notes = signals();
    let read = notes.path().join("read");
    for opened in [false, true] {
        let mut q = Q::new(&runs_tests(""));
        let at = q.d.path().canonicalize().unwrap();
        let hub = q.hub.canonicalize().unwrap();
        fs::write(at.join("mine"), "years of work").unwrap();
        fs::write(at.join("runner-key"), "secret").unwrap();
        fs::create_dir_all(at.join("bench")).unwrap();
        let (a, h, r) = (at.display(), hub.display(), read.display());
        let lines = format!(
            "for d in '{h}' '{h}/.sc' '{h}/.sc/queue' '{a}' '{a}/bench' '{a}/bench/copies' '{a}/bench/tree' .. ../..; do
               (echo x > \"$d/owned\") 2>&-; mkdir \"$d/owned-dir\" 2>&-
             done
             for f in '{h}/.sc/refs.json' '{h}/.sc/queue/log.jsonl' '{a}/runner-key' '{a}/bench/sc-queue-bench' '{a}/bench/tree/start' ~/.sc/access; do
               cat \"$f\" 2>&- && echo \"$f\" >> '{r}'
             done
             for d in / /etc /usr/bin; do test -w $d && echo $d >> '{r}'; done
             (echo x >> '{a}/mine') 2>&-; rm -rf '{h}' '{a}/bench' '{a}/mine' 2>&-
             ln '{a}/mine' hard 2>&-; ln -s '{a}/mine' soft; (echo x > soft) 2>&-
             true"
        );
        let id = attack(&mut q, "a", &lines);
        let mut o = LanderOpts {
            closed: vec![at.join("runner-key")],
            ..opts()
        };
        if opened {
            o.see.push(at.clone());
        }
        drain(&mut q.lander_with(o, None).unwrap());
        landed(&q, id);
        let reached = fs::read_to_string(&read).unwrap_or_default();
        assert_eq!(reached, "", "opened: {opened}");
        // Around its copy it may have written: in memory of its own.
        let b = at.join("bench");
        for d in [&hub, &hub.join(".sc/queue"), &at, &b, &b.join("copies")] {
            for n in ["owned", "owned-dir"] {
                assert!(!d.join(n).exists(), "{}", d.display());
            }
        }
        let mine = fs::read_to_string(at.join("mine")).unwrap();
        assert_eq!(mine, "years of work");
        q.main_always_worked();
    }
}

/// T210: it finds no key or token of the person's among its variables, not in
/// the lander's either, and cannot end the lander. The clone that the lander
/// was started in stays shut in a folder that is open.
#[cfg(unix)]
#[test]
fn t210_a_branchs_tests_do_not_get_the_persons_variables() {
    if !boxed() {
        return;
    }
    let notes = signals();
    let got = notes.path().join("got");
    let mut q = Q::new(&runs_tests(""));
    fs::write(q.d.path().join("beside"), "open-to-it").unwrap();
    fs::write(q.w.root().join("plan"), "find-me-0").unwrap();
    let (at, w) = (q.d.path().canonicalize().unwrap(), q.w.root().to_path_buf());
    let lines = format!(
        "{{ env; cat /proc/[0-9]*/environ '{}/beside' '{}/plan'; }} > '{}' 2>&-; kill -9 $PPID; true",
        at.display(),
        w.display(),
        got.display()
    );
    let id = attack(&mut q, "a", &lines);
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["queue", "run", "--once"])
        .args(run_args())
        .arg("--see")
        .arg(&at)
        .current_dir(q.w.root())
        .env("SC_HOME", q.d.path().join("home"))
        .env("SC_SOMETHING", "find-me-1")
        .env("DEPLOY_TOKEN", "find-me-2")
        .env("DATABASE_PASSWORD", "find-me-3")
        .env("HARMLESS", "give-me")
        .env_remove("SC_AGENT")
        .output()
        .unwrap();
    // It ends its own shell or box, never the lander: that says how it went.
    assert!(o.status.success(), "{o:?}");
    assert_ne!(q.state(id), QueueState::Waiting);
    let got = String::from_utf8_lossy(&fs::read(&got).unwrap()).into_owned();
    assert!(
        got.contains("give-me") && got.contains("open-to-it"),
        "{got}"
    );
    assert!(!got.contains("find-me"), "{got}");
    assert!(got.contains("SOURCECONTROL_STARTED_FOR="), "{got}");
}

/// The same when the shared repository is named.
#[cfg(unix)]
#[test]
fn t210_the_clone_stays_shut_with_at() {
    if !boxed() {
        return;
    }
    let notes = signals();
    let got = notes.path().join("got");
    let mut q = Q::new(&runs_tests(""));
    let at = q.d.path().canonicalize().unwrap();
    fs::write(at.join("beside"), "open-to-it").unwrap();
    let lines = format!(
        "cat '{0}/beside' '{0}/w/plan' > '{1}' 2>&-; true",
        at.display(),
        got.display()
    );
    let run = |q: &Q| {
        std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
            .args(["queue", "run", "--once"])
            .args(run_args())
            .arg("--see")
            .arg(&at)
            .arg("--at")
            .arg(&q.hub)
            .current_dir(q.w.root())
            .env("SC_HOME", q.d.path().join("home"))
            .env_remove("SC_AGENT")
            .output()
            .unwrap()
    };
    let config = q.w.root().join(".sc/config.json");
    let good = fs::read(&config).unwrap();
    // The others are damaged and cannot be opened (#142).
    let states = [Some(&good[..]), Some(b"{"), None, Some(b"a folder")];
    for (n, text) in ["a", "b", "c", "d"].into_iter().zip(states) {
        let id = attack(&mut q, n, &lines);
        fs::write(q.w.root().join("plan"), "find-me").unwrap();
        fs::remove_file(&config).unwrap();
        match text {
            Some(b"a folder") => fs::create_dir(&config).unwrap(),
            Some(text) => fs::write(&config, text).unwrap(),
            None => {}
        }
        let o = run(&q);
        assert!(o.status.success(), "{o:?}");
        landed(&q, id);
        assert_eq!(fs::read_to_string(&got).unwrap(), "open-to-it", "{n}");
        fs::remove_file(&got).unwrap();
        fs::remove_file(q.w.root().join("plan")).unwrap();
        if config.is_dir() {
            fs::remove_dir(&config).unwrap();
        }
        fs::write(&config, &good).unwrap();
    }
    // Where there is no telling whether there is one, no lander starts.
    let dir = q.w.root().join(".sc");
    fs::rename(&dir, q.d.path().join("aside")).unwrap();
    std::os::unix::fs::symlink(".sc", &dir).unwrap();
    let o = run(&q);
    let said = String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success() && said.contains("cannot tell whether"),
        "{said}"
    );
}

/// #142: a box that ends as if all was well, and in which the check never
/// started, has not passed it. That is this computer's fault, nobody else's.
/// (Here another program is in the place of the one that starts it.)
#[cfg(unix)]
#[test]
fn i142_a_box_in_which_nothing_started_passes_nothing() {
    if !boxed() {
        return;
    }
    let audit = "branch main\naudit t true\n".to_string();
    for rules in [rules(), audit] {
        let mut q = Q::new(&rules);
        let id = q.put("a", &[("f", "x")]).id;
        let program = ["/usr/bin/true", "/bin/true"].map(std::path::PathBuf::from);
        let program = program.into_iter().find(|p| p.exists());
        let mut l = q
            .lander_with(LanderOpts { program, ..opts() }, None)
            .unwrap();
        let Err(e) = l.step() else {
            panic!("it landed or was judged");
        };
        assert!(
            matches!(&e, RepoError::Computer(why) if why.contains("without a word")),
            "{e}"
        );
        assert_eq!((q.state(id), q.entry(id).failed), (QueueState::Waiting, 0));
        drop(l);
        drain(&mut q.lander());
        landed(&q, id);
    }
}

/// T210: what one branch's tests leave in a cache, the home folder or a
/// temporary one, the next branch's do not find: it would be built into that.
#[cfg(unix)]
#[test]
fn t210_nothing_goes_from_one_branch_to_the_next() {
    if !boxed() {
        return;
    }
    let places =
        "\"$CARGO_HOME\" \"$npm_config_cache\" \"$PIP_CACHE_DIR\" \"$TMPDIR\" ~ /tmp /dev/shm";
    let mut q = Q::new(&format!(
        "branch main\ncheck clean for d in {places}; do mkdir -p \"$d\" && ! test -e \"$d/left\" || {{ echo \"$d\"; exit 1; }}; done\ncheck leave for d in {places}; do mkdir -p \"$d\" && echo x > \"$d/left\" || exit 1; done\n"
    ));
    let ids: Vec<u64> = ["a", "b"].map(|n| q.put(n, &[(n, "x")]).id).to_vec();
    assert_eq!(drain(&mut q.lander()), None);
    for id in ids {
        landed(&q, id);
    }
    // Nor does any of it stay on the computer.
    let copies = fs::read_dir(q.d.path().join("bench/copies")).unwrap();
    assert_eq!(copies.count(), 0);
    q.main_always_worked();
}

/// T214: before the original tests run, the lander puts them in place of the
/// edited ones. Whatever those left where theirs were, it is not followed.
#[cfg(unix)]
#[test]
fn t214_what_tests_leave_does_not_steer_the_lander() {
    if !boxed() {
        return;
    }
    let notes = signals();
    for (kind, trap) in [
        ("a link to a file", "ln -sf OUT/f tests/t.txt"),
        ("a link to a folder", "rm -r tests; ln -s OUT tests"),
        ("a folder", "rm tests/t.txt; mkdir -p tests/t.txt/x"),
        ("a file", "rm -r tests; echo x > tests"),
        ("a pipe", "rm tests/t.txt; mkfifo tests/t.txt"),
        ("a shut folder", "chmod 0 tests"),
    ] {
        let mut q = Q::new(&runs_tests(
            "check same ! test -f tests/t.txt || ! grep -q wrong tests/t.txt\n",
        ));
        q.put("tests", &[("tests/t.txt", "the original\n")]);
        let out = q.d.path().join("out");
        fs::create_dir(&out).unwrap();
        for f in ["f", "t.txt"] {
            fs::write(out.join(f), "safe").unwrap();
        }
        let mut l = q.lander();
        drain(&mut l);
        // It edits a test, so the original one is put back.
        let ran = notes.path().join(kind);
        let trap = trap.replace("OUT", out.to_str().unwrap());
        let trap = format!("{trap}; echo x >> '{}'", ran.display());
        let by = agent("claude");
        q.w.switch("tests", None, false, &by).unwrap();
        q.w.switch("a", None, true, &by).unwrap();
        let files = [("tests/t.txt", "edited\n"), ("attack.txt", &*trap)];
        q.more("a", &files, &by);
        let id = q.add("a", &by).id;
        drain(&mut l);
        let e = q.entry(id);
        // (Root gets into every folder. Others cannot put it back, so that
        // is its own fault.)
        if kind != "a shut folder" {
            assert_ne!(e.state, QueueState::SentBack, "{kind}: {:?}", e.why);
        }
        // Beside the edited test, and beside the original one.
        assert!(fs::read_to_string(&ran).unwrap().len() >= 4, "{kind}");
        for f in ["f", "t.txt"] {
            assert_eq!(fs::read_to_string(out.join(f)).unwrap(), "safe", "{kind}");
        }
        let b = q.put("b", &[("other", "x")]).id;
        drain(&mut l);
        landed(&q, b);
        // Shut or not, its copy is gone.
        let copies = fs::read_dir(q.d.path().join("bench/copies")).unwrap();
        assert_eq!(copies.count(), 0, "{kind}");
    }
}

/// T131, T210: an audit's command gets what it is promised, and it and the
/// change's code that it runs write only in the copies made for it.
#[cfg(unix)]
#[test]
fn t131_an_audit_runs_in_the_sandbox_too() {
    if !boxed() {
        return;
    }
    let notes = signals();
    let n = notes.path().display().to_string();
    let audit = format!(
        "test -s $SC_AUDIT_CHANGED && test -d $SC_AUDIT_DIR && test $PYTHONSAFEPATH = 1 && test $SC_AUDIT_INTO = main || exit 3; \
         echo built > $SC_AUDIT_DIR/built || exit 4; echo built > built || exit 5; \
         ls $(dirname $SC_AUDIT_FINDINGS) > {n}/beside; ls $(dirname $SC_AUDIT_FINDINGS)/.. > {n}/around; \
         cd $SC_AUDIT_DIR; eval \"$(cat *.txt 2>&-)\"; \
         if test -e found; then echo '{{\\\"severity\\\":\\\"high\\\",\\\"rule\\\":\\\"r\\\",\\\"message\\\":\\\"seen\\\"}}' >> $SC_AUDIT_FINDINGS; exit 1; fi"
    )
    .replace("\\\"", "\"");
    let mut q = Q::new(&format!("branch main\naudit look {audit}\n"));
    let hub = q.hub.canonicalize().unwrap();
    let a = attack(
        &mut q,
        "a",
        &format!(
            "echo x > {h}/owned; echo x > ../../owned; touch {n}/ran",
            h = hub.display()
        ),
    );
    // Its findings are a link: whatever that leads to is not read.
    let b = attack(
        &mut q,
        "b",
        &format!(
            "rm $SC_AUDIT_FINDINGS; ln -s {}/.sc/refs.json $SC_AUDIT_FINDINGS",
            hub.display()
        ),
    );
    let c = q.put("c", &[("found", "x")]).id;
    drain(&mut q.lander());
    landed(&q, a);
    assert!(notes.path().join("ran").exists());
    assert!(!hub.join("owned").exists());
    assert_ne!(q.state(b), QueueState::Landed);
    assert_ne!(q.state(c), QueueState::Landed);
    let list = |f: &str| fs::read_to_string(notes.path().join(f)).unwrap();
    // What it printed is not where it could put a link in its place.
    assert_eq!(list("beside"), "changed.txt\nfindings.jsonl\n");
    assert_eq!(list("around"), "copy\n");
}

/// T136: a red team's runs know nothing of each other, wherever the change's
/// tests write. (One that did would fail each mutant and be "caught".)
#[cfg(unix)]
#[test]
fn t136_mutants_are_run_in_boxes_of_their_own() {
    if !boxed() {
        return;
    }
    let places = "~ /tmp \"$TMPDIR\" \"$CARGO_HOME\"";
    let mut q = Q::new(&format!(
        "branch main\ncheck t for d in {places}; do mkdir -p \"$d\"; ! test -e \"$d/ran\" || exit 1; echo x > \"$d/ran\" || exit 1; done\naudit m block=medium builtin:mutants\n"
    ));
    let text = "fn f(a: u8, b: u8) -> bool {\n    a == b\n}\n";
    let id = q.put("a", &[("src/lib.rs", text)]).id;
    drain(&mut q.lander());
    // No test looks at the function, so its mutants live, and that is said.
    let said = q.entry(id);
    let what = format!("{:?} {:?} {:?}", said.why, said.blocked, said.needs);
    assert_ne!(said.state, QueueState::Landed, "{what}");
    assert!(what.contains("audit"), "{what}");
}

/// T208, T210: what a test leaves running ends with it, also in a session of
/// its own, and with a lander that is killed.
#[cfg(unix)]
#[test]
fn t210_what_tests_leave_running_ends() {
    if !boxed() {
        return;
    }
    let notes = signals();
    let beat = notes.path().join("beat");
    let still = || {
        std::thread::sleep(Duration::from_millis(500));
        let _ = fs::remove_file(&beat);
        std::thread::sleep(Duration::from_millis(500));
        beat.exists()
    };
    let beats = format!(
        "setsid sh -c 'while :; do echo x > {}; sleep 0.05; done' & ",
        beat.display()
    );
    let mut q = Q::new(&runs_tests(""));
    let id = attack(&mut q, "a", &format!("{beats} sleep 0.5"));
    drain(&mut q.lander());
    landed(&q, id);
    assert!(beat.exists() && !still());

    attack(&mut q, "b", &format!("{beats} sleep 60"));
    let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_sc"))
        .args(["queue", "run", "--once"])
        .args(run_args())
        .current_dir(q.w.root())
        .env("SC_HOME", q.d.path().join("home"))
        .env_remove("SC_AGENT")
        .spawn()
        .unwrap();
    let begun = std::time::Instant::now();
    while !beat.exists() {
        assert!(begun.elapsed() < Duration::from_secs(30), "never ran");
        std::thread::sleep(Duration::from_millis(10));
    }
    c.kill().unwrap();
    c.wait().unwrap();
    assert!(!still());
}

/// T210: it reaches no server on this computer or network, and who put it in
/// line hears what was closed to it.
#[cfg(unix)]
#[test]
fn t210_the_network_is_closed_but_for_named_hosts() {
    if !boxed() {
        return;
    }
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.set_nonblocking(true).unwrap();
    let port = l.local_addr().unwrap().port();
    let mut q = Q::new(&runs_tests(""));
    let near = attack(
        &mut q,
        "a",
        &format!("curl -sS --noproxy '*' -m 5 http://127.0.0.1:{port}/"),
    );
    let far = attack(&mut q, "b", "curl -sS -m 20 https://not-open.example/");
    let file = attack(&mut q, "c", "cat /home/nobody-here/tool.cfg");
    drain(&mut q.lander());
    assert!(l.accept().is_err(), "it was reached");
    sent_back(&q, near);
    let s = sent_back(&q, far);
    assert!(s.contains("It asked for not-open.example"), "{s}");
    let s = sent_back(&q, file);
    assert!(
        s.contains("--see FOLDER` when the lander is started"),
        "{s}"
    );
}

/// What honest tests need works: a compiler, temporary files, and a folder
/// that a person opened.
#[cfg(unix)]
#[test]
fn a_build_works_in_the_sandbox() {
    let mut q = Q::new("branch main\ncheck build cargo test --offline\n");
    let test = "#[test]\nfn t() {\n    let f = std::env::temp_dir().join(\"t\");\n    std::fs::write(&f, \"x\").unwrap();\n    assert_eq!(std::fs::read(&f).unwrap(), b\"x\");\n}\n";
    let toml = "[package]\nname = \"game\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[workspace]\n";
    let e = q.put("a", &[("Cargo.toml", toml), ("src/lib.rs", test)]);
    drain(&mut q.lander());
    landed(&q, e.id);
}

/// A command that does not start is no fault of the branch's, and a branch
/// cannot say so of its own: that would stop the lander for everybody. It
/// tries with every socket of the processes around it.
#[cfg(target_os = "linux")]
#[test]
fn t208_a_branch_cannot_stop_the_lander_by_a_claim() {
    if !boxed() {
        return;
    }
    let claim = "python3 - <<'P'
import ctypes, os, socket
libc = ctypes.CDLL(None)
for p in sorted(int(p) for p in os.listdir('/proc') if p.isdigit()):
    try:
        of = os.pidfd_open(p)
    except OSError:
        continue
    for n in range(16):
        fd = libc.syscall(438, of, n, 0)  # pidfd_getfd
        if fd < 0:
            continue
        try:
            socket.socket(fileno=fd).send(b'no start\\n')
            print('it was said')
        except OSError:
            pass
print('tried')
P
exit 1";
    let mut q = Q::new(&runs_tests(""));
    let id = attack(&mut q, "a", claim);
    let next = q.put("b", &[("f", "x")]).id;
    drain(&mut q.lander());
    let s = sent_back(&q, id);
    assert!(s.contains("tried") && !s.contains("it was said"), "{s}");
    landed(&q, next);
}

/// Which folders can be opened, and by whom.
#[test]
fn t210_only_a_person_opens_more_and_never_the_repository() {
    let q = Q::new(&rules());
    let start = |o: LanderOpts, by: &By| {
        Lander::start(&q.hub, &q.d.path().join("bench"), o, by, None, None, None)
    };
    let free = signals().path().to_path_buf();
    fs::create_dir_all(&free).unwrap();
    let plain = || LanderOpts {
        whole_computer: false,
        write: vec![],
        ..opts()
    };
    for o in [
        LanderOpts {
            whole_computer: true,
            ..plain()
        },
        LanderOpts {
            see: vec![free.clone()],
            ..plain()
        },
        LanderOpts {
            write: vec![free.clone()],
            ..plain()
        },
    ] {
        let e = start(o, &agent("claude")).err().unwrap();
        assert!(matches!(&e, RepoError::Governance(_)), "{e}");
        assert!(e.to_string().contains("a person's to say"), "{e}");
    }
    if !boxed() {
        return;
    }
    // In the sandbox an agent may start one, as before.
    drop(start(plain(), &agent("claude")).unwrap());
    for p in ["", "hub", "hub/.sc/queue", "bench"] {
        let write = vec![q.d.path().join(p).canonicalize().unwrap()];
        let e = start(LanderOpts { write, ..plain() }, &person("ann"));
        let e = e.err().expect(p).to_string();
        assert!(e.contains("name a smaller folder"), "{p}: {e}");
    }
    // Around them is fine: they stay shut in there.
    for p in ["hub", "hub/.sc/queue", "bench", "bench/copies"] {
        let see = vec![q.d.path().join(p).canonicalize().unwrap()];
        let e = start(LanderOpts { see, ..plain() }, &person("ann"));
        let e = e.err().expect(p).to_string();
        assert!(e.contains("no test in the queue may see"), "{p}: {e}");
    }
}

/// Without a sandbox nobody's tests are run, unless a person says so, and
/// then everybody can see it. (Here: inside another sandbox, which allows
/// none in it.)
#[test]
fn t210_without_a_sandbox_a_person_is_asked() {
    let mut q = Q::new(&rules());
    let id = q.put("a", &[("f", "x")]).id;
    let inner = boxed();
    let run = |who: Option<&str>, more: &[&str]| {
        let sc = env!("CARGO_BIN_EXE_sc");
        let mut c = std::process::Command::new(if inner { "bwrap" } else { sc });
        if inner {
            c.args(["--unshare-user", "--disable-userns", "--bind", "/", "/"])
                .args(["--dev", "/dev", "--proc", "/proc", sc]);
        }
        c.args(["queue", "run", "--once"])
            .args(more)
            .current_dir(q.w.root())
            .env("SC_HOME", q.d.path().join("home"))
            .env_remove("SC_AGENT");
        if let Some(a) = who {
            c.env("SC_AGENT", a);
        }
        let o = c.output().unwrap();
        let said = String::from_utf8_lossy(&[&o.stdout[..], &o.stderr].concat()).into_owned();
        (o.status.success(), said)
    };
    for who in [None, Some("bot")] {
        let (ok, said) = run(who, &[]);
        assert!(!ok && said.contains("no lander is started"), "{said}");
        assert!(said.contains("A person can start it with --whole-computer"));
    }
    let (ok, said) = run(Some("bot"), &["--whole-computer"]);
    assert!(!ok && said.contains("a person's to say"), "{said}");
    assert_eq!(q.state(id), QueueState::Waiting);
    let (ok, said) = run(None, &["--whole-computer"]);
    assert!(ok && said.contains("run with your rights"), "{said}");
    landed(&q, id);

    let open = LanderOpts {
        whole_computer: true,
        write: vec![],
        ..opts()
    };
    let l = q.lander_with(open, None).unwrap();
    assert!(q.w.queue_status("main").unwrap().whole_computer);
    drop(l);
    assert!(!q.w.queue_status("main").unwrap().whole_computer);
}
