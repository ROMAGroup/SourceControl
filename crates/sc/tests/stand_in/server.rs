//! A stand-in language server or debugger: it knows nothing, and says what
//! its rules say. The tests compile it by itself, so it has only the standard
//! library.
//!
//! `server RULES LOG`, or as a debugger, which gets arguments of its own, with
//! the variable STAND_IN for the folder of `rules` and `log`. RULES has `when TEXT` lines, each with `say JSON`
//! lines under it: for a message that holds TEXT, those are sent, with `$id`
//! as that message's id, or its number (`seq`). `start` instead of `when` is before any message.
//! `print TEXT` is what a program under LLDB prints: into what a message
//! named as its output, or told as the debugger's `output`. With `shut` as a
//! line of its own it does not open what a message names so.
//! `raw TEXT` is printed as it is, `read PATH` and `write PATH` try that and
//! note how it went, `child` starts another one of itself that sleeps, `end`
//! ends it. LOG gets how it was started and every message.

use std::io::{BufRead, Read, Write};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.first().is_some_and(|a| a == "sleep") {
        std::thread::sleep(std::time::Duration::from_secs(120));
        return;
    }
    let a = match std::env::var("STAND_IN") {
        Ok(d) => vec![format!("{d}/rules"), format!("{d}/log")],
        _ => a,
    };
    let rules = std::fs::read_to_string(&a[0]).unwrap();
    let log = |s: &str| {
        let mut f = std::fs::OpenOptions::new();
        let mut f = f.append(true).create(true).open(&a[1]).unwrap();
        writeln!(f, "{s}").unwrap();
    };
    log(&format!("started {}", std::process::id()));
    for x in std::env::args().skip(1) {
        log(&format!("argument {x}"));
    }
    log(&format!("folder {}", std::env::current_dir().unwrap().display()));
    for (k, v) in std::env::vars() {
        log(&format!("env {k}={v}"));
    }
    let say = |s: &str| {
        print!("Content-Length: {}\r\n\r\n{s}", s.len());
        std::io::stdout().flush().unwrap();
    };
    let prints = std::cell::RefCell::new(Vec::<std::fs::File>::new());
    let run = |of: &dyn Fn(&str) -> bool, id: &str| {
        let mut on = false;
        for l in rules.lines() {
            let (what, x) = l.trim().split_once(' ').unwrap_or((l.trim(), ""));
            match what {
                "when" | "start" => on = of(if what == "when" { x } else { "\0" }),
                _ if !on => {}
                "say" => say(&x.replace("$id", id)),
                "print" => match prints.borrow_mut().first_mut() {
                    Some(to) => {
                        to.write_all(x.replace("\\n", "\n").as_bytes()).unwrap();
                    }
                    None => {
                        let x = x.replace('"', "\\\"");
                        let b = format!(r#"{{"category":"stdout","output":"{x}"}}"#);
                        say(&format!(
                            r#"{{"type":"event","event":"output","body":{b}}}"#
                        ));
                    }
                },
                "raw" => {
                    println!("{x}");
                    std::io::stdout().flush().unwrap();
                }
                "read" => log(&format!("read {x} {}", std::fs::read(x).is_ok())),
                "write" => log(&format!("write {x} {}", std::fs::write(x, "x").is_ok())),
                "child" => {
                    let me = std::env::current_exe().unwrap();
                    let c = std::process::Command::new(me).arg("sleep").spawn().unwrap();
                    log(&format!("child {}", c.id()));
                }
                "end" => std::process::exit(3),
                _ => {}
            }
        }
    };
    run(&|t| t == "\0", "");
    let mut from = std::io::stdin().lock();
    loop {
        let mut n = 0;
        loop {
            let mut l = String::new();
            if from.read_line(&mut l).unwrap() == 0 {
                return;
            }
            if l.trim().is_empty() {
                break;
            }
            if let Some(x) = l.strip_prefix("Content-Length: ") {
                n = x.trim().parse().unwrap();
            }
        }
        let mut b = vec![0; n];
        from.read_exact(&mut b).unwrap();
        let m = String::from_utf8(b).unwrap();
        log(&m);
        let id: String = m
            .split_once("\"id\":")
            .or(m.split_once("\"seq\":"))
            .map(|(_, r)| r.chars().take_while(char::is_ascii_digit).collect())
            .unwrap_or_default();
        for what in ["target.output-path ", "target.error-path "] {
            if let Some((_, r)) = m.split_once(what)
                && !rules.lines().any(|l| l == "shut")
            {
                let to = r.split('"').next().unwrap().replace("\\\\", "\\");
                // As CodeLLDB does.
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(to);
                prints.borrow_mut().push(f.unwrap());
            }
        }
        run(&|t| t != "\0" && m.contains(t), &id);
    }
}
