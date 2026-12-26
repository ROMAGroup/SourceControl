// As debug/relay.rs has it, many times over, and what the socket says when it hangs.
use socket2::{Domain, SockAddr, Socket, Type};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::mpsc;
use std::time::{Duration, Instant};

fn child(mode: &str, at: &str) {
    let line = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    line.connect(&SockAddr::unix(at).unwrap()).unwrap();
    let mut said = [0u8; 5];
    (&line).read_exact(&mut said).unwrap();
    (&line).write_all(&said).unwrap();
    (&line).write_all(b" yourself").unwrap();
    match mode {
        "drop" => {}
        "exit" => std::process::exit(0), // never closed by hand
        "shut" => line.shutdown(std::net::Shutdown::Write).unwrap(),
        "later" => { drop(line); std::thread::sleep(Duration::from_millis(50)); }
        "early" => { std::thread::sleep(Duration::from_millis(50)); }
        _ => panic!(),
    }
}

fn ps(c: &mut Child) -> String { format!("{:?}", c.try_wait()) }

fn once(mode: &str, n: usize) -> Result<Duration, String> {
    let at = std::env::temp_dir().join(format!("s{}-{mode}-{n}", std::process::id()));
    let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
    door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
    door.listen(1).unwrap();
    door.set_nonblocking(true).unwrap();
    let mut c = Command::new(std::env::current_exe().unwrap());
    let mut child = c.args(["child", mode]).arg(&at).stdin(Stdio::null()).stdout(io::stderr()).spawn().unwrap();
    let t = Instant::now();
    let line = loop {
        match door.accept() {
            Ok((s, _)) => break s,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(format!("accept {e}")),
        }
        if t.elapsed() > Duration::from_secs(20) { return Err("no call".into()); }
        std::thread::sleep(Duration::from_millis(5));
    };
    let _ = std::fs::remove_file(&at);
    line.set_nonblocking(false).unwrap();
    let to = line.try_clone().unwrap();
    let probe = line.try_clone().unwrap();
    std::thread::spawn(move || { (&to).write_all(b"hello").unwrap(); std::thread::sleep(Duration::from_secs(3)); });
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let mut all = vec![]; let mut buf = [0u8; 4096]; let mut how = vec![];
        loop {
            #[cfg(windows)]
            if std::env::var_os("LOOK").is_some() {
                use std::os::windows::io::AsRawSocket;
                let mut one = [filedescriptor::pollfd { fd: line.as_raw_socket() as _, events: filedescriptor::POLLIN, revents: 0 }];
                if filedescriptor::poll(&mut one, Some(Duration::from_millis(100))).unwrap() == 0 { continue; }
            }
            let r = (&line).read(&mut buf);
            how.push(format!("{r:?}"));
            match r { Ok(0) | Err(_) => break, Ok(n) => all.extend(&buf[..n]) }
            tx.send((false, all.clone(), how.clone())).ok();
        }
        tx.send((true, all, how)).ok();
    });
    let mut last = None;
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok((true, all, how)) => {
                let _ = child.wait();
                if all != b"hello yourself" { return Err(format!("short {:?} {how:?}", String::from_utf8_lossy(&all))); }
                return Ok(t.elapsed());
            }
            Ok(x) => last = Some(x),
            Err(_) => {}
        }
    }
    // It hangs.
    let alive = ps(&mut child);
    probe.set_nonblocking(true).unwrap();
    let mut b = [std::mem::MaybeUninit::uninit(); 16];
    let peek = format!("{:?}", probe.peek(&mut b).map_err(|e| e.to_string()));
    let recv = format!("{:?}", probe.recv(&mut b).map_err(|e| e.to_string()));
    let send = format!("{:?}", probe.send(b"x").map_err(|e| e.to_string()));
    let err = format!("{:?}", probe.take_error());
    std::thread::sleep(Duration::from_millis(300));
    let after = rx.try_iter().last();
    let shut = format!("{:?}", probe.shutdown(std::net::Shutdown::Both));
    std::thread::sleep(Duration::from_millis(300));
    let after2 = rx.try_iter().last();
    let _ = child.kill(); let _ = child.wait();
    Err(format!("HANG child {alive}; heard {last:?}; peek {peek}; recv {recv}; send {send}; err {err}; after {after:?}; shutdown {shut} -> {after2:?}"))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a[1] == "child" { return child(&a[2], &a[3]); }
    let _ = Path::new("");
    let (secs, wide): (u64, usize) = (a[1].parse().unwrap(), a[2].parse().unwrap());
    for mode in &a[3..] {
        let n = AtomicUsize::new(0); let bad = AtomicUsize::new(0);
        let end = Instant::now() + Duration::from_secs(secs);
        std::thread::scope(|s| for _ in 0..wide { s.spawn(|| while Instant::now() < end {
            let i = n.fetch_add(1, SeqCst);
            if let Err(e) = once(mode, i) { if bad.fetch_add(1, SeqCst) < 4 { println!("{mode} {i}: {e}"); } }
        }); });
        println!("== {mode}: {} runs, {} bad", n.load(SeqCst), bad.load(SeqCst));
    }
}
