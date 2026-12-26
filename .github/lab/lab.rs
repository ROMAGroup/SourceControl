
#[cfg(test)]
mod lab {
    use super::*;
    fn child(mode: &str) {
        let to = std::env::args().next_back().unwrap_or_default();
        let Some(at) = to.strip_prefix("unix:") else { return };
        let line = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        line.connect(&SockAddr::unix(at).unwrap()).unwrap();
        match mode {
            "silent" => { std::thread::sleep(Duration::from_secs(6)); (&line).write_all(b"still here").unwrap(); }
            "deaf" => std::thread::sleep(Duration::from_secs(25)),
            "big" => { let mut v = vec![b'x'; 3 << 20]; v.extend(b"THE END"); (&line).write_all(&v).unwrap(); }
            "parts" => for i in 0..60 { (&line).write_all(&[b'a' + i % 26]).unwrap(); std::thread::sleep(Duration::from_millis(if i % 20 == 0 { 250 } else { 5 })); },
            _ => panic!(),
        }
    }
    #[test] fn c_silent() { child("silent") }
    #[test] fn c_deaf() { child("deaf") }
    #[test] fn c_big() { child("big") }
    #[test] fn c_parts() { child("parts") }
    fn go(mode: &str, from: impl Read + Send + 'static) -> (Result<()>, Vec<u8>, Duration) {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        let me = std::env::current_exe().unwrap().display().to_string();
        let args = ["--exact".to_string(), format!("debug::relay::lab::c_{mode}")];
        let mut out = vec![];
        let t = Instant::now();
        let r = through(&door, &at, &me, &args, from, &mut out);
        (r, out, t.elapsed())
    }
    #[test] fn lab_silent_but_alive_is_kept() {
        let (from, _to) = io::pipe().unwrap();
        let (r, out, t) = go("silent", from);
        println!("silent: {r:?} {:?} {t:?}", String::from_utf8_lossy(&out));
        r.unwrap(); assert_eq!(out, b"still here");
    }
    #[test] fn lab_our_side_ends_and_debugger_is_deaf() {
        let (r, out, t) = go("deaf", io::empty());
        println!("deaf: {r:?} {} bytes {t:?}", out.len());
        assert!(t < Duration::from_secs(10), "{t:?}");
    }
    #[test] fn lab_big_last_words() {
        let end = Instant::now() + Duration::from_secs(20);
        let (mut n, mut bad) = (0, 0);
        while Instant::now() < end {
            let (from, _to) = io::pipe().unwrap();
            let (r, out, t) = go("big", from);
            n += 1;
            if r.is_err() || out.len() != (3 << 20) + 7 || !out.ends_with(b"THE END") { bad += 1; println!("big {n}: {r:?} {} {t:?}", out.len()); }
        }
        println!("big: {n} runs, {bad} bad"); assert_eq!(bad, 0);
    }
    #[test] fn lab_parts() {
        let (from, _to) = io::pipe().unwrap();
        let (r, out, t) = go("parts", from);
        println!("parts: {r:?} {} {t:?}", out.len());
        r.unwrap(); assert_eq!(out.len(), 60);
    }
    #[test] fn lab_closed_before_we_look() {
        let d = tempfile::tempdir().unwrap();
        let at = d.path().join("s");
        let door = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        door.bind(&SockAddr::unix(&at).unwrap()).unwrap();
        door.listen(1).unwrap();
        let other = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        other.connect(&SockAddr::unix(&at).unwrap()).unwrap();
        let line = door.accept().unwrap().0;
        (&other).write_all(b"last words").unwrap();
        drop(other);
        let mut c = started::program(std::env::current_exe().unwrap());
        c.args(["--exact", "no test has this name"]);
        let mut child = c.stdout(Stdio::null()).spawn().unwrap();
        let mut out = vec![];
        hear(&line, &mut child, &mut out).unwrap();
        println!("closed: {:?}", String::from_utf8_lossy(&out));
        assert_eq!(out, b"last words");
    }
}
