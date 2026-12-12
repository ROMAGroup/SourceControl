//! `sc` must run with the main-thread stack Windows gives a program (1 MiB).
//! A debug build overflowed it once the CLI grew (found by the first Windows
//! CI run); Linux and macOS give 8 MiB, so their tests did not notice. Here
//! the stack is limited to 1 MiB on Linux and macOS too.

#[cfg(unix)]
#[test]
fn sc_runs_on_a_one_mebibyte_main_stack() {
    let sc = env!("CARGO_BIN_EXE_sc");
    let d = tempfile::tempdir().unwrap();
    let key = d.path().join("k");
    for args in [
        "--help".to_string(),
        format!("key new '{}'", key.display()),
        "status --help".to_string(),
    ] {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("ulimit -s 1024 && exec '{sc}' {args}"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "sc {args} on a 1 MiB stack: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
