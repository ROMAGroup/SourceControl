//! The program `sc-host` for tests.

use std::path::PathBuf;

/// It, under another name: no runner works beside a host (docs/runs.md), and
/// the tests of runners go on beside all others.
pub fn host_exe() -> PathBuf {
    let real = PathBuf::from(env!("CARGO_BIN_EXE_sc-host"));
    #[cfg(unix)]
    {
        let named = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("the-host");
        // Another test may have been first.
        let _ = std::os::unix::fs::symlink(&real, &named);
        assert_eq!(std::fs::read_link(&named).unwrap(), real);
        named
    }
    #[cfg(not(unix))]
    real
}
