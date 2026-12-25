//! What the host refuses to keep its data in.

use sc_host::DbError;
use sc_host::db::{Db, Settings};
use sc_host::dir::{DataDir, Use};
use std::fs;
use std::path::{Path, PathBuf};

fn place() -> (tempfile::TempDir, PathBuf) {
    let t = tempfile::tempdir().unwrap();
    let p = fs::canonicalize(t.path()).unwrap();
    (t, p)
}

fn start(p: &Path) -> Result<Db, DbError> {
    let d = DataDir::open(p, Use::Host)?;
    Db::open(&d, Settings::default())
}

fn why(p: &Path) -> String {
    match start(p) {
        Ok(_) => panic!("{} was accepted", p.display()),
        Err(e) => e.to_string(),
    }
}

#[test]
fn t327_two_hosts_never_share_a_directory_and_commands_work_beside_one() {
    let (_t, p) = place();
    let data = p.join("data");
    let host = DataDir::open(&data, Use::Host).unwrap();
    let db = Db::open(&host, Settings::default()).unwrap();
    assert!(matches!(
        DataDir::open(&data, Use::Host),
        Err(DbError::InUse(_))
    ));
    assert!(matches!(
        DataDir::open(&data, Use::Alone),
        Err(DbError::InUse(_))
    ));
    let beside = DataDir::open(&data, Use::Beside).unwrap();
    sc_host::backup::backup(&beside, Default::default()).unwrap();
    drop((db, host));
    // A command still has the database open.
    assert!(matches!(
        DataDir::open(&data, Use::Alone),
        Err(DbError::InUse(_))
    ));
    drop(beside);
    let alone = DataDir::open(&data, Use::Alone).unwrap();
    assert!(matches!(
        DataDir::open(&data, Use::Beside),
        Err(DbError::InUse(_))
    ));
    drop(alone);
    start(&data).unwrap();
}

#[test]
fn t327_a_directory_inside_a_repository_or_a_relative_one_is_refused() {
    let (_t, p) = place();
    for mark in [".git", ".sc"] {
        let repo = p.join(format!("work{mark}"));
        fs::create_dir_all(repo.join(mark)).unwrap();
        // What makes a `.sc` a repository, by `sc`'s own rule.
        fs::write(repo.join(mark).join("config.json"), "{}").unwrap();
        assert!(why(&repo.join("deep").join("data")).contains("inside the repository"));
    }
    assert!(why(Path::new("data")).contains("absolute"));
}

/// `sc` keeps a person's settings in `.sc` in their home directory. A host in
/// there did not start once that person had used `sc`: 249 tests on Windows,
/// whose temporary directory is in the home directory.
#[test]
fn t327_the_settings_of_sc_do_not_make_a_home_directory_a_repository() {
    let (_t, home) = place();
    let settings = || {
        fs::create_dir_all(home.join(".sc").join("merges")).unwrap();
        fs::write(home.join(".sc").join("vault-seen"), "").unwrap();
    };
    // `sc` was used after the host was set up, and before.
    drop(start(&home.join("first")).unwrap());
    settings();
    drop(start(&home.join("first")).unwrap());
    drop(start(&home.join("host").join("second")).unwrap());
    fs::write(home.join(".sc").join("config.json"), "{}").unwrap();
    assert!(why(&home.join("first")).contains("inside the repository"));
}

#[test]
fn t328_a_log_without_its_database_is_not_thrown_away() {
    let (_t, p) = place();
    let data = p.join("data");
    drop(start(&data).unwrap());
    fs::rename(data.join("host.db"), p.join("elsewhere.db")).unwrap();
    fs::write(data.join("host.db-wal"), b"the last changes").unwrap();
    #[cfg(unix)]
    private(&data.join("host.db-wal"));
    assert!(why(&data).contains("put the database file back"));
    assert_eq!(
        fs::read(data.join("host.db-wal")).unwrap(),
        b"the last changes"
    );
    assert!(!data.join("host.db").exists());
}

#[test]
fn t328_another_programs_file_is_refused_and_left_as_it_was() {
    let (_t, p) = place();
    let data = p.join("data");
    drop(DataDir::open(&data, Use::Host).unwrap());
    let theirs = data.join("host.db");
    let c = rusqlite::Connection::open(&theirs).unwrap();
    c.execute_batch("CREATE TABLE diary (day TEXT)").unwrap();
    drop(c);
    #[cfg(unix)]
    private(&theirs);
    let before = fs::read(&theirs).unwrap();
    assert!(why(&data).contains("another program's"));
    assert_eq!(fs::read(&theirs).unwrap(), before);
    fs::write(
        &theirs,
        b"not a database at all, but long enough to look at",
    )
    .unwrap();
    assert!(why(&data).contains("damaged"));
}

#[cfg(unix)]
fn private(p: &Path) {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap();
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    fn mode(p: &Path, m: u32) {
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    }

    #[test]
    fn t327_everything_made_is_the_owners_alone() {
        let (_t, p) = place();
        let data = p.join("data");
        let host = DataDir::open(&data, Use::Host).unwrap();
        let db = Db::open(&host, Settings::default()).unwrap();
        db.write("x", std::time::Duration::from_secs(9), |tx| {
            tx.run("CREATE TABLE t (x) ", [])
        })
        .unwrap();
        sc_host::backup::backup(&host, Default::default()).unwrap();
        let mut seen = 0;
        let mut todo = vec![data];
        while let Some(at) = todo.pop() {
            let m = fs::metadata(&at).unwrap();
            assert_eq!(m.permissions().mode() & 0o077, 0, "{}", at.display());
            seen += 1;
            if m.is_dir() {
                todo.extend(fs::read_dir(&at).unwrap().map(|e| e.unwrap().path()));
            }
        }
        assert!(
            seen >= 9,
            "database, log, locks, backup and its note: {seen}"
        );
    }

    #[test]
    fn t327_open_doors_are_refused() {
        let (_t, p) = place();
        let data = p.join("data");
        drop(start(&data).unwrap());
        for m in [0o750, 0o705, 0o701] {
            mode(&data, m);
            assert!(why(&data).contains("chmod 700"), "{m:o}");
        }
        mode(&data, 0o700);
        mode(&data.join("host.db"), 0o640);
        assert!(why(&data).contains("chmod 600"));
        mode(&data.join("host.db"), 0o600);
        mode(&p, 0o777);
        assert!(why(&data).contains("anyone can replace"));
        mode(&p, 0o1777);
        start(&data).unwrap();
    }

    #[test]
    fn t327_a_parent_that_its_group_can_change_is_refused() {
        let (_t, p) = place();
        let data = p.join("data");
        drop(start(&data).unwrap());
        mode(&p, 0o770);
        assert!(why(&data).contains("its group can replace"));
        mode(&p, 0o750);
        start(&data).unwrap();
    }

    #[test]
    fn t327_deleting_the_lock_files_lets_no_second_host_in() {
        let (_t, p) = place();
        let data = p.join("data");
        let host = DataDir::open(&data, Use::Host).unwrap();
        for how in [Use::Host, Use::Alone] {
            fs::remove_file(data.join("host.lock")).unwrap();
            fs::remove_file(data.join("use.lock")).unwrap();
            let e = DataDir::open(&data, how);
            assert!(matches!(e, Err(DbError::InUse(_))), "{how:?}: {e:?}");
        }
        assert!(DataDir::for_command(&data).is_ok(), "beside it, as before");
        drop(host);
        start(&data).unwrap();
    }

    #[test]
    fn t327_links_are_refused() {
        let (_t, p) = place();
        let data = p.join("data");
        drop(start(&data).unwrap());
        symlink(&data, p.join("link")).unwrap();
        assert!(why(&p.join("link")).contains("is a link"));

        for name in ["host.db", "host.db-wal", "host.lock", "use.lock"] {
            let at = data.join(name);
            let was = fs::read(&at).ok();
            let _ = fs::remove_file(&at);
            let outside = p.join("outside");
            fs::write(&outside, b"someone's file").unwrap();
            mode(&outside, 0o600);
            symlink(&outside, &at).unwrap();
            assert!(why(&data).contains("plain file"), "{name} as a link");
            fs::remove_file(&at).unwrap();
            fs::hard_link(&outside, &at).unwrap();
            assert!(why(&data).contains("plain file"), "{name} as a second name");
            fs::remove_file(&at).unwrap();
            assert_eq!(fs::read(&outside).unwrap(), b"someone's file");
            if let Some(b) = was {
                fs::write(&at, b).unwrap();
                mode(&at, 0o600);
            }
        }
        start(&data).unwrap();
        fs::remove_dir_all(data.join("backups")).ok();
        symlink(&p, data.join("backups")).unwrap();
        let d = DataDir::open(&data, Use::Beside).unwrap();
        assert!(sc_host::backup::backup(&d, Default::default()).is_err());
    }
}
