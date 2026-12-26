//! The system's own calls, each made safe to use where it stands.

use crate::Sid;
use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GROUP_SECURITY_INFORMATION, GetKernelObjectSecurity,
    GetTokenInformation, OWNER_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, SetKernelObjectSecurity,
    TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const READ_CONTROL: u32 = 0x2_0000;
const WRITE_DAC: u32 = 0x4_0000;
/// Without the third, to rename or remove it.
const READ_AND_WRITE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;
const WHAT: u32 =
    OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
/// More than any list has (64 KiB), so a size that makes no sense is an error.
const MOST: u32 = 1 << 20;

/// Memory that a call allocated and that is given back with `LocalFree`.
struct Local(*mut core::ffi::c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: every `Local` holds what a call gave to be freed this way,
        // and nothing keeps a pointer into it for longer than it lives.
        unsafe { LocalFree(self.0) };
    }
}

fn done(ok: i32) -> io::Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Takes a text that ends with a zero, which a call allocated.
///
/// # Safety
/// `text` is null, or was given by a call that says so to be freed with
/// `LocalFree`, and nobody else frees it.
unsafe fn text(text: *mut u16) -> io::Result<String> {
    if text.is_null() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let _free = Local(text.cast());
    let mut n = 0;
    // SAFETY: the text ends with a zero, and is not read behind it.
    while unsafe { *text.add(n) } != 0 {
        n += 1;
    }
    // SAFETY: these `n` were just read, and `_free` outlives the slice.
    let all = unsafe { std::slice::from_raw_parts(text, n) };
    String::from_utf16(all).map_err(|_| io::ErrorKind::InvalidData.into())
}

/// Bytes at an address that fits every structure that is read from them.
fn room(bytes: u32) -> io::Result<Vec<u64>> {
    if bytes == 0 || bytes > MOST {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(vec![0; (bytes as usize).div_ceil(8)])
}

/// The account that this program runs as.
fn me() -> io::Result<Sid> {
    let mut token: HANDLE = null_mut();
    // SAFETY: the first is a constant that needs no closing, and `token` is
    // there for the answer.
    done(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    // SAFETY: a handle of our own by now, which nothing else closes.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut need = 0;
    // SAFETY: with no room it only says how much it needs.
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut need) };
    let mut buf = room(need.max(size_of::<TOKEN_USER>() as u32))?;
    // SAFETY: `buf` has at least `need` bytes and is written to nowhere else.
    done(unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            need,
            &mut need,
        )
    })?;
    // SAFETY: the call filled in a TOKEN_USER, there is room for one, and the
    // address fits it.
    let user = unsafe { buf.as_ptr().cast::<TOKEN_USER>().read() };
    let mut sid = null_mut();
    // SAFETY: the SID it points to is in `buf`, which is still there.
    done(unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) })?;
    // SAFETY: given by the call above, to be freed so.
    unsafe { text(sid) }
}

/// The owner, group and access list of an open file, as text.
fn list(f: &File) -> io::Result<String> {
    let h = f.as_raw_handle();
    let mut need = 0;
    // SAFETY: with no room it only says how much it needs.
    unsafe { GetKernelObjectSecurity(h, WHAT, null_mut(), 0, &mut need) };
    let mut buf = room(need)?;
    // SAFETY: `buf` has at least `need` bytes and is written to nowhere else.
    done(unsafe { GetKernelObjectSecurity(h, WHAT, buf.as_mut_ptr().cast(), need, &mut need) })?;
    let mut sddl = null_mut();
    // SAFETY: `buf` has the descriptor that the call above wrote. The length of
    // the text is not asked for.
    done(unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            buf.as_mut_ptr().cast(),
            SDDL_REVISION_1,
            WHAT,
            &mut sddl,
            null_mut(),
        )
    })?;
    // SAFETY: given by the call above, to be freed so.
    unsafe { text(sddl) }
}

/// A list with only this person in it, which takes nothing from a folder. With
/// it goes the memory that it is in. `hands_on`: what a folder with it gives
/// to the files and folders that are made in it, `OICI` for the same list.
fn only_me(hands_on: &str) -> io::Result<Local> {
    let sddl = wide(format!("D:P(A;{hands_on};FA;;;{})", me()?).as_ref())?;
    let mut sd = null_mut();
    // SAFETY: `sddl` ends with a zero. The size is not asked for.
    done(unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    })?;
    Ok(Local(sd))
}

/// As Windows takes a text: ending with the only zero in it.
fn wide(s: &OsStr) -> io::Result<Vec<u16>> {
    let mut all: Vec<u16> = s.encode_wide().collect();
    if all.contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    all.push(0);
    Ok(all)
}

/// Makes `path`, which must not be there yet, with that list from its first
/// moment: one that is set afterwards comes too late for whoever opened the
/// file in between. A disk without access lists makes it all the same, and
/// [`who_else`] tells.
pub fn create_new(path: &Path) -> io::Result<File> {
    // By the real folder, whose name may be longer than Windows takes else.
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::ErrorKind::InvalidInput.into());
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let at = wide(std::fs::canonicalize(dir)?.join(name).as_os_str())?;
    let sd = only_me("")?;
    let how = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: `at` ends with a zero, and `how` and what it points to are there
    // until the call is over.
    let h = unsafe {
        CreateFileW(
            at.as_ptr(),
            GENERIC_WRITE,
            0,
            &how,
            CREATE_NEW,
            // A link that is there already is refused, not followed.
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: an open handle of our own, which nothing else closes.
    Ok(File::from(unsafe { OwnedHandle::from_raw_handle(h) }))
}

/// Opens the plain file at `path` to read it. A link in its place is refused.
pub fn open(path: &Path) -> io::Result<File> {
    itself(path, GENERIC_READ)
}

fn itself(path: &Path, access: u32) -> io::Result<File> {
    let how = |flags| {
        let mut how = OpenOptions::new();
        how.access_mode(access).custom_flags(flags);
        how
    };
    let plain = |f: File| {
        // A link that was opened as itself is no file.
        if f.metadata()?.is_file() {
            return Ok(f);
        }
        Err(io::Error::from(io::ErrorKind::InvalidInput))
    };
    let f = plain(how(FILE_FLAG_OPEN_REPARSE_POINT).open(path)?)?;
    if f.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return Ok(f);
    }
    // No link, but a file whose content some service keeps, as in OneDrive's
    // folder: only an ordinary open brings that. What was looked at cannot be
    // renamed or removed meanwhile, so it is that file which opens.
    let mut hold = how(FILE_FLAG_OPEN_REPARSE_POINT);
    let _held = plain(hold.share_mode(READ_AND_WRITE).open(path)?)?;
    how(0).open(path)
}

/// Lets only this person open the file that is there, and not what a link
/// leads to. An error on a disk without access lists, or where it is not
/// theirs to say.
pub fn close_to_others(path: &Path) -> io::Result<()> {
    let f = itself(path, TO_CLOSE)?;
    set(&f, &only_me("")?)
}

const TO_CLOSE: u32 = READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES;

/// Gives an open file or folder the access list in `sd`.
fn set(f: &File, sd: &Local) -> io::Result<()> {
    // SAFETY: `sd` has a whole descriptor for as long as it is borrowed.
    done(unsafe { SetKernelObjectSecurity(f.as_raw_handle(), DACL_SECURITY_INFORMATION, sd.0) })
}

/// Lets only this person open the folder that is there, the files in it, and
/// what is made in it from now on. A link in its place or in it is refused:
/// what is written to one ends up elsewhere. An error where others can open one
/// of them still, as on a disk without access lists. Folders in it are left.
pub fn close_folder(path: &Path) -> io::Result<()> {
    let f = OpenOptions::new()
        .access_mode(TO_CLOSE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    if !f.metadata()?.is_dir() {
        return Err(io::ErrorKind::NotADirectory.into());
    }
    set(&f, &only_me("OICI")?)?;
    alone(&f)?;
    // A file has a list of its own, from the time when it was made.
    for e in std::fs::read_dir(path)? {
        let e = e?;
        if e.file_type()?.is_dir() {
            continue;
        }
        // (An error for a link, also one to a folder.)
        let closed = itself(&e.path(), TO_CLOSE).and_then(|f| {
            set(&f, &only_me("")?)?;
            alone(&f)
        });
        match closed {
            // Gone meanwhile.
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            r => r?,
        }
    }
    Ok(())
}

/// An error when others can read or change `f`.
fn alone(f: &File) -> io::Result<()> {
    match &who_else(f)?.0[..] {
        [] => Ok(()),
        others => Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("others can still open it ({})", others.join(", ")),
        )),
    }
}

/// Who else can read or change an open file, and this person's own number for
/// [`crate::how_to_close`]. Where Windows cannot tell, everyone.
pub fn who_else(f: &File) -> io::Result<(Vec<Sid>, Sid)> {
    let me = me()?;
    let found = list(f).map_or_else(|_| vec![crate::EVERYONE.into()], |l| crate::others(&l, &me));
    Ok((found, me))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::process::Command;

    fn icacls(path: &Path, args: &[&str]) {
        let o = Command::new("icacls")
            .arg(path)
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
    }

    fn open_to(path: &Path) -> Vec<Sid> {
        who_else(&File::open(path).unwrap()).unwrap().0
    }

    #[test]
    fn t456_a_new_file_is_for_its_maker_alone_also_in_a_folder_open_to_all() {
        let d = tempfile::tempdir().unwrap();
        icacls(
            d.path(),
            &["/grant", "*S-1-1-0:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)R"],
        );
        let (plain, own) = (d.path().join("plain"), d.path().join("own"));
        std::fs::write(&plain, "x").unwrap();
        let mut found = open_to(&plain);
        found.sort();
        assert_eq!(found, ["S-1-1-0", "S-1-5-32-545"]);
        let mut f = create_new(&own).unwrap();
        // Nobody opens it before it is written, and it has its own list already.
        assert!(File::open(&own).is_err());
        let early = Command::new("icacls").arg(&own).output().unwrap();
        let early = String::from_utf8_lossy(&early.stdout).into_owned();
        assert!(
            !early.contains("Everyone:") && !early.contains("\\Users:"),
            "{early}"
        );
        f.write_all(b"key").unwrap();
        drop(f);
        let there = create_new(&own).unwrap_err();
        assert_eq!(there.kind(), io::ErrorKind::AlreadyExists);
        assert!(create_new(&d.path().join("a\0b")).is_err());
        assert!(create_new(&d.path().join("none").join("k")).is_err());
        // A path longer than Windows takes without being told.
        let long = d.path().join("x".repeat(200)).join("y".repeat(200));
        std::fs::create_dir_all(&long).unwrap();
        drop(create_new(&long.join("k")).unwrap());
        assert_eq!(open_to(&long.join("k")), Vec::<Sid>::new());
        assert_eq!(open_to(&own), Vec::<Sid>::new());
        let l = list(&File::open(&own).unwrap()).unwrap();
        assert!(l.contains("D:P") && l.matches('(').count() == 1, "{l}");
        // What its folder allows later does not reach it either.
        icacls(d.path(), &["/grant", "*S-1-5-11:(OI)(CI)F"]);
        assert_eq!(open_to(&own), Vec::<Sid>::new());
        let mut s = String::new();
        File::open(&own).unwrap().read_to_string(&mut s).unwrap();
        assert_eq!(s, "key");
    }

    #[test]
    fn t456_a_folder_is_closed_with_what_is_in_it_and_comes_into_it() {
        let d = tempfile::tempdir().unwrap();
        let all = ["/grant", "*S-1-1-0:(OI)(CI)F", "*S-1-5-32-545:(OI)(CI)R"];
        icacls(d.path(), &all);
        let own = d.path().join("own");
        std::fs::create_dir(&own).unwrap();
        let [before, after] = ["before", "after"].map(|n| own.join(n));
        std::fs::write(&before, "x").unwrap();
        assert_eq!(open_to(&before).len(), 2);
        let folder = || {
            let mut how = OpenOptions::new();
            how.access_mode(READ_CONTROL)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
            who_else(&how.open(&own).unwrap()).unwrap().0
        };
        assert_eq!(folder().len(), 2);
        // Also with a file in it that a program has open.
        let held = File::open(&before).unwrap();
        close_folder(&own).unwrap();
        drop(held);
        // What the folder around it allows later does not reach it either.
        icacls(d.path(), &["/grant", "*S-1-5-11:(OI)(CI)F"]);
        std::fs::write(&after, "y").unwrap();
        for p in [&before, &after] {
            assert_eq!(open_to(p), Vec::<Sid>::new(), "{p:?}");
        }
        assert_eq!(folder(), Vec::<Sid>::new());
        assert_eq!(std::fs::read(&before).unwrap(), b"x");
        // Once more, and after somebody opened one of them.
        icacls(&after, &["/grant", "*S-1-1-0:R"]);
        close_folder(&own).unwrap();
        assert_eq!(open_to(&after), Vec::<Sid>::new());
        // Neither a file nor what is not there is a folder.
        assert!(close_folder(&before).is_err());
        assert!(close_folder(&d.path().join("none")).is_err());
        // Nor is what a link leads to closed. (`mklink /J` needs no rights.)
        let (link, there) = (d.path().join("link"), d.path().join("there"));
        std::fs::create_dir(&there).unwrap();
        std::fs::write(there.join("f"), "z").unwrap();
        let o = Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .args([&link, &there])
            .output()
            .unwrap();
        assert!(o.status.success(), "{o:?}");
        assert!(close_folder(&link).is_err());
        // Nor is one with a link in it taken for closed. A folder is no link.
        std::fs::create_dir(own.join("folder")).unwrap();
        close_folder(&own).unwrap();
        std::fs::rename(&link, own.join("link")).unwrap();
        assert!(close_folder(&own).is_err());
        std::fs::remove_dir(own.join("link")).unwrap();
        close_folder(&own).unwrap();
        // One to a file, where this person may make such.
        if std::os::windows::fs::symlink_file(there.join("f"), own.join("f")).is_ok() {
            assert!(close_folder(&own).is_err());
        } else {
            assert!(std::env::var_os("CI").is_none(), "no link was made");
        }
        assert_eq!(open_to(&there.join("f")).len(), 3);
    }

    /// `SC_TEST_FAT` names a folder on a disk that keeps no access lists.
    #[test]
    fn t456_a_folder_that_cannot_be_closed_is_an_error() {
        let Some(disk) = std::env::var_os("SC_TEST_FAT") else {
            eprintln!("not tested: SC_TEST_FAT names no disk");
            return;
        };
        let d = tempfile::tempdir_in(disk).unwrap();
        assert!(close_folder(d.path()).is_err());
    }

    #[test]
    fn t456_an_open_file_is_closed_by_sc_and_by_what_it_tells_the_person() {
        let d = tempfile::tempdir().unwrap();
        for by_hand in [false, true] {
            let p = d.path().join(format!("a key {by_hand}"));
            std::fs::write(&p, "x").unwrap();
            assert_eq!(open_to(&p), Vec::<Sid>::new(), "in a person's own folder");
            icacls(&p, &["/grant", "*S-1-1-0:R", "*S-1-5-32-545:R"]);
            let (found, me) = who_else(&File::open(&p).unwrap()).unwrap();
            assert_eq!(found.len(), 2, "{found:?}");
            if by_hand {
                for shell in [
                    &["cmd", "/C"][..],
                    &["powershell", "-NoProfile", "-Command"],
                ] {
                    icacls(&p, &["/grant", "*S-1-1-0:R", "*S-1-5-32-545:R"]);
                    // As it is typed: in a file, so that nothing quotes it again.
                    let line = crate::how_to_close(&p, &found, &me);
                    let end = if shell[0] == "cmd" { "bat" } else { "ps1" };
                    let script = d.path().join(format!("close.{end}"));
                    std::fs::write(&script, line).unwrap();
                    let mut c = Command::new(shell[0]);
                    c.args(&shell[1..shell.len() - 1]);
                    if end == "ps1" {
                        c.args(["-ExecutionPolicy", "Bypass", "-File"]);
                    } else {
                        c.arg("/C");
                    }
                    let o = c.arg(&script).output().unwrap();
                    assert!(o.status.success(), "{o:?}");
                    assert_eq!(open_to(&p), Vec::<Sid>::new(), "{}", shell[0]);
                }
            } else {
                close_to_others(&p).unwrap();
                assert_eq!(open_to(&p), Vec::<Sid>::new());
            }
            assert_eq!(std::fs::read(&p).unwrap(), b"x");
        }
    }
}
