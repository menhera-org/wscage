//! Access to administrator-controlled files. Every path component must belong to root (or to the
//! current user in tests), must not be writable by others and must not be a symbolic link.

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, RenameFlags, Stat};
use rustix::io::Errno;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd, OwnedFd};
use std::path::{Component, Path, PathBuf};
use wscaged_linux::{Context as _, Res};
use zeroize::Zeroizing;

const DIR: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn check_owner(st: &Stat, what: &Path) -> Res<()> {
    let own = rustix::process::geteuid().as_raw();
    if st.st_uid != 0 && st.st_uid != own {
        return Err(format!(
            "{} belongs to user {}, not to root",
            what.display(),
            st.st_uid
        ));
    }
    if st.st_mode & 0o022 != 0 {
        return Err(format!("{} is writable by group or others", what.display()));
    }
    Ok(())
}

/// What to do about missing directories.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    Fail,
    /// Create them with mode 0700.
    Create,
}

/// Opens a directory and checks every component. `None` if it does not exist.
pub fn open_dir(path: &Path, missing: Missing) -> Res<Option<OwnedFd>> {
    if !path.is_absolute() {
        return Err(format!("{} is not an absolute path", path.display()));
    }
    let mut at = PathBuf::from("/");
    let mut dir = rustix::fs::openat(CWD, "/", DIR, Mode::empty()).ctx("open /")?;
    check_owner(&rustix::fs::fstat(&dir).ctx("inspect /")?, &at)?;
    for c in path.components().skip(1) {
        let Component::Normal(name) = c else {
            return Err(format!("{} is not a plain path", path.display()));
        };
        at.push(name);
        if missing == Missing::Create {
            match rustix::fs::mkdirat(&dir, name, Mode::RWXU) {
                Ok(()) => rustix::fs::fsync(&dir).ctx("sync directory")?,
                Err(Errno::EXIST) => {}
                Err(e) => return Err(format!("create {}: {e}", at.display())),
            }
        }
        dir = match rustix::fs::openat(&dir, name, DIR, Mode::empty()) {
            Err(Errno::NOENT) => return Ok(None),
            r => r.ctx(format_args!("open directory {}", at.display()))?,
        };
        check_owner(&rustix::fs::fstat(&dir).ctx("inspect directory")?, &at)?;
    }
    Ok(Some(dir))
}

fn split(path: &Path) -> Res<(&Path, &OsStr)> {
    let bad = || format!("{} does not name a file", path.display());
    Ok((
        path.parent().ok_or_else(bad)?,
        path.file_name().ok_or_else(bad)?,
    ))
}

/// Opens a protected regular file in a pinned directory.
pub fn open_in(dir: impl AsFd, name: &OsStr, shown: &Path, secret: bool) -> Res<Option<File>> {
    // Without blocking on a FIFO that someone put in place of the file.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(dir, name, flags, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(None),
        Err(Errno::LOOP) => return Err(format!("{} is a symbolic link", shown.display())),
        r => r.ctx(format_args!("open {}", shown.display()))?,
    };
    let st = rustix::fs::fstat(&fd).ctx("inspect file")?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(format!("{} is not a regular file", shown.display()));
    }
    check_owner(&st, shown)?;
    if secret && st.st_mode & 0o077 != 0 {
        return Err(format!(
            "{} holds a secret and must have mode 0600",
            shown.display()
        ));
    }
    Ok(Some(fd.into()))
}

pub fn open(path: &Path, secret: bool) -> Res<Option<File>> {
    let (parent, name) = split(path)?;
    match open_dir(parent, Missing::Fail)? {
        None => Ok(None),
        Some(dir) => open_in(dir, name, path, secret),
    }
}

/// Reads a whole file of at most `max` bytes. The buffer never grows, because that would leave an
/// unwiped copy behind.
pub fn read_all(f: File, shown: &Path, max: u64) -> Res<Zeroizing<Vec<u8>>> {
    let len = f
        .metadata()
        .ctx(format_args!("read {}", shown.display()))?
        .len();
    if len > max {
        return Err(format!("{} is larger than {max} bytes", shown.display()));
    }
    let mut out = Zeroizing::new(Vec::with_capacity(len as usize + 1));
    f.take(len + 1)
        .read_to_end(&mut out)
        .ctx(format_args!("read {}", shown.display()))?;
    if out.len() as u64 > len {
        return Err(format!("{} grew while it was read", shown.display()));
    }
    Ok(out)
}

/// Reads a protected file. `None` if it does not exist.
pub fn read(path: &Path, max: u64, secret: bool) -> Res<Option<Zeroizing<Vec<u8>>>> {
    open(path, secret)?
        .map(|f| read_all(f, path, max))
        .transpose()
}

pub fn read_text(path: &Path, max: u64) -> Res<Option<Zeroizing<String>>> {
    let Some(b) = read(path, max, false)? else {
        return Ok(None);
    };
    let s = std::str::from_utf8(&b).map_err(|_| format!("{} is not UTF-8 text", path.display()))?;
    Ok(Some(Zeroizing::new(s.to_string())))
}

/// Direct entries of a directory, sorted bytewise.
pub fn list(dir: impl AsFd) -> Res<Vec<OsString>> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut out = Vec::new();
    for e in rustix::fs::Dir::read_from(dir).ctx("list directory")? {
        let e = e.ctx("list directory")?;
        let name = e.file_name().to_bytes();
        if name != b"." && name != b".." {
            out.push(OsStr::from_bytes(name).to_os_string());
        }
    }
    out.sort();
    Ok(out)
}

/// Durably writes a file through a hidden temporary file. Returns false if the target exists and
/// `replace` is false.
pub fn write(path: &Path, data: &[u8], mode: u32, replace: bool) -> Res<bool> {
    let (parent, name) = split(path)?;
    let what = || format!("write {}", path.display());
    let dir = open_dir(parent, Missing::Create)?.ok_or_else(what)?;
    let mut staged = OsString::from(".");
    staged.push(name);
    staged.push(format!(
        ".{}.tmp",
        wscage_protocol::suite::hex(&wscage_protocol::random::<8>())
    ));
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = rustix::fs::openat(&dir, &staged, flags, Mode::RUSR | Mode::WUSR).ctx(what())?;
    let result = (|| {
        let mut f = File::from(fd);
        f.write_all(data).ctx(what())?;
        rustix::fs::fchmod(&f, Mode::from_raw_mode(mode)).ctx(what())?;
        f.sync_all().ctx(what())?;
        let flags = if replace {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        match rustix::fs::renameat_with(&dir, &staged, &dir, name, flags) {
            Err(Errno::EXIST) => Ok(false),
            r => r.map(|()| true).ctx(what()),
        }
    })();
    if result != Ok(true) {
        let _ = rustix::fs::unlinkat(&dir, &staged, AtFlags::empty());
    }
    rustix::fs::fsync(&dir).ctx("sync directory")?;
    result
}

/// An advisory lock that ends with the returned file.
pub fn lock(path: &Path) -> Res<Option<File>> {
    use rustix::fs::FlockOperation::NonBlockingLockExclusive;
    let (parent, name) = split(path)?;
    let dir = open_dir(parent, Missing::Create)?.ok_or("no lock directory")?;
    let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd =
        rustix::fs::openat(&dir, name, flags, Mode::RUSR | Mode::WUSR).ctx("open lock file")?;
    match rustix::fs::flock(&fd, NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(fd.into())),
        Err(Errno::WOULDBLOCK) => Ok(None),
        Err(e) => Err(format!("lock {}: {e}", path.display())),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    /// A fresh directory whose parents pass the ownership rules.
    pub(crate) fn scratch(name: &str) -> PathBuf {
        let home = std::env::var_os("HOME").expect("HOME");
        let d = Path::new(&home)
            .join(".cache")
            .join(format!("wscage-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::set_permissions(&d, PermissionsExt::from_mode(0o700)).unwrap();
        d
    }

    #[test]
    fn refuses_unsafe_files() {
        let d = scratch("trusted");
        let f = d.join("a");
        assert!(write(&f, b"x", 0o600, false).unwrap());
        assert!(!write(&f, b"y", 0o600, false).unwrap());
        assert_eq!(**read(&f, 10, true).unwrap().unwrap(), *b"x");
        assert!(read(&f, 0, true).is_err());
        std::fs::set_permissions(&f, PermissionsExt::from_mode(0o640)).unwrap();
        assert!(read(&f, 10, true).is_err());
        assert!(read(&f, 10, false).is_ok());
        std::fs::set_permissions(&f, PermissionsExt::from_mode(0o620)).unwrap();
        assert!(read(&f, 10, false).is_err());
        symlink(&f, d.join("l")).unwrap();
        assert!(
            read(&d.join("l"), 10, false)
                .unwrap_err()
                .contains("symbolic link")
        );
        symlink(&d, d.join("dir")).unwrap();
        assert!(read(&d.join("dir/a"), 10, false).is_err());
        assert!(read(&d.join("missing/b"), 10, false).unwrap().is_none());
        assert!(open_dir(&d.join("x/y"), Missing::Create).unwrap().is_some());
        assert!(open_dir(&d.join("x/../y"), Missing::Create).is_err());
        let held = lock(&d.join("lock")).unwrap();
        assert!(held.is_some() && lock(&d.join("lock")).unwrap().is_none());
        assert!(
            list(open_dir(&d, Missing::Fail).unwrap().unwrap())
                .unwrap()
                .contains(&"a".into())
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
