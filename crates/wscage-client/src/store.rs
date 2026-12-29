//! `~/.wscage`: identities, gateway pins and the optional configuration.

use crate::addr::{self, Endpoint, Uuid};
use rustix::fs::{AtFlags, CWD, Mode, OFlags};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use wscage_protocol::names::{check_key, format_uuid, parse_uuid};
use wscage_protocol::suite::{PRIVATE_KEY_LEN, PublicKey, SigningKey, hex};
use wscage_protocol::{PROTOCOL, keytext, random};
use zeroize::Zeroizing;

type Res<T> = Result<T, String>;

pub struct Store {
    dir: PathBuf,
    /// The directory as messages name it.
    shown: String,
}

/// Where the identity name came from, for diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    Flag,
    Alias(String),
    Mapping(Uuid),
    Default,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Flag => f.write_str("--identity"),
            Source::Alias(a) => write!(f, "gateways.{a}.identity"),
            Source::Mapping(u) => write!(f, "identity_by_uuid for {}", format_uuid(u)),
            Source::Default => f.write_str("the default"),
        }
    }
}

/// Follows the line that names the directory.
const NO_DEFAULT_KEY: &str = "\
Run 'wscage keygen' to create a key pair and print the public key.
Give the printed line to your administrator for 'wscaged authorize-client'.
If you already have a named key, use '--identity NAME'.";

fn show(p: &Path) -> String {
    p.display().to_string()
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Reads a small regular file without following a symlink. `secret` also requires that nobody
/// else can read it. `Ok(None)` means that it does not exist.
fn read_file(path: &Path, max: u64, secret: bool) -> Res<Option<Zeroizing<Vec<u8>>>> {
    let fail = |e: &dyn std::fmt::Display| format!("cannot read {}: {e}", show(path));
    // NONBLOCK keeps a FIFO from stalling us before the type check.
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let fd = match rustix::fs::openat(CWD, path, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(rustix::io::Errno::LOOP) => return Err(fail(&"it is a symbolic link")),
        Err(e) => return Err(fail(&e)),
    };
    let file = File::from(fd);
    let st = rustix::fs::fstat(&file).map_err(|e| fail(&e))?;
    if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_file() {
        return Err(fail(&"it is not a regular file"));
    }
    if st.st_uid != euid() && st.st_uid != 0 {
        return Err(fail(&"it belongs to another user"));
    }
    let bad = if secret { 0o077 } else { 0o022 };
    if st.st_mode as u32 & bad != 0 {
        return Err(fail(&format_args!(
            "unsafe permissions {:04o}",
            st.st_mode as u32 & 0o7777
        )));
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(max as usize + 1));
    file.take(max + 1)
        .read_to_end(&mut buf)
        .map_err(|e| fail(&e))?;
    if buf.len() as u64 > max {
        return Err(fail(&"it is too large"));
    }
    Ok(Some(buf))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

impl Store {
    /// Uses `--home`, else a nonempty `WSCAGE_HOME`, else `~/.wscage`. Nothing is created until a
    /// command writes.
    pub fn open(home: Option<PathBuf>) -> Res<Self> {
        Self::locate(home, std::env::var_os("WSCAGE_HOME"))
    }

    fn locate(flag: Option<PathBuf>, variable: Option<std::ffi::OsString>) -> Res<Self> {
        if let Some(dir) = flag.or(variable.filter(|v| !v.is_empty()).map(Into::into)) {
            // Fails for an empty --home. Without a trailing slash, a symbolic link stays visible.
            let dir = std::path::absolute(&dir).map_err(|e| format!("--home: {e}"))?;
            return Ok(Self::at(dir.components().collect()));
        }
        let home = std::env::home_dir().filter(|h| h.is_absolute());
        let home = home.ok_or("cannot determine your home directory")?;
        Ok(Store {
            dir: home.join(".wscage"),
            shown: "~/.wscage/".into(),
        })
    }

    fn at(dir: PathBuf) -> Self {
        Store {
            shown: show(&dir),
            dir,
        }
    }

    /// Checks the directory if it exists. A symlinked or foreign directory could supply keys or
    /// pins of someone else's choosing.
    fn check_dir(&self) -> Res<bool> {
        match rustix::fs::statat(CWD, &self.dir, AtFlags::SYMLINK_NOFOLLOW) {
            Err(rustix::io::Errno::NOENT) => Ok(false),
            Err(e) => Err(format!("cannot access {}: {e}", show(&self.dir))),
            Ok(st) if !rustix::fs::FileType::from_raw_mode(st.st_mode).is_dir() => {
                Err(format!("{} is not a directory", show(&self.dir)))
            }
            Ok(st) if st.st_uid != euid() => {
                Err(format!("{} belongs to another user", show(&self.dir)))
            }
            Ok(st) if st.st_mode as u32 & 0o022 != 0 => {
                Err(format!("{} is writable by other users", show(&self.dir)))
            }
            Ok(_) => Ok(true),
        }
    }

    /// Creates the directory, and a private subdirectory if `sub` is not empty.
    pub fn private_dir(&self, sub: &str) -> Res<PathBuf> {
        self.check_dir()?;
        let path = self.dir.join(sub);
        for p in [&self.dir, &path] {
            use std::os::unix::fs::DirBuilderExt as _;
            let made = std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(p);
            made.map_err(|e| format!("cannot create {}: {e}", show(p)))?;
        }
        self.check_dir()?;
        Ok(path)
    }

    fn lock(&self, name: &str) -> Res<File> {
        let path = self.private_dir("")?.join(format!(".{name}.lock"));
        let flags = OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let file = rustix::fs::openat(CWD, &path, flags, Mode::RUSR | Mode::WUSR)
            .map(File::from)
            .map_err(|e| format!("cannot open {}: {e}", show(&path)))?;
        file.lock()
            .map_err(|e| format!("cannot lock {}: {e}", show(&path)))?;
        Ok(file)
    }

    /// Writes a new private temporary file in the directory and syncs it.
    fn stage(&self, data: &[u8]) -> Res<PathBuf> {
        let path = self.dir.join(format!(".tmp-{}", hex(&random::<8>())));
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let write = || -> std::io::Result<()> {
            let mut f = File::from(rustix::fs::openat(
                CWD,
                &path,
                flags,
                Mode::RUSR | Mode::WUSR,
            )?);
            f.write_all(data)?;
            f.sync_all()
        };
        write().map_err(|e| {
            let _ = std::fs::remove_file(&path);
            format!("cannot write in {}: {e}", show(&self.dir))
        })?;
        Ok(path)
    }

    fn sync_dir(&self) -> Res<()> {
        File::open(&self.dir)
            .and_then(|d| d.sync_all())
            .map_err(|e| format!("cannot sync {}: {e}", show(&self.dir)))
    }

    // ---- identities ----

    fn pair(&self, name: &str) -> (PathBuf, PathBuf) {
        let file = |suffix| self.dir.join(format!("{name}.wscage.{suffix}"));
        (file("priv"), file("pub"))
    }

    /// Creates a pair and returns its public line. Never replaces a file.
    pub fn keygen(&self, name: &str, comment: Option<String>) -> Res<String> {
        check_key(name)?;
        let comment = comment.unwrap_or_else(default_comment);
        keytext::check_comment(&comment)?;
        self.private_dir("")?;
        let _lock = self.lock(name)?;
        let (private, public) = self.pair(name);
        for p in [&private, &public] {
            if p.symlink_metadata().is_ok() {
                return Err(format!("{} already exists; it was not changed", show(p)));
            }
        }
        let (key, raw) = SigningKey::generate();
        let line = keytext::format_line(key.public(), &comment);
        let staged_private = self.stage(&raw[..])?;
        let staged_public = self.stage(format!("{line}\n").as_bytes());
        let publish = |from: &Path, to: &Path| {
            // A hard link fails if the target exists, unlike rename.
            std::fs::hard_link(from, to).map_err(|e| format!("cannot create {}: {e}", show(to)))
        };
        let result = staged_public.and_then(|staged_public| {
            let r = publish(&staged_private, &private).and_then(|()| {
                publish(&staged_public, &public).inspect_err(|_| {
                    // We created this one just now and nobody has seen it yet.
                    let _ = std::fs::remove_file(&private);
                })
            });
            let _ = std::fs::remove_file(&staged_public);
            r
        });
        let _ = std::fs::remove_file(&staged_private);
        result?;
        self.sync_dir()?;
        Ok(line)
    }

    pub fn public_key(&self, name: &str) -> Res<(PublicKey, String)> {
        check_key(name)?;
        self.check_dir()?;
        let path = self.pair(name).1;
        let data = read_file(&path, keytext::MAX_INPUT as u64, false)?
            .ok_or_else(|| format!("{} does not exist", show(&path)))?;
        keytext::parse_file(&data).map_err(|e| format!("{}: {e}", show(&path)))
    }

    /// Loads the selected pair and checks that the halves belong together.
    pub fn identity(&self, name: &str, source: &Source) -> Res<SigningKey> {
        check_key(name)?;
        self.check_dir()?;
        let (private, public) = self.pair(name);
        let raw = read_file(&private, PRIVATE_KEY_LEN as u64, true)?;
        let exists = public.symlink_metadata().is_ok();
        let raw = match (raw, exists) {
            (Some(raw), true) => raw,
            (None, false) if *source == Source::Default => {
                return Err(format!(
                    "No default client key found in {}\n{NO_DEFAULT_KEY}",
                    self.shown
                ));
            }
            (None, false) => {
                return Err(format!(
                    "no key pair named '{name}' in {} (selected by {source})\n\
                     Correct that selection, or run 'wscage keygen {name}' and have the public key enrolled.",
                    self.shown
                ));
            }
            (raw, _) => {
                let missing = if raw.is_none() { &private } else { &public };
                return Err(format!(
                    "{} is missing although the other half of the pair exists (selected by {source})\n\
                     Restore the matching file or select another identity.",
                    show(missing)
                ));
            }
        };
        let raw: &[u8; PRIVATE_KEY_LEN] = raw[..].try_into().map_err(|_| {
            format!(
                "{} is not a {PRIVATE_KEY_LEN}-byte wscage private key",
                show(&private)
            )
        })?;
        let key = SigningKey::from_bytes(raw);
        if self.public_key(name)?.0 != *key.public() {
            return Err(format!(
                "{} does not match {}\nRestore the matching pair or select another identity.",
                show(&public),
                show(&private)
            ));
        }
        Ok(key)
    }

    // ---- gateway pins ----

    /// Reads all records. A missing file is an empty store.
    fn pins(&self) -> Res<Vec<Pin>> {
        self.check_dir()?;
        let path = self.dir.join("known_gateways");
        let Some(data) = read_file(&path, 4 << 20, false)? else {
            return Ok(vec![]);
        };
        let text =
            std::str::from_utf8(&data).map_err(|_| format!("{} is not text", show(&path)))?;
        text.lines()
            .enumerate()
            .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
            .map(|(i, l)| {
                Pin::parse(l).ok_or_else(|| format!("{}:{}: invalid record", show(&path), i + 1))
            })
            .collect()
    }

    fn write_pins(&self, pins: &[Pin]) -> Res<()> {
        let staged = self.stage(pins.iter().map(Pin::format).collect::<String>().as_bytes())?;
        let path = self.dir.join("known_gateways");
        std::fs::rename(&staged, &path).map_err(|e| {
            let _ = std::fs::remove_file(&staged);
            format!("cannot replace {}: {e}", show(&path))
        })?;
        self.sync_dir()
    }

    pub fn trust(&self, uuid: &Uuid, key: &PublicKey) -> Res<Trust> {
        Ok(judge(&self.pins()?, uuid, &key.fingerprint(), now()))
    }

    /// Records a first pin. A concurrent identical enrollment succeeds.
    pub fn pin(&self, uuid: &Uuid, key: &PublicKey) -> Res<()> {
        let _lock = self.lock("known_gateways")?;
        let mut pins = self.pins()?;
        let fingerprint = key.fingerprint();
        match judge(&pins, uuid, &fingerprint, now()) {
            Trust::Pinned => Ok(()),
            Trust::Unknown => {
                pins.push(Pin {
                    uuid: *uuid,
                    state: State::Pinned,
                    fingerprint,
                });
                self.write_pins(&pins)
            }
            Trust::Refused(why) => Err(why),
        }
    }

    /// Accepts a replacement key next to the current pins, which expire after `days`.
    pub fn rotate(&self, uuid: &Uuid, key: &PublicKey, days: u32) -> Res<()> {
        let _lock = self.lock("known_gateways")?;
        let mut pins = self.pins()?;
        let fingerprint = key.fingerprint();
        let until = now() + u64::from(days) * 86400;
        if pins
            .iter()
            .any(|p| p.uuid == *uuid && p.fingerprint == fingerprint && p.state != State::Pinned)
        {
            return Err("this gateway key was retired; it cannot become valid again".into());
        }
        for p in pins
            .iter_mut()
            .filter(|p| p.uuid == *uuid && p.fingerprint != fingerprint)
        {
            p.state = match p.state {
                State::Pinned => State::Expires(until),
                State::Expires(at) => State::Expires(at.min(until)),
                State::Revoked => State::Revoked,
            };
        }
        if !pins
            .iter()
            .any(|p| p.uuid == *uuid && p.fingerprint == fingerprint)
        {
            pins.push(Pin {
                uuid: *uuid,
                state: State::Pinned,
                fingerprint,
            });
        }
        self.write_pins(&pins)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Trust {
    Pinned,
    Unknown,
    Refused(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Pinned,
    Expires(u64),
    Revoked,
}

/// One line: `wscage.v2 <uuid> <fingerprint> [expires=<unix time> | revoked]`.
struct Pin {
    uuid: Uuid,
    state: State,
    fingerprint: String,
}

impl Pin {
    fn parse(line: &str) -> Option<Pin> {
        let f: Vec<&str> = line.split(' ').collect();
        let state = match f[..] {
            [_, _, _] => State::Pinned,
            [_, _, _, "revoked"] => State::Revoked,
            [_, _, _, s] => State::Expires(s.strip_prefix("expires=")?.parse().ok()?),
            _ => return None,
        };
        let ok = f[0] == PROTOCOL
            && f[2].len() == 64
            && f[2].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        ok.then_some(Pin {
            uuid: parse_uuid(f[1])?,
            state,
            fingerprint: f[2].into(),
        })
    }

    fn format(&self) -> String {
        let state = match self.state {
            State::Pinned => String::new(),
            State::Expires(at) => format!(" expires={at}"),
            State::Revoked => " revoked".into(),
        };
        format!(
            "{PROTOCOL} {} {}{state}\n",
            format_uuid(&self.uuid),
            self.fingerprint
        )
    }
}

/// Any record for a UUID, even a dead one, rules out first-use trust.
fn judge(pins: &[Pin], uuid: &Uuid, fingerprint: &str, now: u64) -> Trust {
    let mine: Vec<&Pin> = pins.iter().filter(|p| p.uuid == *uuid).collect();
    let same = |p: &&&Pin| p.fingerprint == fingerprint;
    if mine.iter().filter(same).any(|p| p.state == State::Revoked) {
        return Trust::Refused("the gateway presented a revoked key".into());
    }
    match mine.iter().find(same).map(|p| p.state) {
        Some(State::Expires(at)) if at <= now => {
            Trust::Refused("the pin for this gateway key has expired".into())
        }
        Some(_) => Trust::Pinned,
        None if mine.is_empty() => Trust::Unknown,
        None => Trust::Refused(format!(
            "THE GATEWAY KEY CHANGED for profile {}\n\
             Presented fingerprint: {fingerprint}\n\
             This can mean that someone intercepts the connection. Check the new key with your administrator.",
            format_uuid(uuid)
        )),
    }
}

fn default_comment() -> String {
    let uid = rustix::process::getuid().as_raw();
    let user = uzers::get_user_by_uid(uid)
        .and_then(|u| u.name().to_str().map(String::from))
        .unwrap_or_else(|| uid.to_string());
    let comment = format!("{user}@{}", hostname());
    if keytext::check_comment(&comment).is_ok() {
        comment
    } else {
        format!("{uid}@localhost")
    }
}

fn hostname() -> String {
    let u = rustix::system::uname();
    let h = u.nodename().to_str().unwrap_or("");
    if h.is_empty() || h == "(none)" {
        "localhost".into()
    } else {
        h.into()
    }
}

// ---- configuration ----

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    gateways: HashMap<String, Gateway>,
    identity_by_uuid: HashMap<String, String>,
    /// Same as `--system-roots`, for every connection.
    system_roots: bool,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Gateway {
    authority: Option<String>,
    url: Option<String>,
    server_uuid: String,
    identity: Option<String>,
    #[serde(default)]
    http_version: HttpVersion,
    /// PEM file with certificate authorities for the outer TLS, in addition to the built-in ones or, with
    /// `system_roots`, the system's.
    ca_file: Option<PathBuf>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
#[serde(rename_all = "lowercase")]
pub enum HttpVersion {
    #[default]
    Auto,
    Http1,
    H2,
    H3,
}

/// A gateway operand after all local decisions.
#[derive(Debug, Clone)]
pub struct Target {
    pub endpoint: Endpoint,
    pub identity: String,
    pub source: Source,
    pub http: HttpVersion,
    pub ca_file: Option<PathBuf>,
    pub system_roots: bool,
}

fn check_keys(t: &toml::Table, at: &str) -> Res<()> {
    fn value(v: &toml::Value, at: &str) -> Res<()> {
        match v {
            toml::Value::Table(t) => check_keys(t, at),
            toml::Value::Array(a) => a.iter().try_for_each(|v| value(v, at)),
            _ => Ok(()),
        }
    }
    t.iter().try_for_each(|(k, v)| {
        check_key(k).map_err(|e| {
            if at.is_empty() {
                e.clone()
            } else {
                format!("{at}: {e}")
            }
        })?;
        value(
            v,
            &if at.is_empty() {
                k.clone()
            } else {
                format!("{at}.{k}")
            },
        )
    })
}

impl Config {
    /// Loads the explicit file, or the optional default one.
    pub fn load(store: &Store, explicit: Option<&Path>) -> Res<Config> {
        let default = store.dir.join("config.toml");
        let path = explicit.unwrap_or(&default);
        let data = match explicit {
            // The user named this file, so a symlink or a shared file is their choice.
            Some(p) => std::fs::read(p).map_err(|e| format!("cannot read {}: {e}", show(p)))?,
            None => {
                store.check_dir()?;
                match read_file(path, 1 << 20, false)? {
                    Some(d) => d.to_vec(),
                    None => return Ok(Config::default()),
                }
            }
        };
        let text =
            std::str::from_utf8(&data).map_err(|_| format!("{} is not UTF-8", show(path)))?;
        Self::parse(text).map_err(|e| format!("{}: {e}", show(path)))
    }

    fn parse(text: &str) -> Res<Config> {
        let table: toml::Table = toml::from_str(text).map_err(|e| e.to_string())?;
        check_keys(&table, "")?;
        let c: Config = toml::from_str(text).map_err(|e| e.to_string())?;
        for (uuid, name) in &c.identity_by_uuid {
            parse_uuid(uuid)
                .ok_or_else(|| format!("identity_by_uuid: {uuid:?} is not a canonical UUIDv4"))?;
            check_key(name).map_err(|e| format!("identity_by_uuid.{uuid}: {e}"))?;
        }
        for (name, g) in &c.gateways {
            g.endpoint(false)
                .map_err(|e| format!("gateways.{name}: {e}"))?;
            if let Some(id) = &g.identity {
                check_key(id).map_err(|e| format!("gateways.{name}.identity: {e}"))?;
            }
        }
        Ok(c)
    }

    /// Resolves an operand, its UUID, and then exactly one identity.
    pub fn resolve(&self, operand: &str, no_tls: bool, flag: Option<&str>) -> Res<Target> {
        let gateway = if operand.contains(['@', '/']) {
            None
        } else {
            check_key(operand)?;
            Some(self.gateways.get(operand).ok_or_else(|| {
                format!(
                    "'{operand}' is neither <UUID>@<host>[:port] nor a gateway in the configuration"
                )
            })?)
        };
        let endpoint = match gateway {
            Some(g) => g.endpoint(no_tls)?,
            None => addr::parse_direct(operand, no_tls)?,
        };
        let alias = gateway.and_then(|g| g.identity.clone());
        let mapped = self.identity_by_uuid.get(&format_uuid(&endpoint.uuid));
        let (identity, source) = if let Some(n) = flag {
            check_key(n)?;
            (n.into(), Source::Flag)
        } else if let Some(n) = alias {
            (n, Source::Alias(operand.into()))
        } else if let Some(n) = mapped {
            (n.clone(), Source::Mapping(endpoint.uuid))
        } else {
            ("default".into(), Source::Default)
        };
        let http = gateway.map(|g| g.http_version).unwrap_or_default();
        if !endpoint.tls && matches!(http, HttpVersion::H2 | HttpVersion::H3) {
            return Err("http_version h2 and h3 need a wss:// gateway".into());
        }
        let ca_file = gateway.and_then(|g| g.ca_file.clone());
        Ok(Target {
            endpoint,
            identity,
            source,
            http,
            ca_file,
            system_roots: self.system_roots,
        })
    }
}

impl Gateway {
    fn endpoint(&self, no_tls: bool) -> Res<Endpoint> {
        let uuid = parse_uuid(&self.server_uuid)
            .ok_or("server_uuid must be a canonical lowercase UUIDv4")?;
        match (&self.authority, &self.url) {
            (Some(a), None) => addr::from_authority(a, uuid, no_tls),
            (None, Some(u)) => addr::from_url(u, uuid, no_tls),
            _ => Err("set exactly one of authority and url".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    const A: &str = "1305738d-2ad1-4e22-b8b4-69bbacd7ff48";
    const B: &str = "9ceb59b4-15e3-4f2d-99d0-4091f1b87060";

    struct Tmp(PathBuf);
    impl Tmp {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("wscage-test-{}", hex(&random::<8>())));
            std::fs::create_dir(&p).unwrap();
            Tmp(p)
        }
        fn store(&self) -> Store {
            Store::at(self.0.join(".wscage"))
        }
    }
    impl Drop for Tmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn home_override() {
        let tmp = Tmp::new();
        let at = |f: Option<&str>, v: Option<&str>| {
            Store::locate(
                f.map(|f| tmp.0.join(f)),
                v.map(|v| {
                    if v.is_empty() {
                        v.into()
                    } else {
                        tmp.0.join(v).into()
                    }
                }),
            )
        };
        assert_eq!(
            at(Some("flag"), Some("env")).unwrap().dir,
            tmp.0.join("flag")
        );
        assert_eq!(at(None, Some("env/")).unwrap().dir, tmp.0.join("env"));
        assert!(at(None, Some("")).unwrap().dir.ends_with(".wscage"));
        assert!(Store::locate(Some(PathBuf::new()), None).is_err());
        let s = at(Some("a/b"), None).unwrap();
        assert!(s.identity("default", &Source::Default).is_err() && !s.dir.exists());
        s.keygen("default", None).unwrap();
        assert_eq!(
            s.dir.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn keygen_creates_exactly_one_safe_pair() {
        let tmp = Tmp::new();
        let s = tmp.store();
        let line = s.keygen("laptop", Some("me here".into())).unwrap();
        let mut names: Vec<_> = std::fs::read_dir(&s.dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        assert_eq!(names, ["laptop.wscage.priv", "laptop.wscage.pub"]);
        let (private, public) = s.pair("laptop");
        assert_eq!(
            private.metadata().unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            s.dir.metadata().unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::read_to_string(&public).unwrap(),
            format!("{line}\n")
        );
        assert!(
            s.keygen("laptop", None)
                .unwrap_err()
                .contains("already exists")
        );
        assert!(s.keygen("../x", None).is_err());
        let key = s.identity("laptop", &Source::Flag).unwrap();
        assert_eq!(
            s.public_key("laptop").unwrap(),
            (key.public().clone(), "me here".into())
        );

        // An unrelated pair never stands in for the default one.
        let e = s.identity("default", &Source::Default).err().unwrap();
        assert_eq!(
            e,
            format!(
                "No default client key found in {}\n{NO_DEFAULT_KEY}",
                s.dir.display()
            )
        );
        assert!(
            s.identity("ops", &Source::Flag)
                .err()
                .unwrap()
                .contains("--identity")
        );

        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            s.identity("laptop", &Source::Flag)
                .err()
                .unwrap()
                .contains("unsafe permissions")
        );
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o600)).unwrap();
        s.keygen("other", None).unwrap();
        std::fs::copy(s.pair("other").1, &public).unwrap();
        assert!(
            s.identity("laptop", &Source::Flag)
                .err()
                .unwrap()
                .contains("does not match")
        );
        std::fs::remove_file(&public).unwrap();
        assert!(
            s.identity("laptop", &Source::Flag)
                .err()
                .unwrap()
                .contains("missing")
        );
        std::os::unix::fs::symlink(s.pair("other").0, s.pair("link").0).unwrap();
        assert!(
            s.identity("link", &Source::Flag)
                .err()
                .unwrap()
                .contains("symbolic link")
        );
    }

    #[test]
    fn pins_are_sticky() {
        let tmp = Tmp::new();
        let s = tmp.store();
        let key = |n| SigningKey::from_bytes(&[n; 64]).public().clone();
        let (u, v) = (parse_uuid(A).unwrap(), parse_uuid(B).unwrap());
        assert_eq!(s.trust(&u, &key(1)).unwrap(), Trust::Unknown);
        s.pin(&u, &key(1)).unwrap();
        s.pin(&u, &key(1)).unwrap();
        assert_eq!(s.trust(&u, &key(1)).unwrap(), Trust::Pinned);
        assert_eq!(
            s.trust(&v, &key(1)).unwrap(),
            Trust::Unknown,
            "a pin covers one UUID"
        );
        assert!(matches!(s.trust(&u, &key(2)).unwrap(), Trust::Refused(_)));
        assert!(s.pin(&u, &key(2)).is_err());

        s.rotate(&u, &key(2), 30).unwrap();
        assert_eq!(s.trust(&u, &key(1)).unwrap(), Trust::Pinned, "overlap");
        assert_eq!(s.trust(&u, &key(2)).unwrap(), Trust::Pinned);
        s.rotate(&u, &key(3), 0).unwrap();
        assert!(matches!(s.trust(&u, &key(1)).unwrap(), Trust::Refused(_)));
        assert!(
            s.rotate(&u, &key(1), 30).is_err(),
            "a retired key stays retired"
        );

        std::fs::write(
            s.dir.join("known_gateways"),
            format!("{PROTOCOL} {A} {} revoked\n", key(4).fingerprint()),
        )
        .unwrap();
        assert!(matches!(s.trust(&u, &key(4)).unwrap(), Trust::Refused(_)));
        assert!(
            s.pin(&u, &key(5)).is_err(),
            "a revocation is not a clean slate"
        );
        std::fs::write(s.dir.join("known_gateways"), "garbage\n").unwrap();
        assert!(s.trust(&v, &key(1)).is_err());
    }

    #[test]
    fn identity_precedence() {
        let c = Config::parse(&format!(
            "[gateways.ops]\nauthority = \"edge.example.org\"\nserver_uuid = \"{A}\"\nidentity = \"alias\"\n\
             [gateways.plain]\nurl = \"wss://edge.example.org/custom?x\"\nserver_uuid = \"{B}\"\nhttp_version = \"h2\"\n\
             [identity_by_uuid]\n\"{A}\" = \"mapped\"\n\"{B}\" = \"agent\""
        ))
        .unwrap();
        let id = |op: &str, flag| {
            let t = c.resolve(op, false, flag).unwrap();
            (t.identity, t.source)
        };
        let direct = format!("{A}@edge.example.org:1");
        assert_eq!(id("ops", Some("cli")), ("cli".into(), Source::Flag));
        assert_eq!(
            id("ops", None),
            ("alias".into(), Source::Alias("ops".into()))
        );
        assert_eq!(
            id(&direct, None).0,
            "mapped",
            "a direct operand ignores a matching alias"
        );
        assert_eq!(id("plain", None).0, "agent");
        assert_eq!(
            id(&format!("ws://h/.well-known/wscage/{B}/ws"), None).0,
            "agent"
        );
        let other = "6d725cab-d0e2-4a53-81f7-2985417b6140@h.example";
        assert_eq!(id(other, None), ("default".into(), Source::Default));
        assert!(c.resolve("termnal", false, None).is_err());
        assert!(
            c.resolve("plain", true, None).is_err(),
            "wss URL with --no-tls"
        );
        assert!(c.resolve("ops", false, Some("a/b")).is_err());
    }

    #[test]
    fn rejects_bad_configuration() {
        for bad in [
            format!("[identity_by_uuid]\n\"{}\" = \"a\"", A.to_uppercase()),
            format!("[identity_by_uuid]\n\"{A}\" = \"a/b\""),
            format!("[identity_by_uuid]\n\"{A}\" = \"a\"\n\"{A}\" = \"b\""),
            format!("[gateways.\"a.b\"]\nauthority = \"h\"\nserver_uuid = \"{A}\""),
            format!("[gateways.a]\nserver_uuid = \"{A}\""),
            format!("[gateways.a]\nauthority = \"h\"\nurl = \"ws://h\"\nserver_uuid = \"{A}\""),
            "[gateways.a]\nauthority = \"h\"".into(),
            "unknown = 1".into(),
        ] {
            assert!(Config::parse(&bad).is_err(), "{bad}");
        }
        let system = |text| {
            let c = Config::parse(text).unwrap();
            let t = c.resolve(&format!("{A}@h.example"), false, None);
            t.unwrap().system_roots
        };
        assert!(!system("") && system("system_roots = true"));
        let tmp = Tmp::new();
        assert!(Config::load(&tmp.store(), None).is_ok());
        assert!(Config::load(&tmp.store(), Some(Path::new("/nonexistent/x"))).is_err());
    }
}
