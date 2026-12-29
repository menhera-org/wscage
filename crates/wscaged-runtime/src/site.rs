//! Assembles one candidate generation: configuration, keys, revocations and exports. The private
//! host key passes through here only inside a short-lived reader process.

use crate::config::{self, Config, Principal, Selector};
use crate::trusted::{self, Missing};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use wscage_protocol::secret::Secret;
use wscage_protocol::suite::{self, PRIVATE_KEY_LEN, PublicKey, SigningKey};
use wscage_protocol::{keytext, names, random};
use wscaged_linux::{Context as _, Res, ipc, process};

pub const STATE_DIR: &str = "/var/lib/wscaged";
pub const RUN_DIR: &str = "/run/wscaged";
const REVOKED: &str = "/var/lib/wscaged/revoked-client-keys";
const MAX_KEY_FILE: u64 = keytext::MAX_INPUT as u64;

/// Lock that the running manager and setup hold.
pub fn manager_lock() -> Res<Option<std::fs::File>> {
    trusted::lock(&Path::new(RUN_DIR).join("manager.lock"))
}

/// Serializes changes to key directories and revocations.
fn admin_lock() -> Res<std::fs::File> {
    for _ in 0..50 {
        if let Some(l) = trusted::lock(&Path::new(RUN_DIR).join("admin.lock"))? {
            return Ok(l);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    Err("another administration command is still running".into())
}

/// One read-only directory that cages see.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Export {
    pub source: PathBuf,
    pub destination: PathBuf,
}

/// A client key and its owner.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientKey {
    pub key: Vec<u8>,
    pub fingerprint: String,
    pub principal: String,
}

/// Everything that the manager needs to know. Contains no private value.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Site {
    pub generation: u64,
    pub config: Config,
    pub clients: Vec<ClientKey>,
    pub host_key: Vec<u8>,
    pub next_host_keys: Vec<Vec<u8>>,
    pub exports: Vec<Export>,
    /// Remarks for the operator, such as directories that activation would create.
    pub notes: Vec<String>,
}

impl Site {
    /// The principal that owns a key fingerprint.
    pub fn owner(&self, fingerprint: &str) -> Option<&Principal> {
        let c = self.clients.iter().find(|c| c.fingerprint == fingerprint)?;
        self.config.principal(&c.principal)
    }

    pub fn host_public(&self) -> Res<PublicKey> {
        PublicKey::from_bytes(&self.host_key).ctx("host key")
    }

    /// Settings that must be supplied before terminals can work.
    pub fn unfinished(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.config.profiles.iter().any(|p| p.terminal) {
            let n = &self.config.network;
            if n.ipv4_pool.is_none() && n.ipv6_pool.is_none() {
                out.push("network.ipv4_pool and network.ipv6_pool are unset");
            }
            if n.dns.is_empty() {
                out.push("network.dns is empty");
            }
            if self.exports.is_empty() {
                out.push("the export manifest has no entries");
            }
        }
        out
    }
}

/// Whether reading may create key directories.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    Check,
    Activate,
}

/// Loads a private key and proves that it can sign.
fn signing_key(raw: &[u8]) -> Res<(SigningKey, Secret<PRIVATE_KEY_LEN>)> {
    let raw = Secret::<PRIVATE_KEY_LEN>::copy_of(raw)
        .ok_or("the host key does not have exactly 64 bytes")?;
    let key = SigningKey::from_bytes(&raw);
    let probe = random::<32>();
    let sig = key.sign(&probe, b"wscage self-test");
    key.public()
        .verify(&probe, b"wscage self-test", &sig)
        .ctx("the host key failed its self-test")?;
    Ok((key, raw))
}

fn host_key(s: &Selector) -> Res<(SigningKey, Secret<PRIVATE_KEY_LEN>)> {
    let raw = match s {
        Selector::File(p) => trusted::read(p, PRIVATE_KEY_LEN as u64, true)?
            .ok_or_else(|| format!("server.host_key: {} does not exist", p.display()))?,
        Selector::Base64(b) => {
            keytext::decode_base64(b).map_err(|_| "server.host_key.base64: invalid key")?
        }
    };
    signing_key(&raw).map_err(|e| format!("server.host_key: {e}"))
}

fn staged_key(s: &Selector) -> Res<PublicKey> {
    match s {
        Selector::File(p) => {
            let raw = trusted::read(p, MAX_KEY_FILE, false)?
                .ok_or_else(|| format!("{} does not exist", p.display()))?;
            keytext::parse_file(&raw).map(|k| k.0)
        }
        Selector::Base64(b) => {
            PublicKey::from_bytes(&keytext::decode_base64(b)?).ctx("invalid key")
        }
    }
    .map_err(|e| format!("server.next_host_public_keys: {e}"))
}

fn revoked() -> Res<Vec<String>> {
    let text = trusted::read_text(Path::new(REVOKED), 1 << 24)?
        .ok_or_else(|| format!("{REVOKED} is missing; run setup, or restore it from a backup"))?;
    let valid =
        |l: &str| l.len() == 64 && l.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let lines: Vec<String> = text.lines().map(Into::into).collect();
    if !lines.iter().all(|l| valid(l)) || !(text.is_empty() || text.ends_with('\n')) {
        return Err(format!("{REVOKED} is corrupt"));
    }
    Ok(lines)
}

/// Accepts what `public_keys` and enrollment files may contain as text.
fn inline_key(s: &str) -> Res<PublicKey> {
    if s.starts_with(keytext::ALGORITHM) {
        return keytext::parse_text(s).map(|k| k.0);
    }
    PublicKey::from_bytes(&keytext::decode_base64(s)?).ctx("invalid key")
}

fn scan(dir: &Path, purpose: Purpose, notes: &mut Vec<String>) -> Res<Vec<PublicKey>> {
    let missing = if purpose == Purpose::Activate {
        Missing::Create
    } else {
        Missing::Fail
    };
    let Some(fd) = trusted::open_dir(dir, missing)? else {
        notes.push(format!("activation will create {}", dir.display()));
        return Ok(vec![]);
    };
    let mut out = Vec::new();
    for name in trusted::list(&fd)? {
        let b = name.as_bytes();
        if b.starts_with(b".") || !b.ends_with(b".wscage.pub") {
            continue;
        }
        let path = dir.join(&name);
        let f = trusted::open_in(&fd, &name, &path, false)?
            .ok_or_else(|| format!("{} vanished", path.display()))?;
        let raw = trusted::read_all(f, &path, MAX_KEY_FILE)?;
        out.push(
            keytext::parse_file(&raw)
                .map_err(|e| format!("{}: {e}", path.display()))?
                .0,
        );
    }
    Ok(out)
}

fn clients(
    c: &Config,
    gateway: &[&PublicKey],
    purpose: Purpose,
    notes: &mut Vec<String>,
) -> Res<Vec<ClientKey>> {
    let revoked = revoked()?;
    let mut owners: HashMap<Vec<u8>, String> = HashMap::new();
    let mut out = Vec::new();
    for p in &c.principals {
        let mut keys = Vec::new();
        for (i, k) in p.inline_keys.iter().enumerate() {
            keys.push(
                inline_key(k).map_err(|e| format!("principal.{}.public_keys[{i}]: {e}", p.name))?,
            );
        }
        if let Some(d) = &p.key_dir {
            keys.extend(scan(d, purpose, notes)?);
        }
        for k in keys {
            let fingerprint = k.fingerprint();
            if gateway.contains(&&k) {
                return Err(format!(
                    "principal.{}: the gateway's own key {fingerprint} cannot be a client",
                    p.name
                ));
            }
            match owners.get(k.as_bytes().as_slice()) {
                Some(o) if *o == p.name => continue,
                Some(o) => {
                    return Err(format!(
                        "key {fingerprint} belongs to both principal.{o} and principal.{}",
                        p.name
                    ));
                }
                None => {}
            }
            owners.insert(k.as_bytes().to_vec(), p.name.clone());
            if !revoked.contains(&fingerprint) {
                out.push(ClientKey {
                    key: k.as_bytes().to_vec(),
                    fingerprint,
                    principal: p.name.clone(),
                });
            }
        }
    }
    Ok(out)
}

/// Parses the export manifest. Checks names only; preflight inspects the directories.
pub fn parse_exports(text: &str) -> Res<Vec<Export>> {
    let table = config::parse(text)?;
    let mut out: Vec<Export> = Vec::new();
    for (key, value) in &table {
        names::check_key(key)?;
        let list = value
            .as_array()
            .filter(|_| key == "export")
            .ok_or("expected only [[export]] entries")?;
        for (i, e) in list.iter().enumerate() {
            let at = |m: &str| format!("export[{i}]: {m}");
            let t = e.as_table().ok_or_else(|| at("must be a table"))?;
            let mut paths = [PathBuf::new(), PathBuf::new()];
            for (k, v) in t {
                names::check_key(k)?;
                let slot = match k.as_str() {
                    "source" => 0,
                    "destination" => 1,
                    _ => return Err(at("unknown setting")),
                };
                paths[slot] = v
                    .as_str()
                    .ok_or_else(|| at("paths must be strings"))?
                    .into();
            }
            let [source, destination] = paths;
            for p in [&source, &destination] {
                // Comparing the text as well catches `.` and duplicate slashes.
                let plain: PathBuf = p
                    .components()
                    .filter(|c| !matches!(c, Component::ParentDir))
                    .collect();
                if !p.is_absolute() || plain.as_os_str() != p.as_os_str() || plain == Path::new("/")
                {
                    return Err(at("source and destination must be plain absolute paths"));
                }
            }
            let below = |p: &Path, roots: &[&str]| roots.iter().any(|r| p.starts_with(r));
            const PUBLIC_ETC: &[&str] = &["/etc/ssl/certs", "/etc/alternatives"];
            let tools = below(&destination, &["/usr", "/opt"])
                && destination != Path::new("/usr")
                && !below(&destination, &["/usr/local"]);
            if !tools && !below(&destination, PUBLIC_ETC) {
                return Err(at(
                    "the destination must be below /usr, /opt, /etc/ssl/certs or /etc/alternatives",
                ));
            }
            let private = [
                "/etc", "/proc", "/sys", "/dev", "/run", "/root", "/home", "/boot", STATE_DIR,
            ];
            if below(&source, &private) && !below(&source, PUBLIC_ETC)
                || private.iter().any(|p| Path::new(p).starts_with(&source))
            {
                return Err(at("the source would expose private host data"));
            }
            let overlaps = |o: &Export| {
                o.destination.starts_with(&destination) || destination.starts_with(&o.destination)
            };
            if out.iter().any(overlaps) {
                return Err(at("the destination overlaps another export"));
            }
            out.push(Export {
                source,
                destination,
            });
        }
    }
    Ok(out)
}

/// Loads everything. The descriptors are the one-use channel with the private host key, followed
/// by the certificate chain and private key of each active TLS ingress in order.
///
/// Call this only through [`read`].
fn assemble(base: &Path, staged: Option<&str>, purpose: Purpose) -> Res<(Site, Vec<OwnedFd>)> {
    let loaded = config::load(base, staged)?;
    let c = loaded.config;
    let (key, secret) = host_key(&loaded.host_key)?;
    let mut next = loaded
        .next_host_keys
        .iter()
        .map(staged_key)
        .collect::<Res<Vec<_>>>()?;
    next.sort_by_key(PublicKey::fingerprint);
    if next.contains(key.public()) || next.windows(2).any(|w| w[0] == w[1]) {
        return Err(
            "server.next_host_public_keys: keys must be distinct and differ from the active key"
                .into(),
        );
    }
    let mut notes = Vec::new();
    let gateway: Vec<&PublicKey> = next.iter().chain([key.public()]).collect();
    let clients = clients(&c, &gateway, purpose, &mut notes)?;
    let manifest = &c.runtime.export_manifest;
    let exports = match trusted::read_text(manifest, 1 << 20)? {
        Some(t) => parse_exports(&t).map_err(|e| format!("{}: {e}", manifest.display()))?,
        None => vec![],
    };
    let (ours, theirs) = ipc::pair().ctx("key channel")?;
    ipc::send_raw(&ours, &secret[..], &[], true).ctx("key channel")?;
    let mut fds = vec![theirs];
    for i in c.active_ingress() {
        if let Some(t) = &i.tls {
            for (p, secret) in [(&t.chain, false), (&t.key, true)] {
                let f = trusted::open(p, secret)?
                    .ok_or_else(|| format!("ingress.{}: {} does not exist", i.name, p.display()))?;
                fds.push(f.into());
            }
        }
    }
    let next_host_keys = next.iter().map(|k| k.as_bytes().to_vec()).collect();
    let host_key = key.public().as_bytes().to_vec();
    Ok((
        Site {
            generation: 0,
            config: c,
            clients,
            host_key,
            next_host_keys,
            exports,
            notes,
        },
        fds,
    ))
}

/// Loads a candidate in a short-lived process, so that no private value reaches this one.
pub fn read(base: &Path, purpose: Purpose) -> Res<(Site, Vec<OwnedFd>)> {
    process::isolated(|| assemble(base, None, purpose))
}

/// Checks settings without touching any key. `staged` replaces the content of the base file. Also
/// returns the host key file, if the key does not stand in the configuration itself.
pub fn preview(base: &Path, staged: Option<&str>) -> Res<(Config, Option<PathBuf>)> {
    let load = || {
        let l = config::load(base, staged)?;
        let file = if let Selector::File(p) = l.host_key {
            Some(p)
        } else {
            None
        };
        Ok(((l.config, file), vec![]))
    };
    process::isolated(load).map(|r| r.0)
}

/// Validates a base file that is not on disk yet.
pub fn read_staged(base: &Path, text: &str) -> Res<Site> {
    process::isolated(|| assemble(base, Some(text), Purpose::Activate)).map(|r| r.0)
}

/// Creates the revocation file once.
pub fn initialize_revocations() -> Res<()> {
    trusted::write(Path::new(REVOKED), b"", 0o600, false).map(|_| ())
}

/// Creates a host key file if `path` is free.
pub fn generate_host_key(path: &Path) -> Res<()> {
    let path = path.to_path_buf();
    let done = process::isolated(|| {
        let (_, raw) = SigningKey::generate();
        signing_key(&raw[..])?;
        Ok((trusted::write(&path, &raw[..], 0o600, false)?, vec![]))
    })?;
    if done.0 {
        Ok(())
    } else {
        Err(format!("{} already exists", path.display()))
    }
}

/// Result of an enrollment.
#[derive(Debug, PartialEq, Eq)]
pub enum Enrolled {
    Added(PathBuf),
    AlreadyPresent,
}

/// Enrolls a client key in the key directory of an existing principal.
pub fn authorize(base: &Path, principal: &str, key: &PublicKey, comment: &str) -> Res<Enrolled> {
    let _lock = admin_lock()?;
    let (site, _) = read(base, Purpose::Activate)?;
    let p = site
        .config
        .principal(principal)
        .ok_or_else(|| format!("there is no [principal.{principal}]"))?;
    let fingerprint = key.fingerprint();
    if revoked()?.contains(&fingerprint) {
        return Err(format!("key {fingerprint} is revoked"));
    }
    if site.host_key == key.as_bytes() || site.next_host_keys.iter().any(|k| k == key.as_bytes()) {
        return Err("this is a public key of the gateway, not of a client".into());
    }
    if let Some(c) = site.clients.iter().find(|c| c.key == key.as_bytes()) {
        return match c.principal == principal {
            true => Ok(Enrolled::AlreadyPresent),
            false => Err(format!(
                "this key already belongs to principal.{}",
                c.principal
            )),
        };
    }
    let Some(dir) = &p.key_dir else {
        return Err(format!(
            "principal.{principal} has key_dir = false; add the key to its public_keys instead"
        ));
    };
    let path = dir.join(format!("{fingerprint}.wscage.pub"));
    let line = keytext::format_line(key, comment);
    let line = format!("{}\n", line.trim_end_matches('\n'));
    match trusted::write(&path, line.as_bytes(), 0o600, false)? {
        true => Ok(Enrolled::Added(path)),
        false => Err(format!(
            "{} exists but holds a different key",
            path.display()
        )),
    }
}

/// Records a revocation durably. Repeating it is not an error.
pub fn revoke(fingerprint: &str) -> Res<()> {
    if fingerprint.len() != 64
        || !fingerprint
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err("a fingerprint has 64 lowercase hexadecimal digits".into());
    }
    let _lock = admin_lock()?;
    let mut list = revoked()?;
    if !list.iter().any(|l| l == fingerprint) {
        list.push(fingerprint.into());
        let text: String = list.iter().map(|l| format!("{l}\n")).collect();
        trusted::write(Path::new(REVOKED), text.as_bytes(), 0o600, true)?;
    }
    Ok(())
}

/// Takes the private key out of its one-use channel. For the authenticator only.
pub fn receive_host_key(channel: &OwnedFd) -> Res<SigningKey> {
    let mut raw = Secret::<PRIVATE_KEY_LEN>::zero();
    let (n, _) = ipc::recv_raw(channel.as_fd(), &mut raw[..], false).ctx("receive host key")?;
    if n != PRIVATE_KEY_LEN {
        return Err("the host key channel is empty".into());
    }
    Ok(SigningKey::from_bytes(&raw))
}

/// The local hostname, for labels only.
pub fn hostname() -> String {
    let u = rustix::system::uname();
    let name = OsStr::from_bytes(u.nodename().to_bytes())
        .to_string_lossy()
        .into_owned();
    if name.is_empty() || name == "(none)" || name.contains(char::is_whitespace) {
        "localhost".into()
    } else {
        name
    }
}

/// Lowercase hexadecimal digits of random bytes, for identifiers.
pub fn new_id() -> String {
    suite::hex(&random::<16>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trusted::tests::scratch;

    #[test]
    fn export_manifest_rules() {
        let one = |s: &str, d: &str| {
            parse_exports(&format!(
                "[[export]]\nsource = {s:?}\ndestination = {d:?}\n"
            ))
        };
        assert_eq!(one("/usr/bin", "/usr/bin").unwrap().len(), 1);
        assert!(one("/srv/tools", "/opt/tools").is_ok());
        assert!(one("/etc/ssl/certs", "/etc/ssl/certs").is_ok());
        for (s, d) in [
            ("/", "/usr/bin"),
            ("/etc", "/usr/share/etc"),
            ("/var", "/usr/share/var"),
            ("/var/lib/wscaged", "/usr/share/x"),
            ("/home/a", "/usr/share/a"),
            ("/usr/bin", "/usr"),
            ("/usr/bin", "/usr/local/bin"),
            ("/usr/bin", "/etc"),
            ("/usr/../etc", "/usr/bin"),
            ("/usr/bin/", "/usr/bin"),
            ("usr/bin", "/usr/bin"),
        ] {
            assert!(one(s, d).is_err(), "{s} {d}");
        }
        let two = "[[export]]\nsource='/usr/lib'\ndestination='/usr/lib'\n[[export]]\nsource='/usr/lib/x'\ndestination='/usr/lib/x'";
        assert!(parse_exports(two).unwrap_err().contains("overlaps"));
        assert!(
            parse_exports("[[export]]\nsource='/usr/lib'\ndestination='/usr/lib'\nrw=true")
                .is_err()
        );
        assert!(parse_exports("x = 1").is_err());
        assert!(parse_exports("").unwrap().is_empty());
    }

    #[test]
    fn scans_only_visible_public_files() {
        let d = scratch("scan");
        let key = SigningKey::generate().0.public().clone();
        let put = |n: &str, data: &[u8]| trusted::write(&d.join(n), data, 0o600, true).unwrap();
        put("raw.wscage.pub", key.as_bytes());
        put(
            "line.wscage.pub",
            format!("{}\n", keytext::format_line(&key, "a@b").trim_end()).as_bytes(),
        );
        for n in [
            ".x.wscage.pub",
            "a.wscage.priv",
            "a.pub",
            "a.wscage.PUB",
            "a.wscage.pub.bak",
            "README",
        ] {
            put(n, b"garbage");
        }
        let mut notes = vec![];
        assert_eq!(
            scan(&d, Purpose::Check, &mut notes).unwrap(),
            [key.clone(), key.clone()]
        );
        let missing = d.join("none");
        assert!(
            scan(&missing, Purpose::Check, &mut notes)
                .unwrap()
                .is_empty()
        );
        assert!(notes[0].contains("will create") && !missing.exists());
        scan(&missing, Purpose::Activate, &mut notes).unwrap();
        assert!(missing.is_dir());
        put("bad.wscage.pub", b"garbage");
        assert!(
            scan(&d, Purpose::Check, &mut notes)
                .unwrap_err()
                .contains("bad.wscage.pub")
        );
        std::fs::remove_file(d.join("bad.wscage.pub")).unwrap();
        std::os::unix::fs::symlink(d.join("raw.wscage.pub"), d.join("l.wscage.pub")).unwrap();
        assert!(
            scan(&d, Purpose::Check, &mut notes)
                .unwrap_err()
                .contains("symbolic link")
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
