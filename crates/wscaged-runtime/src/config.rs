//! The layered TOML configuration: one base file, ordered drop-ins, one validated result.

use crate::trusted::{self, Missing};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use toml::{Table, Value};
use wscage_protocol::names;
use wscaged_linux::Res;
use wscaged_linux::nft::{Acl, Prefix};
use wscaged_linux::sock::Local;
use zeroize::{Zeroize as _, Zeroizing};

pub const DEFAULT_PATH: &str = "/etc/wscaged.toml";
pub const KEY_ROOT: &str = "/etc/wscaged/keys";
const MAX_FILE: u64 = 1 << 20;

type Uuid = [u8; 16];

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Int,
    Bool,
    TextList,
    /// An absolute path or `false`.
    PathOrFalse,
    Selector,
    SelectorList,
}

/// Every known field. `*` stands for the name of a map entry.
const SCHEMA: &[(&str, Kind)] = &[
    ("server.host_key", Kind::Selector),
    ("server.next_host_public_keys", Kind::SelectorList),
    ("server.gateway_user", Kind::Text),
    ("server.max_connections", Kind::Int),
    ("server.max_sessions", Kind::Int),
    ("server.login_reporting", Kind::Bool),
    ("ingress.*.netns", Kind::Text),
    ("ingress.*.bind_interface", Kind::Text),
    ("ingress.*.bind_address", Kind::Text),
    ("ingress.*.port", Kind::Int),
    ("ingress.*.ipv6_only", Kind::Bool),
    ("ingress.*.tls", Kind::Bool),
    ("ingress.*.tls_cert_chain", Kind::Text),
    ("ingress.*.tls_private_key", Kind::Text),
    ("egress.*.netns", Kind::Text),
    ("egress.*.bind_interface", Kind::Text),
    ("egress.*.bind_address", Kind::Text),
    ("egress.*.ipv6_only", Kind::Bool),
    ("runtime.cgroup_root", Kind::Text),
    ("runtime.uid_start", Kind::Int),
    ("runtime.gid_start", Kind::Int),
    ("runtime.slots", Kind::Int),
    ("runtime.shell", Kind::Text),
    ("runtime.export_manifest", Kind::Text),
    ("network.ipv4_pool", Kind::Text),
    ("network.ipv6_pool", Kind::Text),
    ("network.dns", Kind::TextList),
    ("principal.*.profiles", Kind::TextList),
    ("principal.*.public_keys", Kind::TextList),
    ("principal.*.key_dir", Kind::PathOrFalse),
    ("principal.*.max_sessions", Kind::Int),
    ("profile.*.uuid", Kind::Text),
    ("profile.*.ingress.endpoint", Kind::Text),
    ("profile.*.egress.endpoint", Kind::Text),
    ("profile.*.egress.allow", Kind::TextList),
    ("profile.*.egress.deny", Kind::TextList),
    ("profile.*.egress.deny_host", Kind::Bool),
    ("profile.*.terminal", Kind::Bool),
    ("profile.*.max_sessions", Kind::Int),
    ("profile.*.max_channels_per_connection", Kind::Int),
];

const SERVER_SOCKET_FIELDS: &[&str] = &[
    "listen",
    "bind",
    "bind_address",
    "bind_interface",
    "netns",
    "port",
    "ipv6_only",
    "tls",
    "tls_cert_chain",
    "tls_private_key",
];

/// Explains fields of earlier drafts.
fn legacy(pattern: &str, value: &Value) -> Option<&'static str> {
    if let Some(f) = pattern.strip_prefix("server.")
        && SERVER_SOCKET_FIELDS.contains(&f)
    {
        return Some("move listener and TLS settings to [ingress.default]");
    }
    let array = matches!(value, Value::Array(_));
    Some(match pattern {
        "listen" | "listener" => "move this to [ingress.default]",
        "outbound" => "move this to [egress.default]",
        "server.server_uuid" | "server.uuid" => "move this to profile.<name>.uuid",
        "profile" | "principal" if array => "use one table per entry, such as [profile.default]",
        "profile.*.name" | "principal.*.name" => "the table key is the name; remove this field",
        "principal.*.profile" => "use the array profiles = [\"...\"]",
        // A scalar where a named entry belongs, from the former singleton tables.
        "ingress.*" if !value.is_table() => {
            "move this into a named table, such as [ingress.default]"
        }
        "egress.*" if !value.is_table() => "move this into a named table, such as [egress.default]",
        _ => return None,
    })
}

fn is_selector(v: &Value) -> bool {
    matches!(v, Value::Table(t) if t.len() == 1
        && t.iter().all(|(k, v)| (k == "file" || k == "base64") && v.as_str().is_some_and(|s| !s.is_empty())))
}

/// Checks the keys, field names and types of one document, before any merging.
fn check_table(table: &Table, pattern: &str, shown: &str) -> Res<()> {
    for (key, value) in table {
        let at = if shown.is_empty() {
            key.clone()
        } else {
            format!("{shown}.{key}")
        };
        names::check_key(key).map_err(|e| format!("invalid key in [{shown}]: {e}"))?;
        let named = matches!(pattern, "ingress" | "egress" | "profile" | "principal");
        let pattern = match (pattern, named) {
            ("", _) => key.clone(),
            (p, true) => format!("{p}.*"),
            (p, false) => format!("{p}.{key}"),
        };
        if let Some(hint) = legacy(&pattern, value) {
            return Err(format!(
                "{at}: this setting is from an earlier version: {hint}"
            ));
        }
        if let Some((_, kind)) = SCHEMA.iter().find(|(p, _)| *p == pattern) {
            let texts = |v: &Value| v.as_array().is_some_and(|a| a.iter().all(Value::is_str));
            let (ok, want) = match kind {
                Kind::Text => (value.is_str(), "a string"),
                Kind::Int => (value.is_integer(), "an integer"),
                Kind::Bool => (value.is_bool(), "true or false"),
                Kind::TextList => (texts(value), "an array of strings"),
                Kind::PathOrFalse => (
                    value.is_str() || value.as_bool() == Some(false),
                    "an absolute path or false",
                ),
                Kind::Selector => (
                    is_selector(value),
                    "a table with exactly one of file or base64",
                ),
                Kind::SelectorList => (
                    value.as_array().is_some_and(|a| a.iter().all(is_selector)),
                    "an array of tables with exactly one of file or base64 each",
                ),
            };
            if !ok {
                return Err(format!("{at}: must be {want}"));
            }
        } else if SCHEMA.iter().any(|(p, _)| {
            p.strip_prefix(pattern.as_str())
                .is_some_and(|r| r.starts_with('.'))
        }) {
            let t = value
                .as_table()
                .ok_or_else(|| format!("{at}: must be a table"))?;
            check_table(t, &pattern, &at)?;
        } else {
            return Err(format!("{at}: unknown setting"));
        }
    }
    Ok(())
}

/// Parses one TOML document without quoting its content in errors.
pub fn parse(text: &str) -> Res<Table> {
    text.parse::<Table>().map_err(|e| {
        let line = e.span().map_or(0, |s| {
            text[..s.start.min(text.len())].matches('\n').count() + 1
        });
        format!("line {line}: {}", e.message())
    })
}

/// Wipes a replaced value, which can be an inline host key.
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Table(t) => t.iter_mut().for_each(|(_, v)| wipe(v)),
        _ => {}
    }
}

fn merge(into: &mut Table, from: Table, at: &str) {
    for (k, v) in from {
        let path = if at.is_empty() {
            k.clone()
        } else {
            format!("{at}.{k}")
        };
        match (into.get_mut(&k), v) {
            (Some(Value::Table(old)), Value::Table(new)) if path != "server.host_key" => {
                merge(old, new, &path)
            }
            (_, v) => {
                into.insert(k, v).as_mut().map(wipe);
            }
        }
    }
}

fn holds_secret(t: &Table) -> bool {
    let key = t.get("server").and_then(|s| s.get("host_key"));
    key.is_some_and(|k| k.get("base64").is_some())
}

#[derive(Deserialize, Clone, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Selector {
    File(PathBuf),
    Base64(Zeroizing<String>),
}

#[derive(Deserialize)]
#[serde(default)]
struct RawServer {
    host_key: Option<Selector>,
    next_host_public_keys: Vec<Selector>,
    gateway_user: String,
    max_connections: u32,
    max_sessions: u32,
    login_reporting: bool,
}

impl Default for RawServer {
    fn default() -> Self {
        RawServer {
            host_key: None,
            next_host_public_keys: vec![],
            gateway_user: "wscaged".into(),
            max_connections: 64,
            max_sessions: 64,
            login_reporting: false,
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawEndpoint {
    netns: Option<String>,
    bind_interface: Option<String>,
    bind_address: Option<String>,
    ipv6_only: bool,
    port: Option<u16>,
    tls: bool,
    tls_cert_chain: Option<PathBuf>,
    tls_private_key: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(default)]
struct RawRuntime {
    cgroup_root: PathBuf,
    uid_start: u32,
    gid_start: u32,
    slots: u32,
    shell: PathBuf,
    export_manifest: PathBuf,
}

impl Default for RawRuntime {
    fn default() -> Self {
        RawRuntime {
            cgroup_root: "/sys/fs/cgroup/wscaged".into(),
            uid_start: 100_000,
            gid_start: 100_000,
            slots: 64,
            shell: "/bin/bash".into(),
            export_manifest: "/etc/wscaged/exports.toml".into(),
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct RawNetwork {
    ipv4_pool: Option<String>,
    ipv6_pool: Option<String>,
    dns: Vec<IpAddr>,
}

#[derive(Deserialize, Clone)]
#[serde(untagged)]
enum KeyDir {
    Path(PathBuf),
    Off(#[allow(dead_code)] bool),
}

#[derive(Deserialize)]
struct RawPrincipal {
    profiles: Option<Vec<String>>,
    #[serde(default)]
    public_keys: Vec<String>,
    key_dir: Option<KeyDir>,
    max_sessions: Option<u32>,
}

#[derive(Deserialize)]
struct RawIngressRef {
    endpoint: Option<String>,
}

#[derive(Deserialize)]
struct RawEgressRef {
    endpoint: Option<String>,
    #[serde(default)]
    allow: Vec<String>,
    #[serde(default)]
    deny: Vec<String>,
    #[serde(default)]
    deny_host: bool,
}

#[derive(Deserialize)]
struct RawProfile {
    uuid: Option<String>,
    ingress: Option<RawIngressRef>,
    egress: Option<RawEgressRef>,
    #[serde(default = "yes")]
    terminal: bool,
    max_sessions: Option<u32>,
    max_channels_per_connection: Option<u16>,
}

fn yes() -> bool {
    true
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Raw {
    server: RawServer,
    ingress: HashMap<String, RawEndpoint>,
    egress: HashMap<String, RawEndpoint>,
    profile: HashMap<String, RawProfile>,
    principal: HashMap<String, RawPrincipal>,
    runtime: RawRuntime,
    network: RawNetwork,
}

/// Paths of a certificate chain and its private key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tls {
    pub chain: PathBuf,
    pub key: PathBuf,
}

/// One ingress or egress with its defaults resolved.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Endpoint {
    pub name: String,
    pub netns: Option<String>,
    pub local: Local,
    /// Zero for an egress.
    pub port: u16,
    pub tls: Option<Tls>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub name: String,
    pub uuid: Uuid,
    /// Keys of the referenced endpoints.
    pub ingress: String,
    pub egress: String,
    pub acl: Acl,
    pub terminal: bool,
    pub max_sessions: Option<u32>,
    pub max_channels: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Principal {
    pub name: String,
    /// Granted profile names.
    pub profiles: HashSet<String>,
    pub inline_keys: Vec<String>,
    pub key_dir: Option<PathBuf>,
    pub max_sessions: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Runtime {
    pub cgroup_root: PathBuf,
    pub uid_start: u32,
    pub gid_start: u32,
    pub slots: u32,
    pub shell: PathBuf,
    pub export_manifest: PathBuf,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Network {
    pub ipv4_pool: Option<Prefix>,
    pub ipv6_pool: Option<Prefix>,
    /// Whether `ipv4_pool` is [`PRIVATE_POOL`], which needs address translation.
    pub nat: bool,
    /// Empty: the resolvers of the host.
    pub dns: Vec<IpAddr>,
}

/// Terminal addresses of a site that configures no pool. Has room for the most slots possible.
// DECISION(2026-12-30): without pools, use a private IPv4 pool with NAT. Why: a new installation
//   works without a routed prefix. Rejected: sharing the host's network (exposes its loopback
//   services and bypasses the per-cage policy); NAT for configured pools (they may be routed).
const PRIVATE_POOL: Prefix = Prefix {
    address: IpAddr::V4(std::net::Ipv4Addr::new(10, 213, 0, 0)),
    len: 19,
};

/// The effective configuration without any private value. Entries are sorted by name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Config {
    pub gateway_user: String,
    pub max_connections: u32,
    pub max_sessions: u32,
    pub login_reporting: bool,
    pub ingress: Vec<Endpoint>,
    pub egress: Vec<Endpoint>,
    pub profiles: Vec<Profile>,
    pub principals: Vec<Principal>,
    pub runtime: Runtime,
    pub network: Network,
}

/// A loaded configuration together with its key selectors. Exists only in a reader process.
pub struct Loaded {
    pub config: Config,
    pub host_key: Selector,
    pub next_host_keys: Vec<Selector>,
}

/// The drop-in directory that belongs to a base file.
pub fn drop_in_dir(base: &Path) -> PathBuf {
    let mut d = base.as_os_str().to_os_string();
    d.push(".d");
    d.into()
}

/// The base file followed by its drop-ins, in order of precedence.
fn sources(base: &Path) -> Res<Vec<PathBuf>> {
    use std::os::unix::ffi::OsStrExt as _;
    let mut out = vec![base.to_path_buf()];
    let dir = drop_in_dir(base);
    if let Some(d) = trusted::open_dir(&dir, Missing::Fail)? {
        let matching = |n: &std::ffi::OsString| {
            n.as_bytes().ends_with(b".toml") && !n.as_bytes().starts_with(b".")
        };
        out.extend(
            trusted::list(d)?
                .into_iter()
                .filter(matching)
                .map(|n| dir.join(n)),
        );
    }
    Ok(out)
}

/// Reads and merges all layers. `staged` replaces the content of a base file that setup has not
/// written yet.
pub fn load(base: &Path, staged: Option<&str>) -> Res<Loaded> {
    let mut merged = Table::new();
    for path in sources(base)? {
        let in_file = |e: String| format!("{}: {e}", path.display());
        let (text, mode) = match staged {
            Some(t) if path == base => (Zeroizing::new(t.to_string()), 0o600),
            _ => {
                let f = trusted::open(&path, false)?
                    .ok_or_else(|| format!("{} does not exist", path.display()))?;
                let mode = f
                    .metadata()
                    .map_err(|e| in_file(e.to_string()))?
                    .permissions()
                    .mode();
                let raw = trusted::read_all(f, &path, MAX_FILE)?;
                let text = std::str::from_utf8(&raw)
                    .map_err(|_| in_file("not UTF-8 text".into()))?
                    .to_string();
                (Zeroizing::new(text), mode)
            }
        };
        let table = parse(&text).map_err(in_file)?;
        if mode & 0o077 != 0 && holds_secret(&table) {
            let e = "holds a private key and must have mode 0600";
            return Err(in_file(e.into()));
        }
        check_table(&table, "", "").map_err(in_file)?;
        merge(&mut merged, table, "");
    }
    // The types were checked above. What remains are integer ranges and IP addresses.
    let raw: Raw = Value::Table(merged)
        .try_into()
        .map_err(|e: toml::de::Error| format!("invalid value: {}", e.message()))?;
    raw.resolve()
}

impl RawEndpoint {
    fn resolve(self, name: &str, ingress: bool) -> Res<Endpoint> {
        let table = if ingress { "ingress" } else { "egress" };
        let bad = |field: &str, why: &str| Err(format!("{table}.{name}.{field}: {why}"));
        if let Some(n) = &self.netns
            && (n.is_empty() || n.starts_with('.') || n.contains(['/', '\0']) || n.len() > 255)
        {
            return bad("netns", "must be a single iproute2 namespace name");
        }
        if let Some(i) = &self.bind_interface
            && (i.is_empty()
                || i.len() > 15
                || i.contains(|c: char| {
                    c == '/' || c == ':' || c.is_whitespace() || c.is_control()
                }))
        {
            return bad("bind_interface", "must be an interface name");
        }
        let default = match (ingress, &self.bind_interface) {
            (true, None) => Ipv4Addr::LOCALHOST.into(),
            _ => Ipv6Addr::UNSPECIFIED.into(),
        };
        let address = match &self.bind_address {
            None => default,
            Some(a) => match a.parse::<IpAddr>() {
                Ok(a) => a,
                Err(_) => {
                    return bad(
                        "bind_address",
                        "must be a numeric IP address without brackets or port",
                    );
                }
            },
        };
        if address.is_multicast() || address.to_canonical() != address {
            return bad(
                "bind_address",
                "must be a native unicast or unspecified address",
            );
        }
        if matches!(address, IpAddr::V6(a) if a.is_unicast_link_local())
            && self.bind_interface.is_none()
        {
            return bad("bind_address", "a link-local address needs bind_interface");
        }
        if self.ipv6_only && address != IpAddr::V6(Ipv6Addr::UNSPECIFIED) {
            return bad("ipv6_only", "applies only to the address ::");
        }
        let port = if ingress {
            self.port.unwrap_or(10987)
        } else {
            0
        };
        if ingress && port == 0 {
            return bad("port", "must be from 1 to 65535");
        }
        let tls = match (self.tls, self.tls_cert_chain, self.tls_private_key) {
            (false, ..) => None,
            (true, Some(chain), Some(key)) if chain.is_absolute() && key.is_absolute() => {
                Some(Tls { chain, key })
            }
            _ => {
                return bad(
                    "tls",
                    "needs absolute paths in tls_cert_chain and tls_private_key",
                );
            }
        };
        let local = Local {
            address,
            device: self.bind_interface,
            v6_only: self.ipv6_only,
        };
        Ok(Endpoint {
            name: name.into(),
            netns: self.netns,
            local,
            port,
            tls,
        })
    }
}

fn sorted<T>(map: HashMap<String, T>) -> Vec<(String, T)> {
    let mut v: Vec<_> = map.into_iter().collect();
    v.sort_by(|a, b| a.0.cmp(&b.0));
    v
}

fn prefixes(at: &str, list: &[String]) -> Res<Vec<Prefix>> {
    list.iter()
        .map(|p| p.parse().map_err(|e| format!("{at}: {e}")))
        .collect()
}

fn positive<T: PartialEq + Default>(at: String, n: Option<T>) -> Res<Option<T>> {
    if n == Some(T::default()) {
        Err(format!("{at}: must be positive"))
    } else {
        Ok(n)
    }
}

impl Raw {
    fn resolve(self) -> Res<Loaded> {
        let endpoints = |map, ingress| -> Res<Vec<Endpoint>> {
            sorted::<RawEndpoint>(map)
                .into_iter()
                .map(|(n, e)| e.resolve(&n, ingress))
                .collect()
        };
        let ingress = endpoints(self.ingress, true)?;
        let egress = endpoints(self.egress, false)?;
        let mut profiles: Vec<Profile> = Vec::new();
        for (name, p) in sorted(self.profile) {
            let at = |f: &str| format!("profile.{name}.{f}");
            let missing = |f: &str| format!("profile.{name}.{f}: required");
            let uuid = p.uuid.ok_or_else(|| missing("uuid"))?;
            let uuid = names::parse_uuid(&uuid)
                .ok_or_else(|| format!("{}: must be a lowercase UUIDv4", at("uuid")))?;
            if let Some(other) = profiles.iter().find(|o| o.uuid == uuid) {
                return Err(format!(
                    "{}: also used by profile.{}",
                    at("uuid"),
                    other.name
                ));
            }
            let reference = |list: &[Endpoint], e: Option<String>, map: &str| -> Res<String> {
                let field = format!("{map}.endpoint");
                let e = e.ok_or_else(|| missing(&field))?;
                match list.iter().any(|x| x.name == e) {
                    true => Ok(e),
                    false => Err(format!("{}: there is no [{map}.{e}]", at(&field))),
                }
            };
            let out = p.egress.ok_or_else(|| missing("egress.endpoint"))?;
            let max_channels = positive(
                at("max_channels_per_connection"),
                p.max_channels_per_connection,
            )?
            .unwrap_or(1);
            profiles.push(Profile {
                ingress: reference(&ingress, p.ingress.and_then(|i| i.endpoint), "ingress")?,
                egress: reference(&egress, out.endpoint, "egress")?,
                acl: Acl {
                    allow: prefixes(&at("egress.allow"), &out.allow)?,
                    deny: prefixes(&at("egress.deny"), &out.deny)?,
                    deny_host: out.deny_host,
                },
                uuid,
                terminal: p.terminal,
                max_sessions: positive(at("max_sessions"), p.max_sessions)?,
                max_channels,
                name,
            });
        }
        if profiles.is_empty() {
            return Err("at least one [profile.<name>] is required".into());
        }
        let mut principals = Vec::new();
        for (name, p) in sorted(self.principal) {
            let at = |f: &str| format!("principal.{name}.{f}");
            let list = p
                .profiles
                .ok_or_else(|| format!("{}: required", at("profiles")))?;
            let mut granted = HashSet::new();
            for g in list {
                if !profiles.iter().any(|p| p.name == g) {
                    return Err(format!("{}: there is no [profile.{g}]", at("profiles")));
                }
                if !granted.insert(g) {
                    return Err(format!("{}: duplicate entry", at("profiles")));
                }
            }
            let key_dir = match p.key_dir {
                None => Some(Path::new(KEY_ROOT).join(&name)),
                Some(KeyDir::Off(_)) => None,
                Some(KeyDir::Path(d)) if d.is_absolute() => Some(d),
                Some(KeyDir::Path(_)) => {
                    return Err(format!(
                        "{}: must be an absolute path or false",
                        at("key_dir")
                    ));
                }
            };
            principals.push(Principal {
                profiles: granted,
                inline_keys: p.public_keys,
                key_dir,
                max_sessions: positive(at("max_sessions"), p.max_sessions)?,
                name,
            });
        }
        let r = self.runtime;
        for (field, path) in [
            ("cgroup_root", &r.cgroup_root),
            ("shell", &r.shell),
            ("export_manifest", &r.export_manifest),
        ] {
            let plain = path
                .components()
                .skip(1)
                .all(|c| matches!(c, std::path::Component::Normal(_)));
            if !path.is_absolute() || !plain {
                return Err(format!("runtime.{field}: must be a plain absolute path"));
            }
        }
        if !r.cgroup_root.starts_with("/sys/fs/cgroup")
            || r.cgroup_root == Path::new("/sys/fs/cgroup")
        {
            return Err("runtime.cgroup_root: must be below /sys/fs/cgroup".into());
        }
        if !(1..=4096).contains(&r.slots) {
            return Err("runtime.slots: must be from 1 to 4096".into());
        }
        for (field, start) in [("uid_start", r.uid_start), ("gid_start", r.gid_start)] {
            // 65534 and the values around it are reserved in many systems.
            if start < 65_536 || start.checked_add(2 * r.slots).is_none_or(|e| e == u32::MAX) {
                return Err(format!(
                    "runtime.{field}: the range must start at 65536 or higher and fit in 32 bits"
                ));
            }
        }
        let s = self.server;
        if s.max_connections == 0 || s.max_sessions == 0 || s.max_sessions > r.slots {
            return Err("server: max_connections and max_sessions must be positive, and max_sessions at most runtime.slots".into());
        }
        let n = self.network;
        let pool = |field: &str, p: Option<String>, v4: bool| -> Res<Option<Prefix>> {
            let Some(p) = p else { return Ok(None) };
            let p: Prefix = p.parse().map_err(|e| format!("network.{field}: {e}"))?;
            if p.address.is_ipv4() != v4 {
                return Err(format!("network.{field}: wrong address family"));
            }
            let bits = if v4 { 32 } else { 128 } - u32::from(p.len);
            // The network, gateway and broadcast addresses are reserved.
            if bits < 32 && (1u64 << bits) < u64::from(r.slots) + 3 {
                return Err(format!(
                    "network.{field}: too small for {} slots and 3 reserved addresses",
                    r.slots
                ));
            }
            Ok(Some(p))
        };
        let nat = n.ipv4_pool.is_none() && n.ipv6_pool.is_none();
        let ipv4_pool = pool("ipv4_pool", n.ipv4_pool, true)?;
        let network = Network {
            ipv4_pool: if nat { Some(PRIVATE_POOL) } else { ipv4_pool },
            ipv6_pool: pool("ipv6_pool", n.ipv6_pool, false)?,
            nat,
            dns: n.dns,
        };
        let in_pool = |a: &IpAddr| {
            [&network.ipv4_pool, &network.ipv6_pool]
                .into_iter()
                .flatten()
                .any(|p| p.contains(*a))
        };
        if network
            .dns
            .iter()
            .any(|a| a.is_loopback() || a.is_unspecified() || a.is_multicast() || in_pool(a))
        {
            return Err(
                "network.dns: resolvers must be reachable from a cage, outside the address pools"
                    .into(),
            );
        }
        Ok(Loaded {
            host_key: s.host_key.ok_or("server.host_key: required")?,
            next_host_keys: s.next_host_public_keys,
            config: Config {
                gateway_user: s.gateway_user,
                max_connections: s.max_connections,
                max_sessions: s.max_sessions,
                login_reporting: s.login_reporting,
                ingress,
                egress,
                profiles,
                principals,
                runtime: Runtime {
                    cgroup_root: r.cgroup_root,
                    uid_start: r.uid_start,
                    gid_start: r.gid_start,
                    slots: r.slots,
                    shell: r.shell,
                    export_manifest: r.export_manifest,
                },
                network,
            },
        })
    }
}

impl Config {
    pub fn profile(&self, name: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.name == name)
    }

    pub fn profile_by_uuid(&self, uuid: &Uuid) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.uuid == *uuid)
    }

    pub fn principal(&self, name: &str) -> Option<&Principal> {
        self.principals.iter().find(|p| p.name == name)
    }

    pub fn egress_of(&self, p: &Profile) -> &Endpoint {
        self.egress
            .iter()
            .find(|e| e.name == p.egress)
            .expect("references are validated")
    }

    /// Ingresses that at least one profile references.
    pub fn active_ingress(&self) -> Vec<Endpoint> {
        self.ingress
            .iter()
            .filter(|e| self.profiles.iter().any(|p| p.ingress == e.name))
            .cloned()
            .collect()
    }

    pub fn active_egress(&self) -> Vec<Endpoint> {
        self.egress
            .iter()
            .filter(|e| self.profiles.iter().any(|p| p.egress == e.name))
            .cloned()
            .collect()
    }

    /// Lists the changes from `self` to `new` that need a restart.
    pub fn restart_only_changes(&self, new: &Config) -> Vec<String> {
        let mut out = Vec::new();
        let binding = |list: Vec<Endpoint>| -> Vec<_> {
            list.into_iter()
                .map(|e| (e.name, e.netns, e.local, e.port, e.tls.is_some()))
                .collect()
        };
        for (what, old, new) in [
            ("ingress", self.active_ingress(), new.active_ingress()),
            ("egress", self.active_egress(), new.active_egress()),
        ] {
            let (old, new) = (binding(old), binding(new));
            let changed = old
                .iter()
                .filter(|e| !new.contains(e))
                .chain(new.iter().filter(|e| !old.contains(e)));
            out.extend(changed.map(|e| format!("{what}.{}", e.0)));
        }
        for p in &self.profiles {
            let at = |f: &str| format!("profile.{}.{f}", p.name);
            if let Some(n) = new.profile(&p.name) {
                if n.uuid != p.uuid {
                    out.push(at("uuid"));
                }
                if n.ingress != p.ingress {
                    out.push(at("ingress.endpoint"));
                }
                if n.egress != p.egress {
                    out.push(at("egress.endpoint"));
                }
            } else if let Some(n) = new.profile_by_uuid(&p.uuid) {
                out.push(format!("profile.{}.uuid", n.name));
            }
        }
        if self.runtime != new.runtime {
            out.push("runtime".into());
        }
        if self.network != new.network {
            out.push("network".into());
        }
        if self.gateway_user != new.gateway_user {
            out.push("server.gateway_user".into());
        }
        out.sort();
        out.dedup();
        out
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::trusted::tests::scratch;

    pub(crate) const BASE: &str = r#"
[server]
host_key = { file = "/var/lib/wscaged/host.wscage.priv" }
[ingress.default]
port = 10987
[egress.default]
bind_address = "::"
[principal.default]
profiles = ["default"]
[profile.default]
uuid = "6d725cab-d0e2-4a53-81f7-2985417b6140"
ingress = { endpoint = "default" }
egress = { endpoint = "default", allow = ["0.0.0.0/0", "::/0"] }
"#;

    fn with(layers: &[(&str, &str)]) -> Res<Loaded> {
        let n = wscage_protocol::suite::hex(&wscage_protocol::random::<4>());
        let d = scratch(&format!("config-{n}"));
        let base = d.join("w.toml");
        for (name, text) in layers {
            let p = d.join("w.toml.d").join(name);
            trusted::write(&p, text.as_bytes(), 0o600, true).unwrap();
        }
        let r = load(&base, Some(BASE));
        std::fs::remove_dir_all(d).unwrap();
        r
    }

    fn fails(text: &str, why: &str) {
        let e = with(&[("10-x.toml", text)])
            .err()
            .unwrap_or_else(|| panic!("accepted {text}"));
        assert!(e.contains(why), "{e}");
        assert!(e.contains("10-x.toml") || !e.contains(".toml"), "{e}");
    }

    #[test]
    fn defaults_follow_the_merged_interface() {
        let c = with(&[]).unwrap().config;
        assert_eq!(c.ingress[0].local.address.to_string(), "127.0.0.1");
        assert_eq!(
            c.principals[0].key_dir.as_deref(),
            Some(Path::new("/etc/wscaged/keys/default"))
        );
        let c = with(&[("10.toml", "[ingress.default]\nnetns = \"edge\"")])
            .unwrap()
            .config;
        assert_eq!(c.ingress[0].local.address.to_string(), "127.0.0.1");
        let c = with(&[("10.toml", "[ingress.default]\nbind_interface = \"eth0\"")])
            .unwrap()
            .config;
        assert_eq!(
            (
                c.ingress[0].local.address.to_string(),
                c.ingress[0].local.v6_only
            ),
            ("::".into(), false)
        );
        let l = [
            ("10.toml", "ingress.default.bind_address = \"0.0.0.0\""),
            ("20.toml", "ingress.default.bind_interface = \"e\""),
        ];
        assert_eq!(
            with(&l).unwrap().config.ingress[0]
                .local
                .address
                .to_string(),
            "0.0.0.0"
        );
    }

    #[test]
    fn later_files_win_and_lists_are_replaced() {
        let c = with(&[
            ("90-local.toml", "[server]\nmax_sessions = 12\n[profile.default.egress]\nallow = [\"192.0.2.0/24\"]\ndeny_host = true"),
            ("10-site.toml", "[server]\nmax_sessions = 5\nmax_connections = 7\n[principal.default]\nkey_dir = false"),
            (".hidden.toml", "garbage"),
            ("notes.txt", "garbage"),
        ])
        .unwrap()
        .config;
        assert_eq!((c.max_sessions, c.max_connections), (12, 7));
        let p = c.profile("default").unwrap();
        assert_eq!(
            p.acl
                .allow
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["192.0.2.0/24"]
        );
        assert!(p.acl.deny_host && p.egress == "default");
        assert_eq!(c.principals[0].key_dir, None);
        let l = with(&[("10.toml", "[server]\nhost_key = { base64 = \"x\" }")]).unwrap();
        assert!(matches!(l.host_key, Selector::Base64(_)));
        let c = with(&[("10.toml", "[principal.default]\nprofiles = []")])
            .unwrap()
            .config;
        assert!(c.principals[0].profiles.is_empty());
    }

    #[test]
    fn rejects_invalid_layers() {
        fails("[profile.\"build.prod\"]", "invalid key");
        fails("[principal.\"a\\u002Fb\"]", "invalid key");
        fails("[principal.'a\\b']", "invalid key");
        fails("[server]\nfoo = 1", "server.foo: unknown setting");
        fails("[server]\nmax_sessions = \"1\"", "must be an integer");
        fails("[server]\nmax_sessions = 0", "must be positive");
        fails(
            "[server]\nhost_key = { file = \"/a\", base64 = \"x\" }",
            "exactly one",
        );
        fails("[server]\nport = 1", "[ingress.default]");
        fails("[ingress]\nport = 1", "named table");
        fails("[[profile]]\nname = \"x\"", "one table per entry");
        fails("[principal.default]\nprofile = \"default\"", "profiles");
        fails(
            "[principal.default]\nprofiles = \"default\"",
            "array of strings",
        );
        fails(
            "[principal.default]\nprofiles = [\"default\", \"default\"]",
            "duplicate",
        );
        fails(
            "[principal.default]\nprofiles = [\"nope\"]",
            "no [profile.nope]",
        );
        fails(
            "[principal.default]\nkey_dir = true",
            "absolute path or false",
        );
        fails(
            "[principal.default]\nkey_dir = \"keys\"",
            "absolute path or false",
        );
        fails("[principal.x]\nkey_dir = false", "profiles: required");
        fails("[profile.default]\nname = \"x\"", "table key");
        fails("[profile.default]\nport = 1", "unknown setting");
        fails(
            "[profile.x]\nuuid = \"6d725cab-d0e2-4a53-81f7-2985417b6140\"",
            "also used",
        );
        fails(
            "[profile.default.egress]\nendpoint = \"x\"",
            "no [egress.x]",
        );
        fails(
            "[profile.default.egress]\ndeny = [\"10.0.0.1/8\"]",
            "host bits",
        );
        fails("[egress.default]\nport = 1", "unknown setting");
        fails("[ingress.default]\nport = 0", "1 to 65535");
        fails("[ingress.default]\ntls = true", "tls_cert_chain");
        fails(
            "[ingress.default]\nbind_address = \"fe80::1\"",
            "needs bind_interface",
        );
        fails(
            "[ingress.default]\nbind_address = \"::ffff:1.2.3.4\"",
            "native",
        );
        fails("[network]\nipv4_pool = \"10.0.0.0/28\"", "too small");
        fails("[server]\nsecret = = 3", "line 2");
    }

    #[test]
    fn only_sites_without_pools_use_nat() {
        let network = |t: &str| with(&[("10.toml", t)]).unwrap().config.network;
        let n = network("[runtime]\nslots = 4096");
        assert!(n.nat && n.ipv4_pool == Some(PRIVATE_POOL) && n.ipv6_pool.is_none());
        const { assert!((1u32 << (32 - PRIVATE_POOL.len)) >= 4096 + 3) };
        let n = network("[network]\nipv4_pool = \"10.9.0.0/24\"");
        assert!(!n.nat && n.ipv4_pool != Some(PRIVATE_POOL));
        let n = network("[network]\nipv6_pool = \"fd00:9::/64\"");
        assert!(!n.nat && n.ipv4_pool.is_none());
    }

    #[test]
    fn restart_only_changes_are_found() {
        let old = with(&[]).unwrap().config;
        let change = |t: &str| old.restart_only_changes(&with(&[("10.toml", t)]).unwrap().config);
        assert!(
            change("[server]\nmax_sessions = 3\n[profile.default.egress]\ndeny_host = true")
                .is_empty()
        );
        assert!(change("[ingress.unused]\nport = 5").is_empty());
        assert_eq!(change("[ingress.default]\nport = 5"), ["ingress.default"]);
        assert_eq!(
            change("[egress.default]\nnetns = \"x\""),
            ["egress.default"]
        );
        assert_eq!(
            change("[profile.default]\nuuid = \"9acd4590-dacf-447b-82ce-a0d12ac926d1\""),
            ["profile.default.uuid"]
        );
        assert_eq!(change("[runtime]\nslots = 70"), ["runtime"]);
    }
}
