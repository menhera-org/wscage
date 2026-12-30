//! First installation: the wizard, its unattended form and the rerun check. Nothing on disk changes
//! before the confirmation, and nothing that exists is ever replaced.

use std::io::{BufRead as _, Write as _};
use std::path::Path;
use wscage_protocol::names;
use wscaged_linux::{Context as _, Res};
use wscaged_runtime::config::{self, Config, Endpoint};
use wscaged_runtime::role::{self, Accounts};
use wscaged_runtime::site::{self, Purpose, Site};
use wscaged_runtime::trusted::{self, Missing};

const MARKER: &str = "/var/lib/wscaged/initialized";
const HOST_KEY: &str = "/var/lib/wscaged/host.wscage.priv";
const EXPORTS: &str = include_str!("exports-template.toml");
/// Exported by default where they exist.
const TOOL_DIRS: &[&str] = &[
    "/usr/bin",
    "/usr/lib",
    "/usr/lib64",
    "/usr/share",
    "/etc/ssl/certs",
    "/etc/alternatives",
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Text,
    Number,
    Flag,
    /// Comma-separated.
    List,
}

/// One question. Its answer is always kept as text; empty means unset.
struct Field {
    /// Position in the TOML document.
    section: &'static str,
    key: &'static str,
    kind: Kind,
    question: &'static str,
    default: &'static str,
}

const fn field(
    section: &'static str,
    key: &'static str,
    kind: Kind,
    default: &'static str,
    question: &'static str,
) -> Field {
    Field {
        section,
        key,
        kind,
        question,
        default,
    }
}

const PROFILE_NAME: usize = 0;
const TLS: &str = "tls";

/// In the order of the questions. A later answer never invalidates an earlier one.
const FIELDS: &[Field] = &[
    field(
        "",
        "profile",
        Kind::Text,
        "default",
        "Name of the first profile",
    ),
    field(
        "ingress.default",
        "netns",
        Kind::Text,
        "",
        "Listener: network namespace (empty: the daemon's own)",
    ),
    field(
        "ingress.default",
        "bind_interface",
        Kind::Text,
        "",
        "Listener: network interface (empty: any)",
    ),
    field(
        "ingress.default",
        "bind_address",
        Kind::Text,
        "",
        "Listener: IP address (empty: 127.0.0.1, or :: with an interface)",
    ),
    field(
        "ingress.default",
        "port",
        Kind::Number,
        "10987",
        "Listener: port",
    ),
    field(
        "ingress.default",
        "tls_cert_chain",
        Kind::Text,
        "",
        "Listener: certificate chain file, if TLS ends here",
    ),
    field(
        "ingress.default",
        "tls_private_key",
        Kind::Text,
        "",
        "Listener: private key file, if TLS ends here",
    ),
    field(
        "ingress.default",
        TLS,
        Kind::Flag,
        "false",
        "Listener: serve TLS directly",
    ),
    field(
        "egress.default",
        "netns",
        Kind::Text,
        "",
        "Outbound: network namespace (empty: the daemon's own)",
    ),
    field(
        "egress.default",
        "bind_interface",
        Kind::Text,
        "",
        "Outbound: network interface (empty: any)",
    ),
    field(
        "egress.default",
        "bind_address",
        Kind::Text,
        "::",
        "Outbound: source address",
    ),
    field(
        "runtime",
        "cgroup_root",
        Kind::Text,
        "/sys/fs/cgroup/wscaged",
        "Runtime: cgroup subtree without systemd",
    ),
    field(
        "runtime",
        "slots",
        Kind::Number,
        "64",
        "Runtime: sessions that can exist at once",
    ),
    field(
        "runtime",
        "uid_start",
        Kind::Number,
        "100000",
        "Runtime: first UID reserved for sessions",
    ),
    field(
        "runtime",
        "gid_start",
        Kind::Number,
        "100000",
        "Runtime: first GID reserved for sessions",
    ),
    field(
        "runtime",
        "shell",
        Kind::Text,
        "/bin/bash",
        "Runtime: shell",
    ),
    field(
        "runtime",
        "export_manifest",
        Kind::Text,
        "/etc/wscaged/exports.toml",
        "Runtime: manifest of read-only exports",
    ),
    field(
        "server",
        "gateway_user",
        Kind::Text,
        "wscaged",
        "Server: account of the HTTP frontend",
    ),
    field(
        "server",
        "max_connections",
        Kind::Number,
        "64",
        "Server: connections at once",
    ),
    field(
        "server",
        "max_sessions",
        Kind::Number,
        "64",
        "Server: sessions at once",
    ),
    field(
        "server",
        "login_reporting",
        Kind::Flag,
        "false",
        "Server: report terminals to logind",
    ),
    field(
        "network",
        "ipv4_pool",
        Kind::Text,
        "",
        "Network: routed IPv4 prefix for terminals (both empty: private IPv4 addresses with NAT)",
    ),
    field(
        "network",
        "ipv6_pool",
        Kind::Text,
        "",
        "Network: routed IPv6 prefix for terminals (both empty: private IPv4 addresses with NAT)",
    ),
    field(
        "network",
        "dns",
        Kind::List,
        "",
        "Network: resolver addresses for terminals (empty: those of the host)",
    ),
    field(
        "profile",
        "allow",
        Kind::List,
        "0.0.0.0/0, ::/0",
        "Profile: reachable IP prefixes for terminals and forwarding",
    ),
    field(
        "profile",
        "deny",
        Kind::List,
        "",
        "Profile: excluded IP prefixes",
    ),
    field(
        "profile",
        "deny_host",
        Kind::Flag,
        "false",
        "Profile: exclude the addresses of this host",
    ),
];

fn free_ids(assigned: &str) -> String {
    // An absent file assigns nothing.
    role::free_start(&std::fs::read_to_string(assigned).unwrap_or_default()).to_string()
}

struct Answers {
    values: Vec<String>,
    uuid: String,
}

impl Answers {
    fn new() -> Answers {
        // DECISION(2026-12-29): the default ID range moves past ranges in /etc/subuid and
        //   /etc/subgid. Why: many distributions assign 100000 to the first login account, and the
        //   check then refuses the fixed default. Rejected: a fixed 100000.
        let default = |f: &Field| match f.key {
            "uid_start" => free_ids("/etc/subuid"),
            "gid_start" => free_ids("/etc/subgid"),
            _ => f.default.to_string(),
        };
        Answers {
            values: FIELDS.iter().map(default).collect(),
            uuid: names::format_uuid(&names::new_uuid()),
        }
    }

    fn value(&self, i: usize) -> Option<String> {
        let (f, v) = (&FIELDS[i], self.values[i].trim());
        Some(match f.kind {
            Kind::List => {
                let items = v.split(',').map(str::trim).filter(|s| !s.is_empty());
                format!("[{}]", items.map(quote).collect::<Vec<_>>().join(", "))
            }
            _ if v.is_empty() => return None,
            Kind::Text => quote(v),
            // Checked by the configuration loader, like everything else.
            Kind::Number | Kind::Flag => v.to_string(),
        })
    }

    fn render(&self) -> String {
        let profile = &self.values[PROFILE_NAME];
        let (name, list) = (quote(profile), quote(profile));
        let lines = |section: &str| -> String {
            let of = FIELDS
                .iter()
                .enumerate()
                .filter(|(_, f)| f.section == section);
            of.filter_map(|(i, f)| Some(format!("{} = {}\n", f.key, self.value(i)?)))
                .collect()
        };
        let at = |key: &str| {
            let i = FIELDS
                .iter()
                .position(|f| f.section == "profile" && f.key == key)
                .expect("a constant field");
            self.value(i).unwrap_or_default()
        };
        format!(
            "# Base configuration of wscaged. Files in /etc/wscaged.toml.d/ take precedence.\n\n\
             [server]\nhost_key = {{ file = {key} }}\nnext_host_public_keys = []\n{server}\n\
             [ingress.default]\n{ingress}\n[egress.default]\n{egress}\n[runtime]\n{runtime}\n[network]\n{network}\n\
             [principal.default]\nprofiles = [{list}]\nkey_dir = \"{root}/default\"\npublic_keys = []\n\n\
             [profile.{name}]\nuuid = \"{uuid}\"\ningress = {{ endpoint = \"default\" }}\n\n\
             [profile.{name}.egress]\nendpoint = \"default\"\nallow = {allow}\ndeny = {deny}\ndeny_host = {host}\n",
            key = quote(HOST_KEY),
            server = lines("server"),
            ingress = lines("ingress.default"),
            egress = lines("egress.default"),
            runtime = lines("runtime"),
            network = lines("network"),
            root = config::KEY_ROOT,
            uuid = self.uuid,
            allow = at("allow"),
            deny = at("deny"),
            host = at("deny_host"),
        )
    }
}

/// The first export manifest of this host.
fn exports() -> String {
    // A cage refuses sources with symbolic links in their path.
    let real = |d: &&&str| {
        let p = Path::new(d);
        p.is_dir() && std::fs::canonicalize(p).is_ok_and(|c| c == p)
    };
    let entry = |d: &&str| format!("\n[[export]]\nsource = \"{d}\"\ndestination = \"{d}\"\n");
    EXPORTS.to_string() + &TOOL_DIRS.iter().filter(real).map(entry).collect::<String>()
}

/// A TOML basic string.
fn quote(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => out += &format!("\\u{:04X}", c as u32),
            c => out.push(c),
        }
    }
    out + "\""
}

/// Asks through the controlling terminal.
struct Tty(std::io::BufReader<std::fs::File>);

impl Tty {
    fn open() -> Res<Tty> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty");
        f.map(|f| Tty(std::io::BufReader::new(f))).map_err(|_| {
            "there is no terminal for the wizard; use 'wscaged setup -n' to accept all defaults"
                .into()
        })
    }

    fn say(&mut self, text: &str) -> Res<()> {
        self.0
            .get_mut()
            .write_all(text.as_bytes())
            .ctx("write to terminal")
    }

    fn ask(&mut self, text: &str) -> Res<String> {
        self.say(text)?;
        let mut line = String::new();
        match self.0.read_line(&mut line).ctx("read from terminal")? {
            0 => Err("cancelled; nothing was changed".into()),
            _ => Ok(line.trim().to_string()),
        }
    }
}

fn wizard(base: &Path) -> Res<Answers> {
    let mut a = Answers::new();
    // Errors after this point come from answers, not from drop-ins that were there before.
    site::preview(base, Some(&a.render()))?;
    let mut tty = Tty::open()?;
    tty.say("Press Enter to accept a value in brackets. Enter '-' for an empty value.\n\n")?;
    for (i, f) in FIELDS.iter().enumerate() {
        if f.key == TLS {
            // Follows from the two files.
            let given = |k: &str| {
                FIELDS
                    .iter()
                    .position(|f| f.key == k)
                    .is_some_and(|i| !a.values[i].is_empty())
            };
            a.values[i] = (given("tls_cert_chain") || given("tls_private_key")).to_string();
            if let Err(e) = site::preview(base, Some(&a.render())) {
                return Err(format!("{e}; nothing was changed"));
            }
            continue;
        }
        if f.key == "max_sessions"
            && let Some(slots) = FIELDS.iter().position(|f| f.key == "slots")
        {
            a.values[i] = a.values[slots].clone();
        }
        loop {
            let old = a.values[i].clone();
            let answer = tty.ask(&format!("{} [{old}]: ", f.question))?;
            match answer.as_str() {
                "" => {}
                "-" => a.values[i].clear(),
                _ => a.values[i] = answer,
            }
            // Reducing the slots also has to reduce the default that depends on them.
            let mut check = Answers {
                values: a.values.clone(),
                uuid: a.uuid.clone(),
            };
            if f.key == "slots"
                && let Some(m) = FIELDS.iter().position(|f| f.key == "max_sessions")
            {
                check.values[m] = check.values[i].clone();
            }
            match site::preview(base, Some(&check.render())) {
                Ok(_) => {
                    a = check;
                    break;
                }
                Err(e) => {
                    tty.say(&format!("  {e}\n"))?;
                    a.values[i] = old;
                }
            }
        }
    }
    let (c, _) = site::preview(base, Some(&a.render()))?;
    tty.say(&format!(
        "\n{}{}\n",
        summary(&c),
        overrides(base, &a.render(), &c)?
    ))?;
    match tty.ask("Create this installation? Type 'yes': ")?.as_str() {
        "yes" => Ok(a),
        _ => Err("cancelled; nothing was changed".into()),
    }
}

fn endpoint(e: &Endpoint) -> String {
    let mut out = e.local.address.to_string();
    if e.port != 0 {
        out = std::net::SocketAddr::new(e.local.address, e.port).to_string();
    }
    if let Some(d) = &e.local.device {
        out += &format!(" on {d}");
    }
    if let Some(n) = &e.netns {
        out += &format!(" in namespace {n}");
    }
    if e.tls.is_some() {
        out + " with TLS"
    } else {
        out
    }
}

/// The effective profiles after merging.
fn summary(c: &Config) -> String {
    let mut out = String::new();
    for p in &c.profiles {
        let list = |l: &[wscaged_linux::nft::Prefix]| {
            l.iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let ingress = c
            .ingress
            .iter()
            .find(|i| i.name == p.ingress)
            .map(endpoint)
            .unwrap_or_default();
        out += &format!(
            "Profile {:?}\n  UUID:     {}\n  Listener: {ingress}\n  Outbound: {}\n  Allowed:  {}\n",
            p.name,
            names::format_uuid(&p.uuid),
            endpoint(c.egress_of(p)),
            list(&p.acl.allow),
        );
        if !p.acl.deny.is_empty() || p.acl.deny_host {
            let host = if p.acl.deny_host {
                " and this host"
            } else {
                ""
            };
            out += &format!("  Denied:   {}{host}\n", list(&p.acl.deny));
        } else if p.acl.allow.iter().any(|p| p.len == 0) {
            out += "  Note: users reach every address that this host reaches, including the host itself,\n  \
                    private networks and management or metadata services.\n";
        }
    }
    out
}

/// Names the settings where a drop-in replaces a value of the new base file.
fn overrides(base: &Path, text: &str, effective: &Config) -> Res<String> {
    // The same document under a name that has no drop-in directory.
    let mut alone = base.as_os_str().to_os_string();
    alone.push(".alone");
    let (plain, _) = site::preview(Path::new(&alone), Some(text))?;
    let json = |c: &Config| serde_json::to_value(c).ctx("compare settings");
    let mut found = Vec::new();
    differences("", &json(&plain)?, &json(effective)?, &mut found);
    if found.is_empty() {
        return Ok(String::new());
    }
    Ok(format!(
        "Drop-ins in {} change: {}\n",
        config::drop_in_dir(base).display(),
        found.join(", ")
    ))
}

fn differences(at: &str, a: &serde_json::Value, b: &serde_json::Value, out: &mut Vec<String>) {
    use serde_json::Value::{Array, Object};
    let join = |k: &str| {
        if at.is_empty() {
            k.to_string()
        } else {
            format!("{at}.{k}")
        }
    };
    match (a, b) {
        (Object(x), Object(y)) => {
            for (k, v) in y {
                differences(
                    &join(k),
                    x.get(k).unwrap_or(&serde_json::Value::Null),
                    v,
                    out,
                );
            }
        }
        // Maps of named entries are sorted lists by now.
        (Array(x), Array(y)) if y.iter().any(|e| e.get("name").is_some()) => {
            for e in y {
                let name = e.get("name");
                let old = x
                    .iter()
                    .find(|o| o.get("name") == name)
                    .unwrap_or(&serde_json::Value::Null);
                differences(
                    &join(name.and_then(|n| n.as_str()).unwrap_or("?")),
                    old,
                    e,
                    out,
                );
            }
        }
        _ if a != b => out.push(at.to_string()),
        _ => {}
    }
}

/// Runs a system tool by its fixed location.
fn tool(name: &str, args: &[&str]) -> Res<()> {
    let found = ["/usr/sbin", "/sbin", "/usr/bin", "/bin"]
        .map(|d| Path::new(d).join(name))
        .into_iter()
        .find(|p| p.exists());
    let account = args.last().unwrap_or(&"");
    let program = found.ok_or_else(|| {
        format!("{name} is missing; create the account {account} yourself and repeat setup")
    })?;
    let out = std::process::Command::new(program)
        .args(args)
        .env_clear()
        .output()
        .ctx(name)?;
    if out.status.success() {
        return Ok(());
    }
    Err(format!(
        "{name} could not create {account}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

fn create_accounts(frontend: &str) -> Res<Accounts> {
    let has = |file: &str, name: &str| -> Res<bool> {
        let text = std::fs::read_to_string(file).ctx(file)?;
        Ok(text.lines().any(|l| l.split(':').next() == Some(name)))
    };
    for name in [frontend].iter().chain(&role::ACCOUNTS) {
        if !has("/etc/passwd", name)? {
            let shell = ["/usr/sbin/nologin", "/sbin/nologin"]
                .into_iter()
                .find(|s| Path::new(s).exists());
            let shell = shell.unwrap_or("/bin/false");
            let flags = [
                "--system",
                "--user-group",
                "--no-create-home",
                "--home-dir",
                "/nonexistent",
                "--shell",
            ];
            tool("useradd", &[&flags[..], &[shell, name]].concat())?;
        }
    }
    if !has("/etc/group", role::OPERATORS)? {
        tool("groupadd", &["--system", role::OPERATORS])?;
    }
    Accounts::lookup(frontend)
}

/// Whether setup completed at some point.
pub fn initialized() -> Res<bool> {
    Ok(trusted::open(Path::new(MARKER), false)?.is_some())
}

/// Validates a completed installation and creates missing key directories.
pub fn validate(base: &Path) -> Res<Site> {
    let (site, _) = site::read(base, Purpose::Activate).map_err(|e| {
        format!(
            "the existing installation is damaged: {e}\nRepair it or restore it from your backup."
        )
    })?;
    Accounts::lookup(&site.config.gateway_user)?;
    Ok(site)
}

/// Creates the installation, or checks the one that exists. Prints a report.
pub fn run(base: &Path, unattended: bool) -> Res<()> {
    if !rustix::process::geteuid().is_root() {
        return Err("setup needs root".into());
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    if initialized()? {
        // Without the lock, because this is also safe next to a running server.
        let site = validate(base)?;
        report("Already installed; nothing was changed.", base, &site);
        return Ok(());
    }
    let _lock = site::manager_lock()?.ok_or("the server is running; stop it before setup")?;
    let existing = trusted::open(base, false)?.is_some();
    let staged = match (existing, unattended) {
        // Settings that an administrator put there stay as they are.
        (true, _) => None,
        (false, true) => Some(Answers::new()),
        (false, false) => Some(wizard(base)?),
    }
    .map(|a| a.render());

    let (c, key_file) = site::preview(base, staged.as_deref())?;
    create_accounts(&c.gateway_user)?;
    trusted::open_dir(&config::drop_in_dir(base), Missing::Create)?;
    site::initialize_revocations()?;
    // Each step keeps what an interrupted run already committed.
    trusted::write(
        &c.runtime.export_manifest,
        exports().as_bytes(),
        0o600,
        false,
    )?;
    if key_file.as_deref() == Some(Path::new(HOST_KEY))
        && trusted::open(Path::new(HOST_KEY), true)?.is_none()
    {
        site::generate_host_key(Path::new(HOST_KEY))?;
    }
    if let Some(text) = &staged {
        site::read_staged(base, text)?;
        if !trusted::write(base, text.as_bytes(), 0o600, false)? {
            return Err(format!(
                "{} appeared in the meantime; repeat setup",
                base.display()
            ));
        }
    }
    let (site, _) = site::read(base, Purpose::Activate)?;
    trusted::write(Path::new(MARKER), b"", 0o600, false)?;
    report("Installed.", base, &site);
    Ok(())
}

fn report(result: &str, base: &Path, site: &Site) {
    println!(
        "{result}\nConfiguration: {}\n{}",
        base.display(),
        summary(&site.config).trim_end()
    );
    if let Ok(k) = site.host_public() {
        println!("Host key fingerprint: {}", k.fingerprint());
    }
    let missing = site.unfinished();
    if !missing.is_empty() {
        println!("Still needed before 'wscaged check' can pass:");
        missing.iter().for_each(|m| println!("  {m}"));
        println!(
            "List the host directories for terminals in {}.",
            site.config.runtime.export_manifest.display()
        );
    }
    if site.clients.is_empty() {
        println!("No client key is authorized yet. Use 'wscaged authorize-client'.");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = "/nonexistent/wscaged.toml";

    /// `site::preview` without its child process, which a multi-threaded test cannot start.
    fn load(a: &Answers) -> Res<(Config, config::Selector)> {
        config::load(Path::new(BASE), Some(&a.render())).map(|l| (l.config, l.host_key))
    }

    #[test]
    fn defaults_are_a_valid_configuration() {
        let mut a = Answers::new();
        let (c, key) = load(&a).unwrap();
        assert!(matches!(key, config::Selector::File(p) if p == Path::new(HOST_KEY)));
        assert_eq!(
            (
                c.profiles[0].name.as_str(),
                c.ingress[0].port,
                c.max_sessions
            ),
            ("default", 10987, 64)
        );
        assert!(c.principals[0].profiles.contains("default") && !c.profiles[0].acl.deny_host);
        assert!(!a.render().contains("ipv4_pool"));
        assert_ne!(Answers::new().uuid, a.uuid);
        assert!(c.network.nat && c.network.dns.is_empty());
        let found = wscaged_runtime::site::parse_exports(&exports()).unwrap();
        assert!(found.iter().any(|e| e.source == Path::new("/usr/bin")));

        a.values[PROFILE_NAME] = "ChatGPT dot".into();
        let set = |a: &mut Answers, k: &str, v: &str| {
            a.values[FIELDS.iter().position(|f| f.key == k).unwrap()] = v.into()
        };
        set(&mut a, "dns", "192.0.2.53, 2001:db8::53");
        set(&mut a, "deny_host", "true");
        let (new, _) = load(&a).unwrap();
        assert!(new.principals[0].profiles.contains("ChatGPT dot"));
        assert_eq!(new.network.dns.len(), 2);
        let mut found = vec![];
        differences(
            "",
            &serde_json::to_value(&c.network).unwrap(),
            &serde_json::to_value(&new.network).unwrap(),
            &mut found,
        );
        assert_eq!(found, ["dns"]);
        set(&mut a, "shell", "/bin/\"x\\");
        let (new, _) = load(&a).unwrap();
        assert_eq!(new.runtime.shell, Path::new("/bin/\"x\\"));
        set(&mut a, "port", "1\n[x]");
        assert!(load(&a).is_err());
    }
}
