//! Gateway addresses, WebSocket URLs and TCP destinations. Everything here is decided locally,
//! before any network access.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use wscage_protocol::msg::TcpDest;
use wscage_protocol::names::{
    format_uuid, is_canonical_fqdn, is_dns_name, looks_numeric, parse_uuid,
};

pub type Uuid = [u8; 16];

/// Default port of the daemon's cleartext listener.
pub const DIRECT_PORT: u16 = 10987;
const WELL_KNOWN: &str = "/.well-known/wscage/";
/// The same routes for sites that cannot publish `/.well-known/`.
const API: &str = "/api/v1/wscage/";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Host {
    Dns(String),
    Ip(IpAddr),
}

impl std::fmt::Display for Host {
    /// The URL form, with brackets around IPv6.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Host::Dns(n) => f.write_str(n),
            Host::Ip(IpAddr::V4(a)) => a.fmt(f),
            Host::Ip(IpAddr::V6(a)) => write!(f, "[{a}]"),
        }
    }
}

/// Where to connect and what to ask for there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub tls: bool,
    pub host: Host,
    pub port: u16,
    /// Exact request target. May contain sensitive routing parameters, so never display it.
    pub target: String,
    pub uuid: Uuid,
    /// Sent with the WebSocket request if present.
    pub user_agent: Option<http::HeaderValue>,
}

impl Endpoint {
    /// Host and port, the form that is safe to show.
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The Host or `:authority` value: the port appears unless it is the scheme's default.
    pub fn http_authority(&self) -> String {
        if self.port == if self.tls { 443 } else { 80 } {
            self.host.to_string()
        } else {
            self.authority()
        }
    }

    /// HTTP/1.1 header lines for the gateway and an HTTP proxy alike. Each adds its own Host.
    pub fn header_lines(&self) -> String {
        let agent = self.user_agent.as_ref().and_then(|v| v.to_str().ok());
        let agent = agent.map_or(String::new(), |v| format!("User-Agent: {v}\r\n"));
        agent + "Accept: */*\r\n"
    }

    /// Switches a standard path to its API form.
    pub fn use_api(&mut self) -> Result<(), String> {
        if let Some(rest) = self.target.strip_prefix(WELL_KNOWN) {
            self.target = format!("{API}{rest}");
        } else if !self.target.starts_with(API) {
            return Err("--use-api conflicts with the custom path of this gateway".into());
        }
        Ok(())
    }
}

/// Parses `host`, without a port.
fn parse_host(s: &str) -> Result<Host, String> {
    if let Some(inner) = s.strip_prefix('[') {
        let a = inner
            .strip_suffix(']')
            .and_then(|a| a.parse::<Ipv6Addr>().ok());
        return a
            .map(|a| Host::Ip(a.into()))
            .ok_or("invalid bracketed IPv6 address".into());
    }
    if let Ok(a) = s.parse::<Ipv4Addr>() {
        return Ok(Host::Ip(a.into()));
    }
    if !s.is_ascii() {
        let a = idna::domain_to_ascii(s).map_err(|_| "invalid internationalized hostname")?;
        return if is_dns_name(&a) {
            Ok(Host::Dns(a))
        } else {
            Err("invalid hostname".into())
        };
    }
    let name = s.strip_suffix('.').unwrap_or(s);
    if !is_dns_name(name) || looks_numeric(name) {
        return Err("invalid hostname or address".into());
    }
    Ok(Host::Dns(name.to_ascii_lowercase()))
}

/// Parses `host[:port]`.
pub fn parse_authority(s: &str) -> Result<(Host, Option<u16>), String> {
    let (host, port) = match s.rfind(':') {
        // A colon inside brackets belongs to the address.
        Some(i) if !s[i..].contains(']') => (&s[..i], Some(&s[i + 1..])),
        _ => (s, None),
    };
    if host.contains(':') && !host.starts_with('[') {
        return Err("write an IPv6 address in brackets".into());
    }
    let port = port.map(parse_port).transpose()?;
    Ok((parse_host(host)?, port))
}

fn parse_port(s: &str) -> Result<u16, String> {
    let digits = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    match s.parse() {
        Ok(p) if digits && p != 0 => Ok(p),
        _ => Err("the port must be a decimal number from 1 to 65535".into()),
    }
}

pub fn canonical_path(uuid: &Uuid) -> String {
    format!("{WELL_KNOWN}{}/ws", format_uuid(uuid))
}

/// An authority as used in shorthand and in named gateways.
pub fn from_authority(authority: &str, uuid: Uuid, no_tls: bool) -> Result<Endpoint, String> {
    let (host, port) = parse_authority(authority)?;
    let port = port.unwrap_or(if no_tls { DIRECT_PORT } else { 443 });
    Ok(Endpoint {
        tls: !no_tls,
        host,
        port,
        target: canonical_path(&uuid),
        uuid,
        user_agent: None,
    })
}

/// Splits a WebSocket URL without normalizing its request target.
fn split_url(url: &str, no_tls: bool) -> Result<(bool, Host, u16, String), String> {
    let (tls, rest) = if let Some(r) = url.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err("the gateway URL must begin with ws:// or wss://".into());
    };
    if tls && no_tls {
        return Err("--no-tls conflicts with a wss:// URL".into());
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, target) = rest.split_at(end);
    if authority.contains('@') {
        return Err("the gateway URL must not contain user information".into());
    }
    let (host, port) = parse_authority(authority)?;
    let port = port.unwrap_or(match (tls, no_tls) {
        (true, _) => 443,
        (false, true) => DIRECT_PORT,
        (false, false) => 80,
    });
    let slash = if target.starts_with('/') { "" } else { "/" };
    let target = format!("{slash}{target}");
    check_target(&target)?;
    Ok((tls, host, port, target))
}

/// RFC 3986 `pchar`, slashes and at most one meaningful question mark. No fragment.
fn check_target(t: &str) -> Result<(), String> {
    let b = t.as_bytes();
    let hex = |i: usize| b.get(i).is_some_and(u8::is_ascii_hexdigit);
    for (i, c) in b.iter().enumerate() {
        let ok = match c {
            b'%' => hex(i + 1) && hex(i + 2),
            b'#' => return Err("the gateway URL must not contain a fragment; write %23".into()),
            c => c.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/?".contains(c),
        };
        if !ok {
            return Err("the gateway URL contains an invalid character or escape".into());
        }
    }
    Ok(())
}

/// The path of a request target.
fn path(target: &str) -> &str {
    target.split_once('?').map_or(target, |(p, _)| p)
}

/// What follows the prefix of a standard path.
fn standard(target: &str) -> Option<&str> {
    let p = path(target);
    p.strip_prefix(WELL_KNOWN).or_else(|| p.strip_prefix(API))
}

/// A URL from a named gateway, whose UUID is configured separately.
pub fn from_url(url: &str, uuid: Uuid, no_tls: bool) -> Result<Endpoint, String> {
    let (tls, host, port, target) = split_url(url, no_tls)?;
    if standard(&target).is_some_and(|p| p != format!("{}/ws", format_uuid(&uuid))) {
        return Err("the gateway URL path does not match server_uuid".into());
    }
    Ok(Endpoint {
        tls,
        host,
        port,
        target,
        uuid,
        user_agent: None,
    })
}

/// A direct operand: `UUID@authority`, or a full URL with a standard path.
pub fn parse_direct(s: &str, no_tls: bool) -> Result<Endpoint, String> {
    if s.contains("://") {
        let (_, _, _, target) = split_url(s, no_tls)?;
        let uuid = standard(&target)
            .and_then(|p| p.strip_suffix("/ws"))
            .and_then(parse_uuid)
            .ok_or("a gateway URL needs the path /.well-known/wscage/<UUID>/ws or /api/v1/wscage/<UUID>/ws; use a named gateway for other paths")?;
        return from_url(s, uuid, no_tls);
    }
    let (uuid, authority) = s.split_once('@').ok_or("expected <UUID>@<host>[:port]")?;
    let uuid = parse_uuid(uuid).ok_or("the profile UUID must be a lowercase hyphenated UUIDv4")?;
    from_authority(authority, uuid, no_tls)
}

/// Parses the `host:port` operand of `wscage proxy`.
pub fn parse_dest(s: &str) -> Result<(TcpDest, u16), String> {
    let (host, port) = parse_authority(s)?;
    let port = port.ok_or("the destination needs a port")?;
    match host {
        Host::Ip(a) => Ok((TcpDest::Ip(a), port)),
        Host::Dns(n) if is_canonical_fqdn(&n) => Ok((TcpDest::Name(n), port)),
        Host::Dns(_) => {
            Err("the destination must be a fully qualified name or an IP address".into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const U: &str = "6d725cab-d0e2-4a53-81f7-2985417b6140";

    fn direct(s: &str, no_tls: bool) -> Result<(bool, String), String> {
        parse_direct(&s.replace('U', U), no_tls).map(|e| (e.tls, e.authority()))
    }

    #[test]
    fn default_ports() {
        let path = format!("/.well-known/wscage/{U}/ws");
        for (s, no_tls, want) in [
            (
                "U@edge.example.org".to_string(),
                false,
                (true, "edge.example.org:443"),
            ),
            (
                "U@edge.example.org:8443".into(),
                false,
                (true, "edge.example.org:8443"),
            ),
            (
                "U@[2001:db8::20]:8443".into(),
                false,
                (true, "[2001:db8::20]:8443"),
            ),
            (
                "U@[2001:db8::20]".into(),
                false,
                (true, "[2001:db8::20]:443"),
            ),
            ("U@127.0.0.1".into(), true, (false, "127.0.0.1:10987")),
            ("U@127.0.0.1:80".into(), true, (false, "127.0.0.1:80")),
            (
                format!("ws://h.example{path}"),
                false,
                (false, "h.example:80"),
            ),
            (
                format!("ws://h.example{path}"),
                true,
                (false, "h.example:10987"),
            ),
            (
                format!("wss://h.example{path}?a=1"),
                false,
                (true, "h.example:443"),
            ),
        ] {
            assert_eq!(direct(&s, no_tls), Ok((want.0, want.1.into())), "{s}");
        }
        assert!(direct(&format!("wss://h.example{path}"), true).is_err());
    }

    #[test]
    fn rejects_malformed_addresses() {
        for bad in [
            "edge.example.org",
            "U@",
            "@h.example",
            "U@2001:db8::1",
            "U@h@x",
            "U@h:0",
            "U@h:65536",
            "U@h:",
            "U@h:+1",
            "U@h/x",
            "U@h?x",
            "U@h#x",
            "U@ h",
            "U@h\n",
            "x@h.example",
            "https://h/",
            "wss://u@h/x",
            "wss://h.example/other",
            "wss://h.example",
            "U@127.1",
            "U@[::1",
            "U@[fe80::1%eth0]",
            "termnal",
        ] {
            assert!(direct(bad, false).is_err(), "{bad}");
        }
        assert!(parse_direct(&format!("{}@h", U.to_uppercase()), false).is_err());
    }

    #[test]
    fn custom_targets_survive_verbatim() {
        let uuid = parse_uuid(U).unwrap();
        let t = "/a//b%2Fc?x=1&x=2&empty=&q=a+b%23";
        assert_eq!(
            from_url(&format!("wss://e.example:8443{t}"), uuid, false)
                .unwrap()
                .target,
            t
        );
        for (url, want) in [
            ("ws://h", "/"),
            ("ws://h?", "/?"),
            ("ws://h/../a/./b?c?d", "/../a/./b?c?d"),
        ] {
            assert_eq!(from_url(url, uuid, false).unwrap().target, want);
        }
        for bad in [
            "/a#b",
            "/%zz",
            "/%2",
            "/a b",
            "/é",
            "/.well-known/wscage/x/ws",
            "/api/v1/wscage/x/ws",
        ] {
            assert!(
                from_url(&format!("ws://h{bad}"), uuid, false).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn api_paths() {
        let api = format!("/api/v1/wscage/{U}/ws");
        for (s, want) in [
            (format!("{U}@h.example"), api.clone()),
            (
                format!("wss://h.example/.well-known/wscage/{U}/ws?a=1"),
                format!("{api}?a=1"),
            ),
            (format!("wss://h.example{api}"), api.clone()),
        ] {
            let mut e = parse_direct(&s, false).unwrap();
            e.use_api().unwrap();
            assert_eq!(e.target, want, "{s}");
        }
        let mut e = from_url("wss://h.example/x", parse_uuid(U).unwrap(), false).unwrap();
        assert!(e.use_api().is_err() && e.target == "/x");
    }

    #[test]
    fn destinations() {
        let ip = |s: &str| TcpDest::Ip(s.parse().unwrap());
        assert_eq!(
            parse_dest("build.example.org:22"),
            Ok((TcpDest::Name("build.example.org".into()), 22))
        );
        assert_eq!(
            parse_dest("Build.Example.org.:22"),
            Ok((TcpDest::Name("build.example.org".into()), 22))
        );
        assert_eq!(
            parse_dest("bücher.example:1"),
            Ok((TcpDest::Name("xn--bcher-kva.example".into()), 1))
        );
        assert_eq!(parse_dest("192.0.2.10:2222"), Ok((ip("192.0.2.10"), 2222)));
        assert_eq!(
            parse_dest("[2001:db8::10]:22"),
            Ok((ip("2001:db8::10"), 22))
        );
        for bad in [
            "build.example.org",
            "build:22",
            "2001:db8::10:22",
            "[fe80::1%1]:22",
            "192.0.2:22",
            "0x7f.0.0.1:1",
            "ssh://a.b:22",
            "u@a.b:22",
            "a.b:22/x",
            "a.b: 22",
            "a..b:22",
            "192.0.2.010:22",
            ":22",
        ] {
            assert!(parse_dest(bad).is_err(), "{bad}");
        }
    }
}
