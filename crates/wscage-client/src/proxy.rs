//! Forward proxies between this client and the gateway: selection, bypass and tunnels.

use crate::addr::{Endpoint, Host, parse_authority};
use base64ct::Encoding as _;
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use zeroize::Zeroizing;

type Res<T> = Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scheme {
    Http,
    Https,
    Socks5,
    /// SOCKS5 with name resolution at the proxy.
    Socks5h,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Proxy {
    pub scheme: Scheme,
    pub host: Host,
    pub port: u16,
    credentials: Option<(Zeroizing<String>, Zeroizing<String>)>,
}

impl std::fmt::Debug for Proxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?} proxy {}:{}", self.scheme, self.host, self.port)
    }
}

impl Proxy {
    /// Identifies the credentials without containing them.
    pub fn credential_id(&self) -> String {
        use sha2::Digest as _;
        let mut h = sha2::Sha256::new();
        for part in self.credentials.iter().flat_map(|(u, p)| [u, p]) {
            h.update((part.len() as u64).to_be_bytes());
            h.update(part.as_bytes());
        }
        wscage_protocol::suite::hex(&h.finalize())
    }

    fn parse(url: &str) -> Res<Self> {
        let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
        let (scheme, port) = match scheme {
            "http" => (Scheme::Http, 80),
            "https" => (Scheme::Https, 443),
            "socks5" => (Scheme::Socks5, 1080),
            "socks5h" => (Scheme::Socks5h, 1080),
            _ => return Err("the proxy scheme must be http, https, socks5 or socks5h".into()),
        };
        let rest = rest.strip_suffix('/').unwrap_or(rest);
        let (user, authority) = match rest.rsplit_once('@') {
            Some((u, a)) => (Some(u), a),
            None => (None, rest),
        };
        if authority.is_empty() || authority.contains(['/', '?', '#']) {
            return Err("the proxy URL must have a host and no path, query or fragment".into());
        }
        let (host, explicit) = parse_authority(authority).map_err(|e| format!("proxy URL: {e}"))?;
        let credentials = match user {
            None => None,
            Some(u) => {
                let (u, p) = u.split_once(':').unwrap_or((u, ""));
                let (u, p) = (percent_decode(u)?, percent_decode(p)?);
                let socks = matches!(scheme, Scheme::Socks5 | Scheme::Socks5h);
                if socks && [&u, &p].iter().any(|f| !(1..=255).contains(&f.len())) {
                    return Err(
                        "SOCKS5 credentials need a user name and password of 1 to 255 bytes".into(),
                    );
                }
                if !socks && u.contains(':') {
                    return Err("the proxy user name must not contain a colon".into());
                }
                Some((u, p))
            }
        };
        Ok(Proxy {
            scheme,
            host,
            port: explicit.unwrap_or(port),
            credentials,
        })
    }
}

fn percent_decode(s: &str) -> Res<Zeroizing<String>> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len()));
    let mut b = s.bytes();
    while let Some(c) = b.next() {
        out.push(if c == b'%' {
            let mut digit = || b.next().and_then(|d| (d as char).to_digit(16));
            match (digit(), digit()) {
                (Some(h), Some(l)) => (h << 4 | l) as u8,
                _ => return Err("invalid percent escape in the proxy credentials".into()),
            }
        } else {
            c
        });
    }
    match std::str::from_utf8(&out) {
        Ok(s) if !s.chars().any(char::is_control) => Ok(Zeroizing::new(s.into())),
        _ => Err("invalid character in the proxy credentials".into()),
    }
}

/// Chooses the route from local inputs only. `None` means a direct connection.
pub fn select(
    explicit: Option<&str>,
    env: impl Fn(&str) -> Option<String>,
    tls: bool,
    host: &Host,
    port: u16,
) -> Res<Option<Proxy>> {
    match explicit {
        Some("direct") => return Ok(None),
        Some(url) if !url.contains("://") => {
            return Err("--forward-proxy needs a URL with a scheme, or 'direct'".into());
        }
        Some(url) if url.contains('@') => {
            return Err(
                "do not put proxy credentials on the command line; use the environment".into(),
            );
        }
        Some(url) => return Proxy::parse(url).map(Some),
        None => {}
    }
    let get = |name: &str| env(name).filter(|v| !v.is_empty()).map(Zeroizing::new);
    let either = |lower: &str| {
        let upper = lower.to_uppercase();
        // A CGI server turns a request header named Proxy into HTTP_PROXY.
        let cgi = upper == "HTTP_PROXY"
            && ["REQUEST_METHOD", "GATEWAY_INTERFACE"]
                .iter()
                .any(|v| env(v).is_some());
        get(lower).map(|v| (lower.to_string(), v)).or_else(|| {
            if cgi {
                None
            } else {
                get(&upper).map(|v| (upper, v))
            }
        })
    };
    if let Some((name, list)) = either("no_proxy")
        && bypassed(&list, host, port).map_err(|e| format!("{name}: {e}"))?
    {
        return Ok(None);
    }
    let order: &[&str] = if tls {
        &["wss_proxy", "https_proxy", "http_proxy", "all_proxy"]
    } else {
        &["ws_proxy", "http_proxy", "all_proxy"]
    };
    match order.iter().find_map(|n| either(n)) {
        Some((name, url)) => Proxy::parse(&url)
            .map(Some)
            .map_err(|e| format!("{name}: {e}")),
        None => Ok(None),
    }
}

/// Matches the gateway's original authority. Never resolves a name.
fn bypassed(list: &str, host: &Host, port: u16) -> Res<bool> {
    let mut hit = false;
    for item in list
        .split(',')
        .map(|i| i.trim_matches([' ', '\t']))
        .filter(|i| !i.is_empty())
    {
        // Every entry is checked, so that a malformed one never depends on its position.
        hit |= bypass_item(item, host, port).ok_or_else(|| format!("invalid entry {item:?}"))?;
    }
    Ok(hit)
}

fn bypass_item(item: &str, host: &Host, port: u16) -> Option<bool> {
    if item == "*" {
        return Some(true);
    }
    let literal = match host {
        Host::Ip(a) => Some(a.to_canonical()),
        Host::Dns(_) => None,
    };
    if let Some((net, len)) = item.split_once('/') {
        let net: IpAddr = net.parse().ok()?;
        let bits = if net.is_ipv4() { 32 } else { 128 };
        let len: u32 = len.parse().ok().filter(|l| *l <= bits)?;
        let raw = |a: IpAddr| match a {
            IpAddr::V4(a) => u128::from(a.to_bits()),
            IpAddr::V6(a) => a.to_bits(),
        };
        return Some(literal.is_some_and(|a| {
            a.is_ipv4() == net.is_ipv4()
                && (raw(a) ^ raw(net)).checked_shr(bits - len).unwrap_or(0) == 0
        }));
    }
    if let Ok(a) = item.parse::<IpAddr>() {
        return Some(literal == Some(a.to_canonical()));
    }
    let (want, want_port) = parse_authority(item.strip_prefix('.').unwrap_or(item)).ok()?;
    let host_ok = match (&want, host) {
        (Host::Ip(a), _) => literal == Some(a.to_canonical()),
        (Host::Dns(w), Host::Dns(h)) => h
            .strip_suffix(w.as_str())
            .is_some_and(|r| r.is_empty() || r.ends_with('.')),
        _ => false,
    };
    Some(host_ok && want_port.is_none_or(|p| p == port))
}

/// Asks an HTTP proxy for a tunnel. Reads the reply byte by byte up to the empty line, so that
/// tunnel bytes stay in the stream.
pub async fn http_connect<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: &Proxy,
    ep: &Endpoint,
) -> Res<()> {
    let mut auth = Zeroizing::new(String::new());
    if let Some((u, pw)) = &p.credentials {
        let plain = Zeroizing::new([u.as_bytes(), b":", pw.as_bytes()].concat());
        let b64 = Zeroizing::new(base64ct::Base64::encode_string(&plain));
        *auth = ["Proxy-Authorization: Basic ", &b64, "\r\n"].concat();
    }
    let (to, lines) = (ep.authority(), ep.header_lines());
    let head = format!("CONNECT {to} HTTP/1.1\r\nHost: {to}\r\n{lines}");
    // One allocation, because growing would leave a copy behind.
    let req = Zeroizing::new([&head, &**auth, "\r\n"].concat());
    let io = |e: std::io::Error| format!("proxy CONNECT failed: {e}");
    s.write_all(req.as_bytes()).await.map_err(io)?;
    s.flush().await.map_err(io)?;
    for _ in 0..8 {
        let head = read_head(s)
            .await
            .map_err(|e| format!("proxy CONNECT failed: {e}"))?;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut res = httparse::Response::new(&mut headers);
        let complete = res.parse(&head).is_ok_and(|s| s.is_complete());
        match res.code.filter(|_| complete) {
            Some(100..=199) => {}
            Some(200..=299) => return Ok(()),
            Some(code) => return Err(format!("the proxy refused CONNECT with HTTP status {code}")),
            None => return Err("the proxy sent a malformed CONNECT reply".into()),
        }
    }
    Err("the proxy sent too many interim replies".into())
}

/// Reads one HTTP/1 response head, including its empty line, and nothing after it.
pub async fn read_head<S: AsyncRead + Unpin>(s: &mut S) -> std::io::Result<Vec<u8>> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= 16 << 10 {
            return Err(std::io::Error::other("response header too large"));
        }
        head.push(s.read_u8().await?);
    }
    Ok(head)
}

pub enum Socks {
    Refused(u8),
    Failed(String),
}

impl From<std::io::Error> for Socks {
    fn from(e: std::io::Error) -> Self {
        Socks::Failed(format!("SOCKS5 exchange failed: {e}"))
    }
}

pub enum SocksDest<'a> {
    Name(&'a str, u16),
    Addr(SocketAddr),
}

/// RFC 1928 CONNECT, with RFC 1929 authentication if credentials are configured.
pub async fn socks_connect<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    p: &Proxy,
    dest: SocksDest<'_>,
) -> Result<(), Socks> {
    let fail = |m: &str| Err(Socks::Failed(m.into()));
    let method = if p.credentials.is_some() { 2 } else { 0 };
    s.write_all(&[5, 1, method]).await?;
    s.flush().await?;
    let mut two = [0; 2];
    s.read_exact(&mut two).await?;
    if two != [5, method] {
        return fail("the SOCKS5 proxy did not accept our authentication method");
    }
    if let Some((u, pw)) = &p.credentials {
        // Lengths were checked when the URL was parsed.
        let req = [
            &[1, u.len() as u8][..],
            u.as_bytes(),
            &[pw.len() as u8],
            pw.as_bytes(),
        ];
        s.write_all(&Zeroizing::new(req.concat())).await?;
        s.flush().await?;
        s.read_exact(&mut two).await?;
        if two != [1, 0] {
            return fail("the SOCKS5 proxy rejected the credentials");
        }
    }
    let mut req = vec![5, 1, 0];
    let port = match dest {
        SocksDest::Name(n, port) => {
            let len = u8::try_from(n.len())
                .map_err(|_| Socks::Failed("the gateway name is too long".into()))?;
            req.extend([3, len]);
            req.extend(n.as_bytes());
            port
        }
        SocksDest::Addr(a) => {
            match a.ip() {
                IpAddr::V4(a) => {
                    req.push(1);
                    req.extend(a.octets());
                }
                IpAddr::V6(a) => {
                    req.push(4);
                    req.extend(a.octets());
                }
            }
            a.port()
        }
    };
    req.extend(port.to_be_bytes());
    s.write_all(&req).await?;
    s.flush().await?;
    let mut head = [0; 4];
    s.read_exact(&mut head).await?;
    if head[0] != 5 || head[2] != 0 {
        return fail("the SOCKS5 proxy sent a malformed reply");
    }
    if head[1] != 0 {
        return Err(Socks::Refused(head[1]));
    }
    let len = match head[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await?.into(),
        _ => return fail("the SOCKS5 proxy sent an unknown address type"),
    };
    let mut bound = vec![0; len + 2];
    s.read_exact(&mut bound).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick(env: &[(&str, &str)], tls: bool, host: &str) -> Res<Option<String>> {
        let (h, p) = parse_authority(host).unwrap();
        let get = |n: &str| {
            env.iter()
                .find(|(k, _)| *k == n)
                .map(|(_, v)| v.to_string())
        };
        select(None, get, tls, &h, p.unwrap_or(443)).map(|r| r.map(|p| format!("{p:?}")))
    }

    #[test]
    fn lookup_order() {
        let p = |n: &str| Some(format!("Http proxy {n}:80"));
        for (env, tls, want) in [
            (&[("http_proxy", "a")][..], true, p("a")),
            (
                &[
                    ("https_proxy", ""),
                    ("HTTPS_PROXY", "b"),
                    ("http_proxy", "a"),
                ],
                true,
                p("b"),
            ),
            (&[("HTTPS_PROXY", "b"), ("https_proxy", "c")], true, p("c")),
            (&[("wss_proxy", "w"), ("https_proxy", "c")], true, p("w")),
            (&[("https_proxy", "c")], false, None),
            (&[("ws_proxy", "w"), ("http_proxy", "a")], false, p("w")),
            (&[("ALL_PROXY", "z"), ("http_proxy", "a")], true, p("a")),
            (
                &[("HTTP_PROXY", "a"), ("REQUEST_METHOD", "GET")],
                false,
                None,
            ),
            (
                &[
                    ("HTTP_PROXY", "a"),
                    ("GATEWAY_INTERFACE", "CGI/1.1"),
                    ("all_proxy", "z"),
                ],
                false,
                p("z"),
            ),
            (
                &[("http_proxy", "a"), ("REQUEST_METHOD", "GET")],
                false,
                p("a"),
            ),
            (
                &[("http_proxy", "a"), ("NO_PROXY", "example.org")],
                true,
                None,
            ),
            (
                &[("http_proxy", "a"), ("no_proxy", ""), ("NO_PROXY", "*")],
                true,
                None,
            ),
            (&[], true, None),
        ] {
            assert_eq!(pick(env, tls, "edge.example.org"), Ok(want), "{env:?}");
        }
        assert!(
            pick(
                &[("https_proxy", "ftp://x"), ("http_proxy", "a")],
                true,
                "h"
            )
            .is_err()
        );
        assert!(
            pick(
                &[("http_proxy", "a"), ("no_proxy", "*,10.0.0.0/33")],
                true,
                "h"
            )
            .is_err()
        );
    }

    #[test]
    fn bypass_rules() {
        for (item, host, want) in [
            ("example.org", "example.org", true),
            ("example.org", "a.EXAMPLE.org.", true),
            (".example.org", "example.org", true),
            ("example.org", "badexample.org", false),
            ("example.org:443", "example.org", true),
            ("example.org:80", "example.org", false),
            ("127.0.0.1", "127.0.0.1", true),
            ("10.0.0.0/8", "10.9.9.9", true),
            ("10.0.0.0/8", "11.0.0.1", false),
            ("0.0.0.0/0", "[::1]", false),
            ("::/0", "[2001:db8::1]", true),
            ("::1", "[::1]", true),
            ("[::1]:443", "[::1]", true),
            ("[::1]:1", "[::1]", false),
            ("10.0.0.0/8", "ten.example", false),
            (" localhost , x", "localhost", true),
        ] {
            let (h, _) = parse_authority(host).unwrap();
            assert_eq!(bypassed(item, &h, 443), Ok(want), "{item} {host}");
        }
    }

    #[test]
    fn explicit_choice() {
        let (h, _) = parse_authority("h.example").unwrap();
        let env = |_: &str| Some("*".to_string());
        let sel =
            |s: &str| select(Some(s), env, true, &h, 443).map(|r| r.map(|p| format!("{p:?}")));
        assert_eq!(sel("direct"), Ok(None));
        assert_eq!(
            sel("socks5h://127.0.0.1:1080"),
            Ok(Some("Socks5h proxy 127.0.0.1:1080".into()))
        );
        for bad in [
            "p.example:1",
            "http://u:p@h",
            "http://h/x",
            "socks4://h",
            "http://",
            "http://::1",
        ] {
            assert!(sel(bad).is_err(), "{bad}");
        }
        let c = Proxy::parse("socks5://a%40b:p%3Aw@h")
            .unwrap()
            .credentials
            .unwrap();
        assert_eq!((c.0.as_str(), c.1.as_str()), ("a@b", "p:w"));
        for bad in [
            "socks5://a@h",
            "http://a%3Ab:c@h",
            "http://a%0a:c@h",
            "http://a%4:c@h",
        ] {
            assert!(Proxy::parse(bad).is_err(), "{bad}");
        }
    }

    #[tokio::test]
    async fn tunnels_keep_early_bytes() {
        let p = Proxy::parse("http://u:p@h").unwrap();
        let mut ep =
            crate::addr::from_authority("edge.example.org", Default::default(), false).unwrap();
        let (mut a, mut b) = tokio::io::duplex(4096);
        b.write_all(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\n\r\nearly")
            .await
            .unwrap();
        http_connect(&mut a, &p, &ep).await.unwrap();
        let mut early = [0; 5];
        a.read_exact(&mut early).await.unwrap();
        assert_eq!(&early, b"early");
        let mut req = [0; 256];
        let n = b.read(&mut req).await.unwrap();
        assert_eq!(
            std::str::from_utf8(&req[..n]).unwrap(),
            "CONNECT edge.example.org:443 HTTP/1.1\r\nHost: edge.example.org:443\r\nAccept: */*\r\nProxy-Authorization: Basic dTpw\r\n\r\n"
        );
        b.write_all(b"HTTP/1.1 407 No\r\n\r\n").await.unwrap();
        ep.user_agent = Some(http::HeaderValue::from_static("x/1"));
        let e = http_connect(&mut a, &p, &ep).await.unwrap_err();
        assert!(e.contains("407"));
        let n = b.read(&mut req).await.unwrap();
        let sent = std::str::from_utf8(&req[..n]).unwrap();
        assert!(sent.contains("\r\nUser-Agent: x/1\r\nAccept: */*\r\n"));
    }

    #[tokio::test]
    async fn socks_exchange() {
        let p = Proxy::parse("socks5h://u:pw@h").unwrap();
        let (mut a, mut b) = tokio::io::duplex(4096);
        b.write_all(&[5, 2, 1, 0, 5, 0, 0, 3, 2, b'x', b'y', 0, 9, b'!'])
            .await
            .unwrap();
        assert!(
            socks_connect(&mut a, &p, SocksDest::Name("e.example", 443))
                .await
                .is_ok()
        );
        assert_eq!(a.read_u8().await.unwrap(), b'!');
        let mut got = [0; 64];
        let n = b.read(&mut got).await.unwrap();
        assert_eq!(
            &got[..n],
            b"\x05\x01\x02\x01\x01u\x02pw\x05\x01\x00\x03\x09e.example\x01\xbb"
        );
        b.write_all(&[5, 0]).await.unwrap(); // method we did not offer
        assert!(matches!(
            socks_connect(&mut a, &p, SocksDest::Name("e", 1)).await,
            Err(Socks::Failed(_))
        ));
    }
}
