//! Opens the outer WebSocket: route, TLS and the three HTTP versions. Nothing learned here has
//! any authority over identities, pins or profiles.

use crate::addr::{Endpoint, Host};
use crate::proxy::{self, Proxy, Scheme, Socks, SocksDest};
use crate::store::HttpVersion;
use bytes::{Buf as _, Bytes};
use rustls::pki_types::pem::PemObject as _;
use rustls::pki_types::{CertificateDer, ServerName};
use std::cell::Cell;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, DuplexStream};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use wscage_protocol::{MAX_WIRE, SUBPROTOCOL};

type Res<T> = Result<T, String>;
pub type Ws = WebSocketStream<Box<dyn Io>>;

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Covers DNS, the proxy, TLS and the WebSocket opening.
const DEADLINE: Duration = Duration::from_secs(10);
const WEBSOCKET: &str = "opening the WebSocket to the gateway through the proxy";

/// Files and directories that the environment selects as the system's store.
pub fn env_roots() -> Vec<PathBuf> {
    let get = |n| std::env::var_os(n).unwrap_or_default();
    let mut paths: Vec<PathBuf> = std::env::split_paths(&get("SSL_CERT_DIR")).collect();
    paths.push(get("SSL_CERT_FILE").into());
    paths.push(get("REQUESTS_CA_BUNDLE").into());
    paths.retain(|p| !p.as_os_str().is_empty());
    paths
}

/// `system` replaces the built-in roots with the environment's certificates or else the system's
/// store. A `ca_file` adds to any of them.
fn roots(system: bool, ca_file: Option<&Path>) -> Res<rustls::RootCertStore> {
    use rustls_native_certs::{load_certs_from_paths, load_native_certs};
    let mut roots = rustls::RootCertStore::empty();
    if system {
        let env = env_roots();
        let found: Vec<_> = if env.is_empty() {
            vec![load_native_certs()]
        } else {
            let load = |p: &PathBuf| match p.is_dir() {
                true => load_certs_from_paths(None, Some(p)),
                false => load_certs_from_paths(Some(p), None),
            };
            env.iter().map(load).collect()
        };
        let mut why = None;
        for f in found {
            roots.add_parsable_certificates(f.certs);
            why = why.or(f.errors.into_iter().next());
        }
        if roots.is_empty() {
            // Never fall back to the built-in roots.
            let from = if env.is_empty() {
                "the system's trust store"
            } else {
                "SSL_CERT_FILE, SSL_CERT_DIR or REQUESTS_CA_BUNDLE"
            };
            let why = why.map_or(String::new(), |e| format!(": {e}"));
            return Err(format!("no usable certificate in {from}{why}"));
        }
    } else {
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    }
    if let Some(p) = ca_file {
        let fail = |e: &dyn std::fmt::Display| format!("cannot load ca_file {}: {e}", p.display());
        for cert in CertificateDer::pem_file_iter(p).map_err(|e| fail(&e))? {
            roots
                .add(cert.map_err(|e| fail(&e))?)
                .map_err(|e| fail(&e))?;
        }
    }
    Ok(roots)
}

fn tls_config(system_roots: bool, ca_file: Option<&Path>) -> Res<rustls::ClientConfig> {
    let roots = roots(system_roots, ca_file)?;
    // DECISION(2026-12-29): the outer TLS uses ring. Why: it cross-compiles to every musl target
    //   with only a C compiler, and the native protocol supplies the post-quantum protection.
    //   Rejected: aws-lc-rs (needs CMake and more target support).
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    Ok(rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth())
}

pub async fn connect(
    ep: &Endpoint,
    route: Option<&Proxy>,
    version: HttpVersion,
    system_roots: bool,
    ca_file: Option<&Path>,
) -> Res<Ws> {
    if version == HttpVersion::H3 && route.is_some() {
        return Err("HTTP/3 cannot use a forward proxy".into());
    }
    // What is happening now. With a proxy, several parties can fail with the same symptom.
    let stage = Cell::new("preparing the connection");
    let dial = async {
        let tunnel = || tunnel(ep, route, system_roots, &stage);
        if !ep.tls {
            let s = tunnel().await?;
            stage.set(WEBSOCKET);
            return http1(s, ep).await;
        }
        let tls = tls_config(system_roots, ca_file)?;
        let start_tls = async |tls, alpn: &[&[u8]]| {
            let s = tunnel().await?;
            stage.set("negotiating TLS with the gateway through the proxy");
            let s = handshake_tls(s, &ep.host, tls, alpn).await?;
            stage.set(WEBSOCKET);
            Ok::<_, String>(s)
        };
        match version {
            HttpVersion::H3 => http3(ep, tls).await,
            HttpVersion::Http1 => http1(start_tls(tls, &[b"http/1.1"]).await?.0, ep).await,
            HttpVersion::H2 => match start_tls(tls, &[b"h2"]).await? {
                (s, true) => http2(s, ep)
                    .await?
                    .ok_or("the gateway does not support WebSocket over HTTP/2".into()),
                _ => Err("the gateway did not negotiate HTTP/2".into()),
            },
            HttpVersion::Auto => {
                let (s, h2) = start_tls(tls.clone(), &[b"h2", b"http/1.1"]).await?;
                if !h2 {
                    return http1(s, ep).await;
                }
                match http2(s, ep).await? {
                    Some(ws) => Ok(ws),
                    // Nothing was submitted yet, so that a second connection repeats nothing.
                    None => http1(start_tls(tls, &[b"http/1.1"]).await?.0, ep).await,
                }
            }
        }
    };
    let result = tokio::time::timeout(DEADLINE, dial).await;
    let Some(p) = route else {
        return result.map_err(|_| format!("timed out while connecting to {}", ep.authority()))?;
    };
    result
        .unwrap_or_else(|_| Err(format!("timed out after {} seconds", DEADLINE.as_secs())))
        .map_err(|e| format!("{p:?}: failed while {}: {e}", stage.get()))
}

async fn resolve(host: &Host, port: u16) -> Res<Vec<SocketAddr>> {
    match host {
        Host::Ip(a) => Ok(vec![(*a, port).into()]),
        Host::Dns(n) => {
            let found = tokio::net::lookup_host((n.as_str(), port)).await;
            let mut out: Vec<SocketAddr> = Vec::new();
            for a in found.map_err(|e| format!("cannot resolve {n}: {e}"))? {
                if !out.contains(&a) {
                    out.push(a);
                }
            }
            if out.is_empty() {
                Err(format!("{n} has no address"))
            } else {
                Ok(out)
            }
        }
    }
}

async fn tcp(host: &Host, port: u16) -> Res<TcpStream> {
    let mut last = String::new();
    for a in resolve(host, port).await? {
        match TcpStream::connect(a).await {
            Ok(s) => {
                let _ = s.set_nodelay(true);
                return Ok(s);
            }
            Err(e) => last = format!("cannot connect to {host}:{port}: {e}"),
        }
    }
    Err(last)
}

/// A byte stream to the gateway's TCP port, through the selected proxy if there is one.
async fn tunnel(
    ep: &Endpoint,
    route: Option<&Proxy>,
    system_roots: bool,
    stage: &Cell<&'static str>,
) -> Res<Box<dyn Io>> {
    const PROXY: &str = "connecting to the proxy";
    const REQUEST: &str = "asking the proxy for a tunnel to the gateway";
    let Some(p) = route else {
        return Ok(Box::new(tcp(&ep.host, ep.port).await?));
    };
    match p.scheme {
        Scheme::Http | Scheme::Https => {
            stage.set(PROXY);
            let mut s: Box<dyn Io> = Box::new(tcp(&p.host, p.port).await?);
            if p.scheme == Scheme::Https {
                stage.set("negotiating TLS with the proxy");
                // The gateway's private CA has no say over the proxy.
                let tls = tls_config(system_roots, None)?;
                s = handshake_tls(s, &p.host, tls, &[b"http/1.1"]).await?.0;
            }
            stage.set(REQUEST);
            proxy::http_connect(&mut s, p, ep).await?;
            Ok(s)
        }
        Scheme::Socks5 | Scheme::Socks5h => {
            stage.set("resolving the gateway name locally");
            let dests: Vec<SocksDest> = match &ep.host {
                Host::Dns(n) if p.scheme == Scheme::Socks5h => vec![SocksDest::Name(n, ep.port)],
                host => resolve(host, ep.port)
                    .await?
                    .into_iter()
                    .map(SocksDest::Addr)
                    .collect(),
            };
            let mut last = String::new();
            for d in dests {
                stage.set(PROXY);
                let mut s = tcp(&p.host, p.port).await?;
                stage.set(REQUEST);
                match proxy::socks_connect(&mut s, p, d).await {
                    Ok(()) => return Ok(Box::new(s)),
                    Err(Socks::Failed(e)) => return Err(e),
                    Err(Socks::Refused(code)) => {
                        last = format!(
                            "the SOCKS5 proxy refused the connection with reply code {code}"
                        );
                        // Only an unreachable address is worth another one.
                        if !matches!(code, 3 | 4) {
                            break;
                        }
                    }
                }
            }
            Err(last)
        }
    }
}

/// Returns the stream and whether HTTP/2 was negotiated.
async fn handshake_tls(
    s: Box<dyn Io>,
    host: &Host,
    mut config: rustls::ClientConfig,
    alpn: &[&[u8]],
) -> Res<(Box<dyn Io>, bool)> {
    config.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    // For an address, rustls verifies the IP identity and omits SNI.
    let name = match host {
        Host::Ip(a) => ServerName::IpAddress((*a).into()),
        Host::Dns(n) => ServerName::try_from(n.clone()).map_err(|_| "invalid TLS server name")?,
    };
    let s = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, s)
        .await;
    let s = s.map_err(|e| format!("TLS with {host} failed: {e}"))?;
    let h2 = s.get_ref().1.alpn_protocol() == Some(b"h2");
    Ok((Box::new(s), h2))
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(MAX_WIRE))
        .max_frame_size(Some(MAX_WIRE))
}

async fn websocket(io: Box<dyn Io>) -> Ws {
    WebSocketStream::from_raw_socket(io, Role::Client, Some(ws_config())).await
}

/// RFC 6455 opening. Written by hand because a URL library would normalize the target.
async fn http1(mut s: Box<dyn Io>, ep: &Endpoint) -> Res<Ws> {
    let key = generate_key();
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\n{}Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {SUBPROTOCOL}\r\n\r\n",
        ep.target,
        ep.http_authority(),
        ep.header_lines()
    );
    let io = |e: std::io::Error| format!("WebSocket opening failed: {e}");
    s.write_all(req.as_bytes()).await.map_err(io)?;
    s.flush().await.map_err(io)?;
    let head = proxy::read_head(&mut s).await.map_err(io)?;
    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut res = httparse::Response::new(&mut headers);
    if !res.parse(&head).is_ok_and(|s| s.is_complete()) {
        return Err("the gateway sent a malformed HTTP response".into());
    }
    let code = res.code.unwrap_or(0);
    if code != 101 {
        return Err(refused(code));
    }
    // Exactly one value per header, so that a repeated one cannot hide a different answer.
    let get = |name: &str| {
        let mut found = res
            .headers
            .iter()
            .filter(|h| h.name.eq_ignore_ascii_case(name));
        let first = found.next().and_then(|h| std::str::from_utf8(h.value).ok());
        first.filter(|_| found.next().is_none())
    };
    let ok = get("upgrade").is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && get("connection").is_some_and(|v| {
            v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
        && get("sec-websocket-accept") == Some(&derive_accept_key(key.as_bytes()))
        && get("sec-websocket-protocol") == Some(SUBPROTOCOL)
        && !res
            .headers
            .iter()
            .any(|h| h.name.eq_ignore_ascii_case("sec-websocket-extensions"));
    if !ok {
        return Err("the gateway sent an invalid WebSocket upgrade".into());
    }
    Ok(websocket(s).await)
}

fn refused(code: u16) -> String {
    format!("the gateway refused the WebSocket with HTTP status {code}")
}

fn extended_connect(ep: &Endpoint) -> Res<http::request::Builder> {
    let uri = http::Uri::builder()
        .scheme("https")
        .authority(ep.http_authority())
        .path_and_query(ep.target.as_str())
        .build()
        .map_err(|_| "the gateway address cannot be expressed as an HTTP request")?;
    let mut req = http::Request::builder()
        .method(http::Method::CONNECT)
        // Becomes `:authority`, which replaces the Host header (RFC 9113, section 8.3.1).
        .uri(uri)
        .header("accept", "*/*")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-protocol", SUBPROTOCOL);
    if let Some(v) = &ep.user_agent {
        req = req.header("user-agent", v);
    }
    Ok(req)
}

fn check_response<T>(res: &http::Response<T>) -> Res<()> {
    if res.status() != 200 {
        return Err(refused(res.status().as_u16()));
    }
    let h = res.headers();
    let proto = h
        .get("sec-websocket-protocol")
        .is_some_and(|p| p == SUBPROTOCOL);
    if !proto || h.contains_key("sec-websocket-extensions") {
        return Err("the gateway sent an invalid WebSocket response".into());
    }
    Ok(())
}

/// RFC 8441. `None` means that the server does not offer Extended CONNECT.
async fn http2(s: Box<dyn Io>, ep: &Endpoint) -> Res<Option<Ws>> {
    let fail = |e: h2::Error| format!("HTTP/2 failed: {e}");
    let (send, mut conn) = h2::client::handshake(s).await.map_err(fail)?;
    let mut ping = conn.ping_pong().expect("first use of this connection");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    // The server's SETTINGS precede its answer to our PING.
    ping.ping(h2::Ping::opaque()).await.map_err(fail)?;
    let mut send = send.ready().await.map_err(fail)?;
    if !send.is_extended_connect_protocol_enabled() {
        return Ok(None);
    }
    let req = extended_connect(ep)?
        .extension(h2::ext::Protocol::from_static("websocket"))
        .body(())
        .map_err(|e| e.to_string())?;
    let (res, mut tx) = send.send_request(req, false).map_err(fail)?;
    let res = res.await.map_err(fail)?;
    check_response(&res)?;
    let mut rx = res.into_body();
    let (ours, theirs) = tokio::io::duplex(MAX_WIRE);
    let (mut from_ws, mut to_ws) = tokio::io::split(theirs);
    tokio::spawn(async move {
        while let Some(Ok(b)) = rx.data().await {
            let n = b.len();
            if to_ws.write_all(&b).await.is_err() {
                break;
            }
            let _ = rx.flow_control().release_capacity(n);
        }
        let _ = to_ws.shutdown().await;
    });
    tokio::spawn(async move {
        // Dropping `send` too early would let the connection close.
        let _keep = send;
        let mut buf = vec![0; 16 << 10];
        while let Ok(n @ 1..) = from_ws.read(&mut buf).await {
            let mut data = Bytes::copy_from_slice(&buf[..n]);
            while !data.is_empty() {
                tx.reserve_capacity(data.len());
                match std::future::poll_fn(|cx| tx.poll_capacity(cx)).await {
                    Some(Ok(n)) => {
                        let n = n.min(data.len());
                        if n > 0 && tx.send_data(data.split_to(n), false).is_err() {
                            return;
                        }
                    }
                    _ => return,
                }
            }
        }
        let _ = tx.send_data(Bytes::new(), true);
    });
    Ok(Some(websocket(Box::new(ours)).await))
}

/// RFC 9220.
async fn http3(ep: &Endpoint, mut tls: rustls::ClientConfig) -> Res<Ws> {
    use h3::ConnectionState as _;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto =
        quinn::crypto::rustls::QuicClientConfig::try_from(tls).map_err(|e| e.to_string())?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    let mut t = quinn::TransportConfig::default();
    t.keep_alive_interval(Some(Duration::from_secs(10)));
    config.transport_config(Arc::new(t));
    let mut last = String::new();
    let mut quic = None;
    for a in resolve(&ep.host, ep.port).await? {
        let local: SocketAddr = match a.ip() {
            IpAddr::V4(_) => (std::net::Ipv4Addr::UNSPECIFIED, 0).into(),
            IpAddr::V6(_) => (std::net::Ipv6Addr::UNSPECIFIED, 0).into(),
        };
        let endpoint =
            quinn::Endpoint::client(local).map_err(|e| format!("cannot open a UDP socket: {e}"))?;
        let name = match &ep.host {
            Host::Ip(a) => a.to_string(),
            Host::Dns(n) => n.clone(),
        };
        let conn = endpoint
            .connect_with(config.clone(), a, &name)
            .map_err(|e| e.to_string())?;
        match conn.await {
            Ok(c) => {
                quic = Some((endpoint, c));
                break;
            }
            Err(e) => last = format!("QUIC with {} failed: {e}", ep.authority()),
        }
    }
    let (endpoint, conn) = quic.ok_or(last)?;
    let fail = |e: &dyn std::fmt::Display| format!("HTTP/3 failed: {e}");
    let (mut driver, mut send) = h3::client::builder()
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(conn))
        .await
        .map_err(|e| fail(&e))?;
    tokio::spawn(async move {
        let _ = std::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    // SETTINGS travel on their own stream and have no notification.
    for _ in 0..200 {
        if send.settings().enable_extended_connect() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if !send.settings().enable_extended_connect() {
        return Err("the gateway does not support WebSocket over HTTP/3".into());
    }
    let req = extended_connect(ep)?
        .extension(h3::ext::Protocol::WEBSOCKET)
        .body(())
        .map_err(|e| e.to_string())?;
    let mut stream = send.send_request(req).await.map_err(|e| fail(&e))?;
    let res = stream.recv_response().await.map_err(|e| fail(&e))?;
    check_response(&res)?;
    let (mut tx, mut rx) = stream.split();
    let (ours, theirs): (DuplexStream, DuplexStream) = tokio::io::duplex(MAX_WIRE);
    let (mut from_ws, mut to_ws) = tokio::io::split(theirs);
    tokio::spawn(async move {
        while let Ok(Some(mut b)) = rx.recv_data().await {
            let b = b.copy_to_bytes(b.remaining());
            if to_ws.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = to_ws.shutdown().await;
    });
    tokio::spawn(async move {
        let mut buf = vec![0; 16 << 10];
        while let Ok(n @ 1..) = from_ws.read(&mut buf).await {
            if tx
                .send_data(Bytes::copy_from_slice(&buf[..n]))
                .await
                .is_err()
            {
                return;
            }
        }
        let _ = tx.finish().await;
        // Let the last frames leave before the connection handles drop.
        endpoint.wait_idle().await;
        drop(send);
    });
    Ok(websocket(Box::new(ours)).await)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs itself again for each case, because environment variables select the system's store.
    #[test]
    fn root_selection() {
        const VARS: [&str; 3] = ["SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "SSL_CERT_DIR"];
        if let Ok(want) = std::env::var("WSCAGE_TEST_ROOTS") {
            let want: usize = want.parse().unwrap();
            assert_eq!(roots(true, None).map_or(0, |r| r.len()), want);
            // Without the option, the environment changes nothing.
            let built_in = webpki_roots::TLS_SERVER_ROOTS;
            assert_eq!(roots(false, None).unwrap().roots, built_in);
            let more = roots(false, Some(Path::new("a"))).unwrap();
            assert_eq!(more.len(), built_in.len() + 1);
            return;
        }
        let dir = std::env::temp_dir().join(format!("wscage-roots-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("empty")).unwrap();
        for name in ["a", "b"] {
            let key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec![name.into()]).unwrap();
            std::fs::write(dir.join(name), cert.self_signed(&key).unwrap().pem()).unwrap();
        }
        for (values, want) in [
            (["a", "", ""], "1"),
            (["", "b", ""], "1"),
            (["", ".", ""], "2"),
            (["", "", "."], "2"),
            (["a", "b", ""], "2"),
            (["a", "missing", ""], "1"),
            (["missing", "", ""], "0"),
            (["", "", "empty"], "0"),
        ] {
            let mut run = std::process::Command::new(std::env::current_exe().unwrap());
            run.args(["--exact", "transport::tests::root_selection"])
                .current_dir(&dir)
                .env("WSCAGE_TEST_ROOTS", want)
                .envs(VARS.into_iter().zip(values));
            let out = run.output().unwrap();
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                out.status.success() && text.contains("1 passed"),
                "{values:?}: {text}"
            );
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn request_headers() {
        let u = "6d725cab-d0e2-4a53-81f7-2985417b6140@h.example:8443";
        let mut ep = crate::addr::parse_direct(u, false).unwrap();
        for agent in [None, Some("x/1 (y)")] {
            ep.user_agent = agent.map(http::HeaderValue::from_static);
            let (ours, mut theirs) = tokio::io::duplex(4096);
            let read = async {
                let head = proxy::read_head(&mut theirs).await.unwrap();
                drop(theirs);
                String::from_utf8(head).unwrap()
            };
            let (_, head) = tokio::join!(http1(Box::new(ours), &ep), read);
            let sent = |name: &str| head.lines().find_map(|l| l.strip_prefix(name));
            assert_eq!(sent("Host: "), Some("h.example:8443"));
            assert_eq!(sent("Accept: "), Some("*/*"));
            assert_eq!(sent("User-Agent: "), agent);
            let req = extended_connect(&ep).unwrap().body(()).unwrap();
            let sent = |name: &str| req.headers().get(name).map(|v| v.to_str().unwrap());
            assert_eq!(req.uri().authority().unwrap(), "h.example:8443");
            assert_eq!(sent("accept"), Some("*/*"));
            assert_eq!(sent("user-agent"), agent);
        }
    }

    /// Each fake proxy reads once per answer, sends it and closes at the end.
    #[tokio::test]
    async fn proxy_errors_name_the_stage() {
        const OK: &[u8] = b"HTTP/1.1 200 OK\r\n\r\n";
        const U: &str = "6d725cab-d0e2-4a53-81f7-2985417b6140";
        for (scheme, tls, answers, want) in [
            ("https", true, &[][..], "negotiating TLS with the proxy: "),
            (
                "http",
                true,
                &[&b"HTTP/1.1 403 No\r\n\r\n"[..]],
                "asking the proxy for a tunnel to the gateway: the proxy refused CONNECT with HTTP status 403",
            ),
            (
                "socks5h",
                true,
                &[&[5, 0], &[5, 5, 0, 1]],
                "asking the proxy for a tunnel to the gateway: the SOCKS5 proxy refused",
            ),
            (
                "http",
                true,
                &[OK],
                "negotiating TLS with the gateway through the proxy: ",
            ),
            (
                "http",
                false,
                &[OK, b"HTTP/1.1 502 Bad\r\n\r\n"],
                "opening the WebSocket to the gateway through the proxy: the gateway refused",
            ),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let ep = crate::addr::parse_direct(&format!("{U}@gw.invalid"), !tls).unwrap();
            let url = format!("{scheme}://127.0.0.1:{port}");
            let p = proxy::select(Some(&url), |_| None, tls, &ep.host, ep.port).unwrap();
            let answer = async {
                let mut s = listener.accept().await.unwrap().0;
                let mut buf = [0; 4096];
                for a in answers {
                    let _ = s.read(&mut buf).await;
                    s.write_all(a).await.unwrap();
                }
                let _ = s.read(&mut buf).await;
            };
            let dial = connect(&ep, p.as_ref(), HttpVersion::Http1, false, None);
            let e = tokio::join!(dial, answer).0.err().unwrap();
            assert!(e.contains(&format!("{port}: failed while {want}")), "{e}");

            drop(listener);
            let dial = connect(&ep, p.as_ref(), HttpVersion::Http1, false, None);
            let e = dial.await.err().unwrap();
            assert!(e.contains("failed while connecting to the proxy: "), "{e}");
        }
    }
}
