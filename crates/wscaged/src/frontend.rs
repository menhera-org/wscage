//! The network-facing process of one ingress: TLS, three HTTP versions and WebSocket framing. It
//! holds no wscage key and passes binary messages on without looking into them.

use crate::packets::Packets;
use crate::routes::{Action, Limiter, Reply, Site, Uuid, Version};
use crate::tls::{self, Tls};
use bytes::{Buf as _, Bytes};
use futures_util::{SinkExt as _, StreamExt as _};
use std::net::{IpAddr, SocketAddr};
use std::os::fd::OwnedFd;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::timeout;
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, Role, WebSocketConfig};
use wscage_protocol::{MAX_WIRE, PROTOCOL, SUBPROTOCOL};
use wscaged_linux::{Context as _, Res, ipc};
use wscaged_runtime::manager::FrontendStart;
use wscaged_runtime::proto::{Begin, FromFrontend, ToFrontend};
use wscaged_runtime::role::log;

/// For the TLS handshake and for each request head.
const HEAD: Duration = Duration::from_secs(10);
/// For a transport without any WebSocket or request.
const IDLE: Duration = Duration::from_secs(60);
const STUCK: Duration = Duration::from_secs(60);
const MAX_HEAD: usize = 16 << 10;
const MAX_TRANSPORTS: usize = 2048;
/// QUIC connections beyond this number have to prove their address first.
const UNVERIFIED_QUIC: usize = 256;
const MAX_REQUESTS: u32 = 32;

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

struct Shared {
    site: RwLock<Site>,
    tls: RwLock<Option<Tls>>,
    auth: RwLock<Option<Arc<Packets>>>,
    /// For status and metrics, and for WebSockets.
    limits: std::sync::Mutex<(Limiter, Limiter)>,
    transports: Arc<Semaphore>,
}

/// A request of any version, reduced to what the routes need.
struct Request<'a> {
    version: Version,
    peer: IpAddr,
    method: &'a str,
    target: &'a str,
    /// The request asks for a WebSocket.
    opening: bool,
    /// That request is complete and correct.
    valid: bool,
}

impl Shared {
    fn route(&self, r: &Request<'_>) -> Result<Uuid, Reply> {
        let site = self.site.read().expect("not poisoned");
        let mut limits = self.limits.lock().expect("not poisoned");
        let mut reply = match site.handle(r.version, r.method, r.target, r.opening) {
            Action::Open(_) if !r.valid => Reply::error(400),
            Action::Open(u) if site.admits(&u) && limits.1.take(r.peer, Instant::now()) => {
                return Ok(u);
            }
            Action::Open(_) => Reply::error(503),
            Action::Reply(p) if p.status == 200 && !limits.0.take(r.peer, Instant::now()) => {
                Reply::error(429)
            }
            Action::Reply(p) => p,
        };
        // Unknown paths must not reveal anything about this server.
        if reply.status != 404 && self.tls.read().expect("not poisoned").is_some() {
            reply
                .headers
                .push(("alt-svc", format!("h3=\":{}\"; ma=3600", site.port)));
        }
        Err(reply)
    }

    /// Announces a WebSocket to the authenticator and returns our end of its message channel.
    async fn begin(&self, uuid: Uuid, peer: IpAddr) -> Option<Packets> {
        let auth = self.auth.read().expect("not poisoned").clone()?;
        let (ours, theirs) = ipc::pair().ok()?;
        timeout(HEAD, auth.post(&Begin { uuid, peer }, &[theirs]))
            .await
            .ok()?
            .ok()?;
        Packets::new(ours).ok()
    }
}

pub fn run(s: FrontendStart) -> Res<()> {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .ctx("start runtime")?;
    let result = rt.block_on(serve(s));
    rt.shutdown_background();
    result
}

async fn serve(s: FrontendStart) -> Res<()> {
    let ctl = Packets::new(s.ctl).ctx("control channel")?;
    let mut sockets = Some((s.tcp, s.udp));
    let mut candidate: Option<(Site, Option<Tls>)> = None;
    let mut active: Option<(Arc<Shared>, Option<quinn::Endpoint>)> = None;
    while let Some((m, mut fds)) = ctl.next::<ToFrontend>().await.ctx("control channel")? {
        match (m, &active) {
            (ToFrontend::Prepare, _) => {
                let r = prepare(fds).map(|c| {
                    let fingerprint = c.1.as_ref().map(|t| t.fingerprint.clone());
                    candidate = Some(c);
                    fingerprint
                });
                ctl.post(&FromFrontend::Prepared(r), &[])
                    .await
                    .ctx("control channel")?;
            }
            (ToFrontend::Commit, Some((shared, quic))) => {
                let (site, tls) = candidate.take().ok_or("commit without a candidate")?;
                if let (Some(q), Some(t)) = (quic, &tls) {
                    q.set_server_config(Some(t.quic.clone()));
                }
                *shared.tls.write().expect("not poisoned") = tls;
                *shared.site.write().expect("not poisoned") = site;
            }
            (ToFrontend::Commit, None) => {
                let (site, tls) = candidate.take().ok_or("commit without a candidate")?;
                let (tcp, udp) = sockets.take().ok_or("the listeners are gone")?;
                active = Some(start(site, tls, tcp, udp)?);
                ctl.post(&FromFrontend::Ready, &[])
                    .await
                    .ctx("control channel")?;
            }
            (ToFrontend::Abort, _) => candidate = None,
            (ToFrontend::Counters, Some((shared, _))) => {
                let list = ipc::read_blob(fds.pop().ok_or("the manager sent no counters")?)?;
                shared.site.write().expect("not poisoned").update(list);
            }
            (ToFrontend::Authenticator, Some((shared, _))) => {
                let fd = fds.pop().ok_or("the manager sent no channel")?;
                let channel = Packets::new(fd).ctx("authentication channel")?;
                *shared.auth.write().expect("not poisoned") = Some(Arc::new(channel));
            }
            _ => return Err("unexpected message from the manager".into()),
        }
    }
    Ok(())
}

fn prepare(fds: Vec<OwnedFd>) -> Res<(Site, Option<Tls>)> {
    let mut fds = fds.into_iter();
    let site = Site::new(ipc::read_blob(
        fds.next().ok_or("the manager sent no site")?,
    )?)?;
    let tls = match (fds.next(), fds.next()) {
        (Some(chain), Some(key)) => Some(tls::load(chain, key)?),
        _ => None,
    };
    Ok((site, tls))
}

fn start(
    site: Site,
    tls: Option<Tls>,
    tcp: OwnedFd,
    udp: Option<OwnedFd>,
) -> Res<(Arc<Shared>, Option<quinn::Endpoint>)> {
    if tls.is_some() != udp.is_some() {
        return Err("TLS credentials and the UDP socket belong together".into());
    }
    let tcp = std::net::TcpListener::from(tcp);
    tcp.set_nonblocking(true).ctx("listener")?;
    let tcp = TcpListener::from_std(tcp).ctx("listener")?;
    let quic = match (&tls, udp) {
        (Some(t), Some(udp)) => {
            let (config, runtime) = (
                quinn::EndpointConfig::default(),
                Arc::new(quinn::TokioRuntime),
            );
            Some(
                quinn::Endpoint::new(config, Some(t.quic.clone()), udp.into(), runtime)
                    .ctx("QUIC")?,
            )
        }
        _ => None,
    };
    let shared = Arc::new(Shared {
        site: RwLock::new(site),
        tls: RwLock::new(tls),
        auth: RwLock::new(None),
        limits: std::sync::Mutex::new((Limiter::new(10.0, 60.0), Limiter::new(5.0, 60.0))),
        transports: Arc::new(Semaphore::new(MAX_TRANSPORTS)),
    });
    tokio::spawn(accept_tcp(shared.clone(), tcp));
    if let Some(q) = &quic {
        tokio::spawn(accept_quic(shared.clone(), q.clone()));
    }
    Ok((shared, quic))
}

async fn accept_tcp(shared: Arc<Shared>, listener: TcpListener) {
    loop {
        let Ok(permit) = shared.transports.clone().acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((s, peer)) => {
                let shared = shared.clone();
                tokio::spawn(async move { transport(shared, s, peer, permit).await });
            }
            // Out of descriptors, or a client that is gone already.
            Err(e) => {
                log("accept-failed", &[("error", &e)]);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn transport(
    shared: Arc<Shared>,
    s: TcpStream,
    peer: SocketAddr,
    _permit: OwnedSemaphorePermit,
) {
    let _ = s.set_nodelay(true);
    let peer = peer.ip().to_canonical();
    let tls = shared
        .tls
        .read()
        .expect("not poisoned")
        .as_ref()
        .map(|t| t.tcp.clone());
    let Some(tls) = tls else {
        return http1(&shared, Box::new(s), peer).await;
    };
    let Ok(Ok(s)) = timeout(HEAD, tokio_rustls::TlsAcceptor::from(tls).accept(s)).await else {
        return;
    };
    match s.get_ref().1.alpn_protocol() {
        Some(b"h2") => http2(&shared, Box::new(s), peer).await,
        _ => http1(&shared, Box::new(s), peer).await,
    }
}

// ---- WebSocket ----

async fn websocket(io: impl Io, data: Packets) {
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_WIRE))
        .max_frame_size(Some(MAX_WIRE));
    let ws = WebSocketStream::from_raw_socket(io, Role::Server, Some(config)).await;
    let (mut sink, mut source) = ws.split();
    let up = async {
        while let Some(Ok(m)) = source.next().await {
            match m {
                // An empty packet would look like the end of the channel.
                Message::Binary(b) if !b.is_empty() => {
                    if !matches!(timeout(STUCK, data.send(&b, &[])).await, Ok(Ok(()))) {
                        return;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return,
            }
        }
    };
    let down = async {
        while let Ok(Some(b)) = data.data(MAX_WIRE).await {
            if !matches!(
                timeout(STUCK, sink.send(Message::Binary(b.into()))).await,
                Ok(Ok(()))
            ) {
                return;
            }
        }
        let close = CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        };
        let _ = timeout(HEAD, sink.send(Message::Close(Some(close)))).await;
    };
    tokio::select! {
        () = up => {}
        () = down => {}
    }
}

// ---- HTTP/1.1 ----

/// Reads up to the end of a request head. `None` on timeout, end or excess.
async fn read_head(s: &mut Box<dyn Io>, buf: &mut Vec<u8>) -> Option<usize> {
    let now = tokio::time::Instant::now;
    let mut end = now() + if buf.is_empty() { IDLE } else { HEAD };
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return Some(i + 4);
        }
        // The preface of HTTP/2 ends like a request head, so that it needs no special case.
        if buf.len() >= MAX_HEAD {
            return None;
        }
        let idle = buf.is_empty();
        let n = tokio::time::timeout_at(end, s.read_buf(buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        if idle {
            end = now() + HEAD;
        }
    }
}

async fn respond(s: &mut Box<dyn Io>, r: Reply, head_only: bool, close: bool) -> Option<()> {
    let reason = http::StatusCode::from_u16(r.status)
        .ok()?
        .canonical_reason()
        .unwrap_or("");
    let mut out = format!(
        "HTTP/1.1 {} {reason}\r\ncontent-length: {}\r\n",
        r.status,
        r.body.len()
    );
    for (k, v) in &r.headers {
        // RFC 9110 requires both options in one field value.
        if *k != "connection" {
            out += &format!("{k}: {v}\r\n");
        }
    }
    let upgrade = r.headers.iter().any(|(k, _)| *k == "connection");
    match (upgrade, close) {
        (true, true) => out += "connection: Upgrade, close\r\n",
        (true, false) => out += "connection: Upgrade\r\n",
        (false, true) => out += "connection: close\r\n",
        (false, false) => {}
    }
    out += "\r\n";
    let mut out = out.into_bytes();
    if !head_only {
        out.extend(&r.body);
    }
    let write = async {
        s.write_all(&out).await?;
        s.flush().await
    };
    timeout(HEAD, write).await.ok()?.ok()
}

/// The path of an origin-form or absolute-form target.
fn origin_form(target: &str) -> &str {
    let rest = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"));
    rest.map_or(target, |r| r.find('/').map_or("", |i| &r[i..]))
}

fn has_token(values: &[&[u8]], token: &str) -> bool {
    let mut list = values
        .iter()
        .filter_map(|v| std::str::from_utf8(v).ok())
        .flat_map(|v| v.split(','));
    list.any(|t| t.trim().eq_ignore_ascii_case(token))
}

/// Selects one of the offered subprotocols. Clients up to 0.1.1 offer only the second name.
fn subprotocol(offers: &[&[u8]]) -> Option<&'static str> {
    [SUBPROTOCOL, PROTOCOL]
        .into_iter()
        .find(|p| has_token(offers, p))
}

fn is_websocket_key(k: &[u8]) -> bool {
    // 16 bytes in canonical padded Base64: 22 digits, the last one with four zero bits.
    k.len() == 24
        && k.ends_with(b"==")
        && k[..22]
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
        && matches!(k[21], b'A' | b'Q' | b'g' | b'w')
}

async fn http1(shared: &Shared, mut s: Box<dyn Io>, peer: IpAddr) {
    let _ = http1_requests(shared, &mut s, peer).await;
    let _ = timeout(Duration::from_secs(1), s.shutdown()).await;
}

async fn http1_requests(shared: &Shared, s: &mut Box<dyn Io>, peer: IpAddr) -> Option<()> {
    let mut buf = Vec::new();
    loop {
        let end = read_head(s, &mut buf).await?;
        let head: Vec<u8> = buf.drain(..end).collect();
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut headers);
        match req.parse(&head) {
            Ok(httparse::Status::Complete(_)) if req.version == Some(1) => {}
            Ok(httparse::Status::Complete(_)) | Err(httparse::Error::Version) => {
                return respond(s, Reply::error(505), false, true).await;
            }
            _ => return respond(s, Reply::error(400), false, true).await,
        }
        let all = |name: &str| -> Vec<&[u8]> {
            req.headers
                .iter()
                .filter(|h| h.name.eq_ignore_ascii_case(name))
                .map(|h| h.value)
                .collect()
        };
        if all("host").len() != 1 {
            return respond(s, Reply::error(400), false, true).await;
        }
        let body = !all("transfer-encoding").is_empty()
            || all("content-length").iter().any(|v| *v != b"0");
        let connection = all("connection");
        let key = all("sec-websocket-key");
        let upgrade = has_token(&all("upgrade"), "websocket");
        let selected = subprotocol(&all("sec-websocket-protocol"));
        let valid = upgrade
            && has_token(&connection, "upgrade")
            && matches!(&key[..], [k] if is_websocket_key(k))
            && all("sec-websocket-version") == [b"13"]
            && selected.is_some()
            && !body;
        let method = req.method.unwrap_or_default();
        let request = Request {
            version: Version::Http1,
            peer,
            method,
            target: origin_form(req.path.unwrap_or_default()),
            opening: upgrade || !key.is_empty(),
            valid,
        };
        match shared.route(&request) {
            Ok(uuid) => {
                // The client must wait for our answer before it sends frames.
                let Some(data) = shared.begin(uuid, peer).await.filter(|_| buf.is_empty()) else {
                    return respond(s, Reply::error(503), false, true).await;
                };
                let selected = selected?;
                let accept = derive_accept_key(key[0]);
                let head = format!(
                    "HTTP/1.1 101 Switching Protocols\r\nupgrade: websocket\r\nconnection: Upgrade\r\n\
                     sec-websocket-accept: {accept}\r\nsec-websocket-protocol: {selected}\r\n\r\n"
                );
                s.write_all(head.as_bytes()).await.ok()?;
                s.flush().await.ok()?;
                websocket(s, data).await;
                return Some(());
            }
            Err(reply) => {
                // An unread body would be taken for the next request.
                let close = body || has_token(&connection, "close");
                respond(s, reply, method == "HEAD", close).await?;
                if close {
                    return Some(());
                }
            }
        }
    }
}

// ---- HTTP/2 and HTTP/3 ----

/// Applies the routes to a request with `:method`, `:path` and, for a WebSocket, `:protocol`.
/// Returns the profile and the selected subprotocol.
fn multiplexed<B>(
    shared: &Shared,
    peer: IpAddr,
    r: &http::Request<B>,
    protocol: Option<&str>,
) -> Result<(Uuid, &'static str), Reply> {
    let h = r.headers();
    let one = |name: &str| {
        let mut v = h.get_all(name).iter();
        v.next()
            .filter(|_| v.next().is_none())
            .map(|v| v.as_bytes())
    };
    let offers: Vec<&[u8]> = h
        .get_all("sec-websocket-protocol")
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    let forbidden = [
        "connection",
        "upgrade",
        "sec-websocket-key",
        "sec-websocket-accept",
    ];
    let opening = protocol == Some("websocket");
    let selected = subprotocol(&offers);
    let uuid = shared.route(&Request {
        version: Version::Multiplexed,
        peer,
        method: r.method().as_str(),
        target: r.uri().path_and_query().map_or("", |p| p.as_str()),
        opening,
        valid: opening
            && r.uri().scheme_str() == Some("https")
            && one("sec-websocket-version") == Some(b"13")
            && selected.is_some()
            && !forbidden.iter().any(|f| h.contains_key(*f)),
    })?;
    Ok((uuid, selected.ok_or_else(|| Reply::error(400))?))
}

fn response(r: &Reply) -> http::Response<()> {
    let mut b = http::Response::builder()
        .status(r.status)
        .header("content-length", r.body.len());
    for (k, v) in &r.headers {
        b = b.header(*k, v);
    }
    b.body(()).expect("constant names and plain values")
}

fn opened(selected: &str) -> http::Response<()> {
    http::Response::builder()
        .header("sec-websocket-protocol", selected)
        .body(())
        .expect("constant")
}

/// Counts what keeps a transport from being idle.
struct Busy(Arc<AtomicUsize>);

impl Busy {
    fn new(n: &Arc<AtomicUsize>) -> Busy {
        n.fetch_add(1, Relaxed);
        Busy(n.clone())
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Relaxed);
    }
}

async fn http2(shared: &Arc<Shared>, s: Box<dyn Io>, peer: IpAddr) {
    let mut b = h2::server::Builder::new();
    b.enable_connect_protocol()
        .max_concurrent_streams(MAX_REQUESTS)
        .max_header_list_size(MAX_HEAD as u32);
    let Ok(Ok(mut conn)) = timeout(HEAD, b.handshake::<_, Bytes>(s)).await else {
        return;
    };
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        match timeout(IDLE, conn.accept()).await {
            Ok(Some(Ok((req, respond)))) => {
                let (shared, busy) = (shared.clone(), Busy::new(&busy));
                tokio::spawn(async move {
                    let _busy = busy;
                    http2_request(&shared, req, respond, peer).await
                });
            }
            Ok(_) => return,
            Err(_) if busy.load(Relaxed) > 0 => {}
            Err(_) => return,
        }
    }
}

async fn http2_request(
    shared: &Shared,
    req: http::Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    peer: IpAddr,
) -> Option<()> {
    let protocol = req
        .extensions()
        .get::<h2::ext::Protocol>()
        .map(|p| p.as_str().to_string());
    let head_only = req.method() == http::Method::HEAD;
    let answer = |respond: &mut h2::server::SendResponse<Bytes>, r: Reply| {
        let empty = head_only || r.body.is_empty();
        let mut tx = respond.send_response(response(&r), empty).ok()?;
        if !empty {
            tx.send_data(r.body.into(), true).ok()?;
        }
        Some(())
    };
    let (uuid, selected) = match multiplexed(shared, peer, &req, protocol.as_deref()) {
        Ok(u) => u,
        Err(r) => return answer(&mut respond, r),
    };
    let Some(data) = shared.begin(uuid, peer).await else {
        return answer(&mut respond, Reply::error(503));
    };
    let mut tx = respond.send_response(opened(selected), false).ok()?;
    let mut rx = req.into_body();
    let (ours, theirs) = tokio::io::duplex(MAX_WIRE);
    let (mut from_ws, mut to_ws) = tokio::io::split(theirs);
    let up = async {
        while let Some(Ok(b)) = rx.data().await {
            if to_ws.write_all(&b).await.is_err() {
                break;
            }
            let _ = rx.flow_control().release_capacity(b.len());
        }
        let _ = to_ws.shutdown().await;
    };
    let down = async {
        let mut buf = vec![0; 16 << 10];
        while let Ok(n @ 1..) = from_ws.read(&mut buf).await {
            let mut data = Bytes::copy_from_slice(&buf[..n]);
            while !data.is_empty() {
                tx.reserve_capacity(data.len());
                let Some(Ok(n)) = std::future::poll_fn(|cx| tx.poll_capacity(cx)).await else {
                    return;
                };
                let n = n.min(data.len());
                if n > 0 && tx.send_data(data.split_to(n), false).is_err() {
                    return;
                }
            }
        }
        let _ = tx.send_data(Bytes::new(), true);
    };
    let ws = websocket(ours, data);
    pump(up, down, ws).await;
    Some(())
}

/// Runs a WebSocket until it ends and its last bytes are on their way.
async fn pump(
    up: impl Future<Output = ()>,
    down: impl Future<Output = ()>,
    ws: impl Future<Output = ()>,
) {
    tokio::pin!(up, down);
    tokio::pin!(ws);
    let mut up_done = false;
    loop {
        tokio::select! {
            () = &mut ws => break,
            () = &mut up, if !up_done => up_done = true,
            // The peer reset the stream.
            () = &mut down => return,
        }
    }
    let _ = timeout(HEAD, down).await;
}

async fn accept_quic(shared: Arc<Shared>, endpoint: quinn::Endpoint) {
    while let Some(incoming) = endpoint.accept().await {
        if endpoint.open_connections() > UNVERIFIED_QUIC && !incoming.remote_address_validated() {
            let _ = incoming.retry();
            continue;
        }
        let Ok(permit) = shared.transports.clone().try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let shared = shared.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let peer = incoming.remote_address().ip().to_canonical();
            let Ok(Ok(conn)) = timeout(HEAD, async { incoming.await }).await else {
                return;
            };
            http3(&shared, conn, peer).await;
        });
    }
}

async fn http3(shared: &Arc<Shared>, quic: quinn::Connection, peer: IpAddr) {
    let mut b = h3::server::builder();
    b.enable_extended_connect(true)
        .max_field_section_size(MAX_HEAD as u64);
    let build = b.build::<_, Bytes>(h3_quinn::Connection::new(quic));
    let Ok(Ok(mut conn)) = timeout(HEAD, build).await else {
        return;
    };
    let busy = Arc::new(AtomicUsize::new(0));
    loop {
        match timeout(IDLE, conn.accept()).await {
            Ok(Ok(Some(resolver))) => {
                let (shared, busy) = (shared.clone(), Busy::new(&busy));
                tokio::spawn(async move {
                    let _busy = busy;
                    let Ok(Ok((req, stream))) = timeout(HEAD, resolver.resolve_request()).await
                    else {
                        return;
                    };
                    http3_request(&shared, req, stream, peer).await;
                });
            }
            Ok(_) => return,
            Err(_) if busy.load(Relaxed) > 0 => {}
            Err(_) => return,
        }
    }
}

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn http3_request(
    shared: &Shared,
    req: http::Request<()>,
    mut s: H3Stream,
    peer: IpAddr,
) -> Option<()> {
    let websocket_protocol =
        req.extensions().get::<h3::ext::Protocol>() == Some(&h3::ext::Protocol::WEBSOCKET);
    let head_only = req.method() == http::Method::HEAD;
    let opened_data = match multiplexed(
        shared,
        peer,
        &req,
        websocket_protocol.then_some("websocket"),
    ) {
        Ok((uuid, selected)) => shared
            .begin(uuid, peer)
            .await
            .map(|data| (data, selected))
            .ok_or_else(|| Reply::error(503)),
        Err(r) => Err(r),
    };
    let (data, selected) = match opened_data {
        Ok(d) => d,
        Err(r) => {
            s.send_response(response(&r)).await.ok()?;
            if !head_only {
                s.send_data(r.body.into()).await.ok()?;
            }
            return s.finish().await.ok();
        }
    };
    s.send_response(opened(selected)).await.ok()?;
    let (mut tx, mut rx) = s.split();
    let (ours, theirs) = tokio::io::duplex(MAX_WIRE);
    let (mut from_ws, mut to_ws) = tokio::io::split(theirs);
    let up = async {
        while let Ok(Some(mut b)) = rx.recv_data().await {
            let b = b.copy_to_bytes(b.remaining());
            if to_ws.write_all(&b).await.is_err() {
                break;
            }
        }
        let _ = to_ws.shutdown().await;
    };
    let down = async {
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
    };
    pump(up, down, websocket(ours, data)).await;
    Some(())
}
