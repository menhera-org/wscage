//! One authenticated connection, the terminal and relay front ends, and the local broker.
//!
//! The front ends speak a small frame protocol to [`bridge`]. In direct mode an in-process pipe
//! carries it, and with `--mux` the broker's Unix socket does.

use crate::store::{Store, Target, Trust};
use crate::transport::{self, Ws};
use futures_util::{SinkExt as _, StreamExt as _};
use std::io::Write as _;
use std::path::PathBuf;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _};
use tokio::net::{UnixListener, UnixStream};
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::{CloseFrame, frame::coding::CloseCode};
use wscage_protocol::driver::{Conn, Driver, Stream};
use wscage_protocol::handshake::ClientHello;
use wscage_protocol::msg::{Exit, Msg, Reason, valid_term};
use wscage_protocol::mux::{Event, Open, Role};
use wscage_protocol::names::format_uuid;
use wscage_protocol::suite::{PublicKey, SigningKey, hex};

type Res<T> = Result<T, String>;

/// Wait for each handshake answer.
const AUTH: Duration = Duration::from_secs(15);
/// Time to answer the first-use question.
const PROMPT: Duration = Duration::from_secs(60);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FirstUse {
    Refuse,
    Ask,
    Accept,
}

pub struct Session {
    pub conn: Conn,
    /// Ends when the connection does. `Ok` only after an authenticated close.
    pub done: JoinHandle<Res<()>>,
    pub gateway: PublicKey,
}

async fn next_binary(ws: &mut Ws) -> Res<Vec<u8>> {
    let next = async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(b))) => return Ok(b.to_vec()),
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                Some(Ok(Message::Close(_))) | None => {
                    return Err("the gateway closed the connection during authentication; \
                                check that your key is authorized for this profile"
                        .into());
                }
                Some(Ok(_)) => return Err("the gateway sent a message that is not binary".into()),
                Some(Err(e)) => return Err(format!("connection lost during authentication: {e}")),
            }
        }
    };
    tokio::time::timeout(AUTH, next)
        .await
        .map_err(|_| "timed out while authenticating")?
}

/// Applies the pin policy to a key that this exchange has proven.
async fn check_gateway(store: &Store, t: &Target, key: &PublicKey, first: FirstUse) -> Res<()> {
    let uuid = &t.endpoint.uuid;
    match store.trust(uuid, key)? {
        Trust::Pinned => return Ok(()),
        Trust::Refused(why) => return Err(why),
        Trust::Unknown => {}
    }
    let facts = format!(
        "Profile:     {}\nAuthority:   {}\nSuite:       {}\nFingerprint: {}",
        format_uuid(uuid),
        t.endpoint.authority(),
        wscage_protocol::keytext::ALGORITHM,
        key.fingerprint()
    );
    match first {
        FirstUse::Refuse => {
            return Err(format!(
                "no trusted key for this gateway\n{facts}\n\
                 Install its key with 'wscage trust-gateway', or decide on first use with --ask-tofu."
            ));
        }
        FirstUse::Accept => {
            eprintln!("wscage: trusting this gateway on first use without verification\n{facts}")
        }
        FirstUse::Ask => {
            let ask = tokio::task::spawn_blocking(move || ask_tty(&facts));
            // A late answer is ignored: the process exits after this error.
            let yes = tokio::time::timeout(PROMPT, ask)
                .await
                .map_err(|_| "no answer; the gateway was not trusted")?;
            if !yes.map_err(|e| e.to_string())?? {
                return Err("the gateway was not trusted".into());
            }
        }
    }
    store.pin(uuid, key)
}

fn ask_tty(facts: &str) -> Res<bool> {
    use std::io::BufRead as _;
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty");
    let mut tty = tty.map_err(|e| format!("--ask-tofu needs a controlling terminal: {e}"))?;
    let io = |e: std::io::Error| format!("cannot use the terminal: {e}");
    write!(
        tty,
        "This gateway is unknown.\n{facts}\nTrust this key from now on? Type 'yes': "
    )
    .map_err(io)?;
    let mut line = String::new();
    std::io::BufReader::new(tty)
        .read_line(&mut line)
        .map_err(io)?;
    Ok(line.trim_end() == "yes")
}

/// Connects, authenticates both sides and starts the record driver.
pub async fn connect(
    store: &Store,
    t: &Target,
    key: &SigningKey,
    route: Option<&crate::proxy::Proxy>,
    first: FirstUse,
) -> Res<Session> {
    let ca_file = t.ca_file.as_deref();
    let mut ws = transport::connect(&t.endpoint, route, t.http, t.system_roots, ca_file).await?;
    let auth = |e: wscage_protocol::Error| format!("the gateway failed authentication: {e}");
    let send = |e: tokio_tungstenite::tungstenite::Error| {
        format!("connection lost during authentication: {e}")
    };

    let (st, hello) = ClientHello::start(t.endpoint.uuid);
    ws.send(Message::Binary(hello.into())).await.map_err(send)?;
    let st = st
        .server_hello(&next_binary(&mut ws).await?)
        .map_err(auth)?;
    let st = st
        .server_proof(&next_binary(&mut ws).await?)
        .map_err(auth)?;
    let gateway = st.gateway.clone();
    check_gateway(store, t, &gateway, first).await?;
    let (st, proof) = st.prove(key).map_err(auth)?;
    ws.send(Message::Binary(proof.into())).await.map_err(send)?;
    let (channel, limit, confirm) = st.accept(&next_binary(&mut ws).await?).map_err(auth)?;
    ws.send(Message::Binary(confirm.into()))
        .await
        .map_err(send)?;

    let (driver, conn, _) = Driver::new(channel, Role::Client, limit);
    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(4);
    let (down_tx, down_rx) = mpsc::channel(4);
    let (mut sink, mut source) = ws.split();
    let reader = tokio::spawn(async move {
        while let Some(Ok(m)) = source.next().await {
            match m {
                Message::Binary(b) => {
                    if down_tx.send(b.to_vec()).await.is_err() {
                        break;
                    }
                }
                Message::Ping(_) | Message::Pong(_) => {}
                // Text is a protocol violation. A close has no authority of its own.
                _ => break,
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(b) = up_rx.recv().await {
            if sink.send(Message::Binary(b.into())).await.is_err() {
                return;
            }
        }
        let close = CloseFrame {
            code: CloseCode::Normal,
            reason: "".into(),
        };
        let _ = sink.send(Message::Close(Some(close))).await;
    });
    let done = tokio::spawn(async move {
        let r = driver.run(down_rx, up_tx).await;
        // The driver dropped its sender, so that the writer now flushes and closes.
        let _ = tokio::time::timeout(Duration::from_secs(5), writer).await;
        reader.abort();
        r.map_err(|e| e.to_string())
    });
    Ok(Session {
        conn,
        done,
        gateway,
    })
}

// ---- local frames ----

const DATA: u8 = 0;
const FIN: u8 = 1;
const RESIZE: u8 = 2;
const CANCEL: u8 = 3;
const FLUSHED: u8 = 4;
const OPENED: u8 = 5;
const EXITED: u8 = 6;
const FAILED: u8 = 7;
/// First frame of an attachment: the scope, then an encoded OPEN message.
const ATTACH: u8 = 8;
const MAX_FRAME: usize = 64 << 10;

async fn put<W: AsyncWrite + Unpin>(w: &mut W, kind: u8, body: &[u8]) -> std::io::Result<()> {
    let mut head = [kind, 0, 0, 0, 0];
    head[1..].copy_from_slice(&(body.len() as u32).to_be_bytes());
    w.write_all(&head).await?;
    w.write_all(body).await?;
    w.flush().await
}

/// `None` at the end of the pipe.
async fn get<R: AsyncRead + Unpin>(r: &mut R) -> Option<(u8, Vec<u8>)> {
    let kind = r.read_u8().await.ok()?;
    let len = r.read_u32().await.ok()? as usize;
    if len > MAX_FRAME {
        return None;
    }
    let mut body = vec![0; len];
    r.read_exact(&mut body).await.ok()?;
    Some((kind, body))
}

/// Connects one remote stream to one front end. Returns when either is finished.
async fn bridge(stream: Stream, local: impl AsyncRead + AsyncWrite + Send + 'static) {
    let (mut r, mut w) = tokio::io::split(local);
    let Stream { tx, mut rx } = stream;
    let up = tx.clone();
    let mut input = tokio::spawn(async move {
        while let Some((kind, body)) = get(&mut r).await {
            match kind {
                DATA => {
                    if up.write(body).await.is_err() {
                        return;
                    }
                }
                FIN => up.fin(),
                RESIZE if body.len() == 4 => up.resize(
                    u16::from_be_bytes([body[0], body[1]]),
                    u16::from_be_bytes([body[2], body[3]]),
                ),
                FLUSHED => up.sink_done(),
                _ => break,
            }
        }
        // For a stream that already finished, this has no effect.
        up.reset(Reason::Cancelled);
    });
    let output = async {
        while let Some(ev) = rx.recv().await {
            let (n, r) = match ev {
                Event::Opened => (0, put(&mut w, OPENED, &[]).await),
                Event::Data(d) => (d.len(), put(&mut w, DATA, &d).await),
                Event::Fin => (0, put(&mut w, FIN, &[]).await),
                Event::Exit(Exit::Status(v)) => (0, put(&mut w, EXITED, &[0, v]).await),
                Event::Exit(Exit::Signal(v)) => (0, put(&mut w, EXITED, &[1, v]).await),
                Event::Reset(r) => return put(&mut w, FAILED, r.to_string().as_bytes()).await,
                Event::Open(_) | Event::Resize(..) => (0, Ok(())),
            };
            r?;
            if n > 0 {
                tx.consumed(n);
            }
        }
        put(&mut w, FAILED, b"the connection to the gateway was lost").await
    };
    tokio::select! {
        _ = output => input.abort(),
        _ = &mut input => {}
    }
}

/// Opens a stream in this process and returns the front end's side of the pipe.
pub async fn open_direct(
    s: &Session,
    what: Open,
) -> Res<impl AsyncRead + AsyncWrite + Send + use<>> {
    let stream = s
        .conn
        .open(what)
        .await
        .ok_or("the connection to the gateway was lost")?;
    let (ours, theirs) = tokio::io::duplex(MAX_FRAME);
    tokio::spawn(bridge(stream, theirs));
    Ok(ours)
}

// ---- front ends ----

/// Waits for the remote shell or target.
async fn opened<R: AsyncRead + Unpin>(r: &mut R) -> Res<()> {
    match get(r).await {
        Some((OPENED, _)) => Ok(()),
        Some((FAILED, why)) => Err(format!(
            "the gateway did not open the stream: {}",
            String::from_utf8_lossy(&why)
        )),
        _ => Err("the connection was lost".into()),
    }
}

/// Restores the terminal on every way out of [`terminal`].
struct Raw(rustix::termios::Termios);

impl Raw {
    fn enter() -> Res<Raw> {
        let fail = |e: rustix::io::Errno| format!("cannot configure the terminal: {e}");
        let stdin = std::io::stdin();
        let saved = rustix::termios::tcgetattr(&stdin).map_err(fail)?;
        let mut raw = saved.clone();
        raw.make_raw();
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Drain, &raw)
            .map_err(fail)?;
        Ok(Raw(saved))
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let _ = rustix::termios::tcsetattr(
            std::io::stdin(),
            rustix::termios::OptionalActions::Drain,
            &self.0,
        );
    }
}

fn window() -> (u16, u16) {
    match rustix::termios::tcgetwinsize(std::io::stdin()) {
        Ok(w) if w.ws_col > 0 && w.ws_row > 0 => (w.ws_col.min(4096), w.ws_row.min(4096)),
        _ => (80, 24),
    }
}

pub fn open_pty() -> Open {
    let term = std::env::var("TERM")
        .ok()
        .filter(|t| valid_term(t))
        .unwrap_or_else(|| "xterm".into());
    let (cols, rows) = window();
    Open::Pty { term, cols, rows }
}

/// Reads frames in a task of its own, because [`get`] loses bytes if it is dropped halfway.
fn frames(mut r: impl AsyncRead + Unpin + Send + 'static) -> mpsc::Receiver<(u8, Vec<u8>)> {
    let (tx, rx) = mpsc::channel(1);
    tokio::spawn(async move {
        while let Some(f) = get(&mut r).await {
            if tx.send(f).await.is_err() {
                return;
            }
        }
    });
    rx
}

/// Runs the interactive terminal. Returns the process exit status.
pub async fn terminal(link: impl AsyncRead + AsyncWrite + Send + 'static) -> Res<u8> {
    let (mut r, mut w) = tokio::io::split(link);
    opened(&mut r).await?;
    let sig = |k| signal(k).map_err(|e| format!("cannot handle signals: {e}"));
    let (mut winch, mut term, mut hup, mut int) = (
        sig(SignalKind::window_change())?,
        sig(SignalKind::terminate())?,
        sig(SignalKind::hangup())?,
        sig(SignalKind::interrupt())?,
    );
    let _raw = if rustix::termios::isatty(std::io::stdin()) {
        Some(Raw::enter()?)
    } else {
        None
    };
    // The window may have changed since the request.
    let resize = || {
        let (c, r) = window();
        [c.to_be_bytes(), r.to_be_bytes()].concat()
    };
    let _ = put(&mut w, RESIZE, &resize()).await;
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut frames = frames(r);
    let (input_tx, mut input) = mpsc::channel::<Vec<u8>>(1);
    tokio::spawn(async move {
        let mut buf = vec![0; 16 << 10];
        while let Ok(n @ 1..) = stdin.read(&mut buf).await {
            if input_tx.send(buf[..n].to_vec()).await.is_err() {
                return;
            }
        }
    });
    let mut input_open = true;
    loop {
        tokio::select! {
            f = frames.recv() => match f {
                Some((DATA, d)) => {
                    let out = async { stdout.write_all(&d).await?; stdout.flush().await };
                    out.await.map_err(|e| format!("cannot write to the terminal: {e}"))?;
                }
                Some((EXITED, v)) if v.len() == 2 => {
                    let _ = put(&mut w, FLUSHED, &[]).await;
                    return Ok(if v[0] == 0 { v[1] } else { 128 + v[1] });
                }
                Some((FAILED, why)) => return Err(format!("the terminal ended: {}", String::from_utf8_lossy(&why))),
                Some(_) => {}
                None => return Err("the connection was lost".into()),
            },
            i = input.recv(), if input_open => match i {
                // End of input ends the shell the way a terminal user would.
                None => { input_open = false; let _ = put(&mut w, DATA, &[4]).await; }
                Some(d) => { let _ = put(&mut w, DATA, &d).await; }
            },
            _ = winch.recv() => { let _ = put(&mut w, RESIZE, &resize()).await; }
            _ = term.recv() => return cancelled(&mut w).await,
            _ = hup.recv() => return cancelled(&mut w).await,
            _ = int.recv() => return cancelled(&mut w).await,
        }
    }
}

async fn cancelled<W: AsyncWrite + Unpin>(w: &mut W) -> Res<u8> {
    let _ = put(w, CANCEL, &[]).await;
    Err("cancelled by a signal".into())
}

/// Relays stdin and stdout. Only the byte stream touches stdout.
pub async fn relay(link: impl AsyncRead + AsyncWrite + Send + 'static) -> Res<()> {
    let (mut r, mut w) = tokio::io::split(link);
    opened(&mut r).await?;
    let (ctl_tx, mut ctl) = mpsc::channel::<(u8, Vec<u8>)>(1);
    let stdin_tx = ctl_tx.clone();
    tokio::spawn(async move {
        let mut stdin = tokio::io::stdin();
        let mut buf = vec![0; 32 << 10];
        loop {
            let f = match stdin.read(&mut buf).await {
                Ok(0) => (FIN, vec![]),
                Ok(n) => (DATA, buf[..n].to_vec()),
                Err(_) => (CANCEL, vec![]),
            };
            let last = f.0 != DATA;
            if stdin_tx.send(f).await.is_err() || last {
                return;
            }
        }
    });
    let (sent_tx, mut sent) = tokio::sync::oneshot::channel();
    let writer = tokio::spawn(async move {
        let mut fin = Some(sent_tx);
        while let Some((kind, body)) = ctl.recv().await {
            if put(&mut w, kind, &body).await.is_err() {
                return;
            }
            if kind == FIN
                && let Some(f) = fin.take()
            {
                let _ = f.send(());
            }
        }
        // Keep the pipe open for the other direction.
        std::future::pending::<()>().await;
    });
    let mut stdout = tokio::io::stdout();
    let mut frames = frames(r);
    let mut finished = false;
    let mut fin_sent = false;
    let sig = |k| signal(k).map_err(|e| format!("cannot handle signals: {e}"));
    let (mut term, mut hup, mut int) = (
        sig(SignalKind::terminate())?,
        sig(SignalKind::hangup())?,
        sig(SignalKind::interrupt())?,
    );
    let mut out = true;
    let result = loop {
        if finished && fin_sent {
            break Ok(());
        }
        tokio::select! {
            f = frames.recv() => match f {
                Some((DATA, d)) if out => {
                    if stdout.write_all(&d).await.is_err() || stdout.flush().await.is_err() {
                        break Err("cannot write to stdout".into());
                    }
                }
                Some((FIN, _)) => {
                    let _ = ctl_tx.send((FLUSHED, vec![])).await;
                    // Closing the descriptor tells the local reader; dropping Tokio's handle does not.
                    let _ = rustix::stdio::dup2_stdout(std::fs::File::open("/dev/null").map_err(|e| e.to_string())?);
                    out = false;
                    finished = true;
                }
                Some((FAILED, why)) => break Err(format!("the relay ended: {}", String::from_utf8_lossy(&why))),
                Some(_) => {}
                None => break Err("the connection was lost".into()),
            },
            _ = &mut sent, if !fin_sent => fin_sent = true,
            _ = term.recv() => break Err("cancelled by a signal".into()),
            _ = hup.recv() => break Err("cancelled by a signal".into()),
            _ = int.recv() => break Err("cancelled by a signal".into()),
        }
    };
    writer.abort();
    result
}

// ---- broker ----

/// Everything that an attachment must agree on with the live broker.
pub fn scope(
    t: &Target,
    key: &SigningKey,
    route: Option<&crate::proxy::Proxy>,
) -> (String, String) {
    let e = &t.endpoint;
    let public = format!(
        "{}://{}{} {} {:?} {} {}",
        if e.tls { "wss" } else { "ws" },
        e.authority(),
        e.target,
        format_uuid(&e.uuid),
        t.http,
        t.identity,
        route.map_or("direct".into(), |p| format!("{p:?}")),
    );
    let full = format!(
        "{public} {} {:?} {} {}",
        key.public().fingerprint(),
        t.system_roots.then(transport::env_roots),
        t.ca_file
            .as_ref()
            .map_or(String::new(), |p| p.display().to_string()),
        route.map_or(String::new(), |p| p.credential_id()),
    );
    (public, full)
}

/// Named after the public part only, so that no credential leaves a trace on disk.
fn socket_path(store: &Store, public: &str) -> Res<PathBuf> {
    use sha2::Digest as _;
    let id = hex(&sha2::Sha256::digest(public.as_bytes())[..12]);
    Ok(store.private_dir("run")?.join(format!("{id}.sock")))
}

fn same_user(s: &UnixStream) -> bool {
    s.peer_cred()
        .is_ok_and(|c| c.uid() == rustix::process::geteuid().as_raw())
}

/// Attaches to a running broker. Never starts one and never falls back to a new connection.
pub async fn attach(store: &Store, scope: &(String, String), what: Open) -> Res<UnixStream> {
    let path = socket_path(store, &scope.0)?;
    let mut s = UnixStream::connect(&path)
        .await
        .map_err(|_| "no matching 'wscage mux' is running for this gateway, identity and route")?;
    if !same_user(&s) {
        return Err("the broker belongs to another user".into());
    }
    let open = match what {
        Open::Pty { term, cols, rows } => Msg::OpenPty {
            id: 1,
            term,
            cols,
            rows,
        },
        Open::Tcp { dest, port } => Msg::OpenTcp { id: 1, dest, port },
    };
    let body = [
        &(scope.1.len() as u32).to_be_bytes()[..],
        scope.1.as_bytes(),
        &open.encode(),
    ]
    .concat();
    put(&mut s, ATTACH, &body)
        .await
        .map_err(|e| format!("cannot reach the broker: {e}"))?;
    Ok(s)
}

/// Serves attachments until the connection ends or a signal arrives.
pub async fn broker(
    store: &Store,
    t: &Target,
    session: Session,
    scope: (String, String),
) -> Res<()> {
    let path = socket_path(store, &scope.0)?;
    if UnixStream::connect(&path).await.is_ok() {
        return Err("a matching 'wscage mux' is already running".into());
    }
    let _ = std::fs::remove_file(&path);
    // The directory is 0700, so that nobody else can reach the socket before chmod.
    let listener =
        UnixListener::bind(&path).map_err(|e| format!("cannot create the broker socket: {e}"))?;
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| e.to_string())?;
    eprintln!("wscage: ready; attach with --mux");
    let Session {
        conn,
        mut done,
        gateway,
    } = session;
    let sig = |k| signal(k).map_err(|e| format!("cannot handle signals: {e}"));
    let (mut term, mut int) = (sig(SignalKind::terminate())?, sig(SignalKind::interrupt())?);
    let mut pin_check = tokio::time::interval(Duration::from_secs(30));
    let result = loop {
        tokio::select! {
            r = &mut done => break r.map_err(|e| e.to_string()).and_then(|r| r),
            _ = term.recv() => { conn.drain(); break finish(&mut done).await; }
            _ = int.recv() => { conn.drain(); break finish(&mut done).await; }
            _ = pin_check.tick() => {
                if store.trust(&t.endpoint.uuid, &gateway) != Ok(Trust::Pinned) {
                    done.abort();
                    break Err("the gateway pin is no longer valid".into());
                }
            }
            s = listener.accept() => {
                let Ok((s, _)) = s else { continue };
                if same_user(&s) {
                    tokio::spawn(serve_attachment(s, conn.clone(), scope.1.clone()));
                }
            }
        }
    };
    let _ = std::fs::remove_file(&path);
    result
}

async fn serve_attachment(mut s: UnixStream, conn: Conn, scope: String) {
    let refuse = |why: &'static str| why.as_bytes();
    let first = tokio::time::timeout(Duration::from_secs(5), get(&mut s)).await;
    let Ok(Some((ATTACH, body))) = first else {
        return;
    };
    let parsed = body.split_at_checked(4).and_then(|(n, rest)| {
        let n = u32::from_be_bytes(n.try_into().ok()?) as usize;
        let (theirs, open) = rest.split_at_checked(n)?;
        Some((theirs == scope.as_bytes(), Msg::decode(open).ok()?))
    });
    let what = match parsed {
        Some((
            true,
            Msg::OpenPty {
                term, cols, rows, ..
            },
        )) => Open::Pty { term, cols, rows },
        Some((true, Msg::OpenTcp { dest, port, .. })) => Open::Tcp { dest, port },
        Some((false, _)) => {
            let _ = put(
                &mut s,
                FAILED,
                refuse(
                    "the running broker uses a different key, TLS trust setting or proxy credentials",
                ),
            )
            .await;
            return;
        }
        _ => return,
    };
    match conn.open(what).await {
        Some(stream) => bridge(stream, s).await,
        None => {
            let _ = put(
                &mut s,
                FAILED,
                refuse("the connection takes no more streams"),
            )
            .await;
        }
    }
}

/// Waits briefly for the authenticated close.
pub async fn finish(done: &mut JoinHandle<Res<()>>) -> Res<()> {
    match tokio::time::timeout(Duration::from_secs(5), &mut *done).await {
        Ok(r) => r.map_err(|e| e.to_string())?,
        Err(_) => {
            done.abort();
            Err("the gateway did not confirm the close".into())
        }
    }
}
