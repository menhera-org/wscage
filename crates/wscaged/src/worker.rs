//! The connection worker: opens and seals the records of one authenticated connection and joins
//! its streams to terminals and relays that the manager provides.

use crate::packets::Packets;
use std::collections::HashMap;
use std::io;
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;
use tokio::io::Interest;
use tokio::io::unix::AsyncFd;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{interval, timeout};
use wscage_protocol::driver::{Driver, Stream, StreamTx};
use wscage_protocol::msg::Reason;
use wscage_protocol::mux::{Event, Open, Role};
use wscage_protocol::record::{Channel, Handoff};
use wscage_protocol::secret::Secret;
use wscage_protocol::{MAX_DATA, MAX_WIRE};
use wscaged_linux::{Context as _, Res};
use wscaged_runtime::manager::WorkerStart;
use wscaged_runtime::proto::{End, FromWorker, RELAY_DATA, RELAY_FIN, Refusal, ToWorker};
use zeroize::Zeroizing;

/// Time for the authenticator to deliver the connection.
const HANDOFF: Duration = Duration::from_secs(30);
/// Time for the client to take the last output of a shell.
const LAST_OUTPUT: Duration = Duration::from_secs(10);
const REPORT_TRAFFIC: Duration = Duration::from_secs(2);

pub fn run(s: WorkerStart) -> Res<()> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ctx("start runtime")?;
    let result = rt.block_on(connection(s));
    rt.shutdown_background();
    result
}

async fn connection(s: WorkerStart) -> Res<()> {
    let ctl = Arc::new(Packets::new(s.ctl).ctx("control channel")?);
    let handoff = Packets::new(s.handoff).ctx("handoff channel")?;
    // The connection ends quietly if the client left before the handoff.
    let Ok(got) = timeout(HANDOFF, handoff.recv(144)).await else {
        return Ok(());
    };
    let Some((secrets, mut fds)) = got.ctx("handoff")? else {
        return Ok(());
    };
    let secrets = Zeroizing::new(secrets);
    drop(handoff);
    let h: Handoff = Secret::copy_of(&secrets).ok_or("invalid handoff")?;
    if fds.len() != 1 {
        return Err("invalid handoff".into());
    }
    let channel = Channel::server_from_handoff(&h);
    drop((secrets, h));
    let wire = Arc::new(Packets::new(fds.remove(0)).ctx("message channel")?);

    let (driver, conn, mut opens) = Driver::new(channel, Role::Server, s.limit);
    let (down_tx, down_rx) = mpsc::channel(4);
    let (up_tx, mut up_rx) = mpsc::channel::<Vec<u8>>(4);
    let from = wire.clone();
    let reader = tokio::spawn(async move {
        while let Ok(Some(b)) = from.data(MAX_WIRE).await {
            if down_tx.send(b).await.is_err() {
                return;
            }
        }
    });
    let writer = tokio::spawn(async move {
        while let Some(b) = up_rx.recv().await {
            if wire.send(&b, &[]).await.is_err() {
                return;
            }
        }
    });
    let mut done = tokio::spawn(driver.run(down_rx, up_tx));
    let mut streams: HashMap<u32, mpsc::UnboundedSender<(ToWorker, Vec<OwnedFd>)>> = HashMap::new();
    let result = loop {
        tokio::select! {
            // A lost client is an ordinary end. The manager reclaims everything.
            _ = &mut done => break Ok(()),
            Some((what, stream)) = opens.recv() => {
                streams.retain(|_, s| !s.is_closed());
                let (tx, rx) = mpsc::unbounded_channel();
                streams.insert(stream.tx.id(), tx);
                tokio::spawn(serve(what, stream, rx, ctl.clone()));
            }
            m = ctl.next::<ToWorker>() => match m.ctx("control channel")? {
                None => break Ok(()),
                Some((ToWorker::Drain, _)) => conn.drain(),
                Some((m, fds)) => {
                    let (ToWorker::Opened { channel }
                    | ToWorker::Refused { channel, .. }
                    | ToWorker::Exited { channel, .. }) = m
                    else { continue };
                    if let Some(s) = streams.get(&channel) {
                        let _ = s.send((m, fds));
                    }
                }
            },
        }
    };
    // The driver dropped its sender, so that the writer ends after the last record.
    let _ = timeout(Duration::from_secs(5), writer).await;
    reader.abort();
    result
}

/// One stream, from its request to its end.
async fn serve(
    what: Open,
    stream: Stream,
    news: mpsc::UnboundedReceiver<(ToWorker, Vec<OwnedFd>)>,
    ctl: Arc<Packets>,
) {
    let channel = stream.tx.id();
    let pty = matches!(what, Open::Pty { .. });
    if ctl
        .post(
            &FromWorker::Open {
                channel,
                request: what.into(),
            },
            &[],
        )
        .await
        .is_ok()
    {
        join(pty, stream, news, &ctl).await;
        let _ = ctl.post(&FromWorker::Close { channel }, &[]).await;
    }
}

enum Local {
    Terminal(AsyncFd<OwnedFd>),
    Relay(Packets),
}

#[derive(Default)]
struct Traffic {
    from_client: AtomicU64,
    to_client: AtomicU64,
    /// The shell ended, so that a terminal without users stays that way.
    ended: AtomicBool,
}

enum Item {
    Data(Vec<u8>),
    Fin,
}

async fn join(
    pty: bool,
    stream: Stream,
    mut news: mpsc::UnboundedReceiver<(ToWorker, Vec<OwnedFd>)>,
    ctl: &Packets,
) {
    let Stream { tx, mut rx } = stream;
    let channel = tx.id();
    let fd = loop {
        tokio::select! {
            m = news.recv() => match m {
                Some((ToWorker::Opened { .. }, mut fds)) if fds.len() == 1 => break fds.remove(0),
                Some((ToWorker::Refused { reason, .. }, _)) => return tx.reset(reason.into()),
                _ => return tx.reset(Reason::Setup),
            },
            // Only a cancellation is legal before OPEN_OK.
            ev = rx.recv() => if matches!(ev, None | Some(Event::Reset(_))) { return },
        }
    };
    let local = if pty {
        crate::packets::register(fd).map(Local::Terminal)
    } else {
        Packets::new(fd).map(Local::Relay)
    };
    let Ok(local) = local.map(Arc::new) else {
        return tx.reset(Refusal::Setup.into());
    };
    tx.accept();

    let traffic = Arc::new(Traffic::default());
    // Flow control bounds this queue: credit returns only after a write.
    let (items, queue) = mpsc::unbounded_channel();
    let mut sink = tokio::spawn(sink(local.clone(), queue, tx.clone(), traffic.clone()));
    let mut source = tokio::spawn(source(local.clone(), tx.clone(), traffic.clone()));
    let mut report = interval(REPORT_TRAFFIC);
    let mut reported = (0, 0);
    let mut sink_open = true;
    let mut fin_received = false;
    loop {
        tokio::select! {
            ev = rx.recv() => match ev {
                Some(Event::Data(d)) => { let _ = items.send(Item::Data(d)); }
                Some(Event::Fin) => { fin_received = true; let _ = items.send(Item::Fin); }
                Some(Event::Resize(cols, rows)) => if let Local::Terminal(t) = &*local {
                    let size = rustix::termios::Winsize { ws_col: cols, ws_row: rows, ws_xpixel: 0, ws_ypixel: 0 };
                    let _ = rustix::termios::tcsetwinsize(t.get_ref(), size);
                },
                None | Some(Event::Reset(_)) => break,
                Some(_) => {}
            },
            m = news.recv() => {
                match m {
                    Some((ToWorker::Exited { end, .. }, _)) if pty => {
                        traffic.ended.store(true, Relaxed);
                        finish(&mut source, &tx, end).await;
                    }
                    Some((ToWorker::Refused { reason, .. }, _)) => tx.reset(reason.into()),
                    _ => tx.reset(Reason::Cancelled),
                }
                break;
            }
            r = &mut source => {
                if matches!(r, Ok(Ok(()))) && fin_received {
                    // The relay ends without an error only after it delivered everything.
                    tx.sink_done();
                } else {
                    tx.reset(Reason::Cancelled);
                }
                break;
            }
            r = &mut sink, if sink_open => {
                sink_open = false;
                // A terminal that takes no more input can still produce output.
                if !pty && !matches!(r, Ok(Ok(()))) {
                    tx.reset(Reason::Cancelled);
                    break;
                }
            }
            _ = report.tick() => {
                let now = (traffic.from_client.load(Relaxed), traffic.to_client.load(Relaxed));
                if now != reported {
                    reported = now;
                    let (from_client, to_client) = now;
                    let _ = ctl.post(&FromWorker::Traffic { channel, from_client, to_client }, &[]).await;
                }
            }
        }
    }
    sink.abort();
    source.abort();
}

/// Sends the remaining output before the exit status.
async fn finish(source: &mut JoinHandle<io::Result<()>>, tx: &StreamTx, end: End) {
    match timeout(LAST_OUTPUT, source).await {
        Ok(_) => tx.exit(end.into()),
        Err(_) => tx.reset(Reason::Timeout),
    }
}

async fn sink(
    local: Arc<Local>,
    mut queue: mpsc::UnboundedReceiver<Item>,
    tx: StreamTx,
    traffic: Arc<Traffic>,
) -> io::Result<()> {
    while let Some(item) = queue.recv().await {
        match (&*local, item) {
            (Local::Terminal(t), Item::Data(d)) => {
                let mut at = 0;
                while at < d.len() {
                    at += t
                        .async_io(Interest::WRITABLE, |t| Ok(rustix::io::write(t, &d[at..])?))
                        .await?;
                }
                traffic.from_client.fetch_add(d.len() as u64, Relaxed);
                tx.consumed(d.len());
            }
            (Local::Relay(r), Item::Data(d)) => {
                r.send(&[&[RELAY_DATA], &d[..]].concat(), &[]).await?;
                traffic.from_client.fetch_add(d.len() as u64, Relaxed);
                tx.consumed(d.len());
            }
            (Local::Relay(r), Item::Fin) => return r.send(&[RELAY_FIN], &[]).await,
            (Local::Terminal(_), Item::Fin) => {}
        }
    }
    Ok(())
}

async fn source(local: Arc<Local>, tx: StreamTx, traffic: Arc<Traffic>) -> io::Result<()> {
    let gone = |_| io::Error::from(io::ErrorKind::BrokenPipe);
    match &*local {
        Local::Terminal(t) => loop {
            let mut buf = vec![0; 16 << 10];
            let read = t
                .async_io(Interest::READABLE, |t| {
                    Ok(rustix::io::read(t, &mut buf[..])?)
                })
                .await;
            match read {
                // EIO: no process has the terminal open right now. The shell may open it again.
                Ok(0) | Err(_) if !traffic.ended.load(Relaxed) => {
                    tokio::time::sleep(Duration::from_millis(20)).await
                }
                Ok(0) | Err(_) => return Ok(()),
                Ok(n) => {
                    buf.truncate(n);
                    traffic.to_client.fetch_add(n as u64, Relaxed);
                    tx.write(buf).await.map_err(gone)?;
                }
            }
        },
        Local::Relay(r) => {
            let mut fin = false;
            while let Some(p) = r.data(MAX_DATA + 1).await? {
                match p.split_first() {
                    Some((&RELAY_DATA, d)) if !fin && !d.is_empty() => {
                        traffic.to_client.fetch_add(d.len() as u64, Relaxed);
                        tx.write(d.to_vec()).await.map_err(gone)?;
                    }
                    Some((&RELAY_FIN, [])) if !fin => {
                        fin = true;
                        tx.fin();
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
            if fin {
                Ok(())
            } else {
                Err(io::ErrorKind::ConnectionReset.into())
            }
        }
    }
}
