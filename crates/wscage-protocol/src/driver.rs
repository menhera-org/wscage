//! Drives one authenticated connection on Tokio: a single task owns both traffic states and the
//! stream table, and exchanges complete binary messages with the transport over bounded queues.

use crate::msg::{Exit, Msg, Reason};
use crate::mux::{Event, Mux, Open, Role};
use crate::record::Channel;
use crate::{Error, Result, WINDOW};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::time::Instant;

/// Longest time that the transport may refuse our output.
const STUCK_WRITE: Duration = Duration::from_secs(60);
/// Bytes queued per stream before its writer waits.
const WRITE_QUEUE: usize = WINDOW as usize;

enum Cmd {
    Open(Open, oneshot::Sender<Option<Stream>>),
    Accept(u32),
    Write(u32, Vec<u8>),
    Fin(u32),
    Exit(u32, Exit),
    Reset(u32, Reason),
    Resize(u32, u16, u16),
    Consumed(u32, usize),
    SinkDone(u32),
    Drain,
}

/// The sending half of a stream, and its controls.
#[derive(Clone)]
pub struct StreamTx {
    id: u32,
    cmd: mpsc::UnboundedSender<Cmd>,
    room: Arc<Semaphore>,
}

/// The receiving half. `None` means that the connection is gone.
pub type StreamRx = mpsc::UnboundedReceiver<Event>;

pub struct Stream {
    pub tx: StreamTx,
    pub rx: StreamRx,
}

impl StreamTx {
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Waits for queue space. Fails if the stream or connection is gone.
    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        for chunk in data.chunks(WRITE_QUEUE) {
            let permit = self.room.acquire_many(chunk.len() as u32).await;
            permit.map_err(|_| Error::Truncated)?.forget();
            self.send(Cmd::Write(self.id, chunk.to_vec()));
        }
        Ok(())
    }

    fn send(&self, c: Cmd) {
        // A closed queue means that the connection ended, which the receiving half reports.
        let _ = self.cmd.send(c);
    }

    pub fn accept(&self) {
        self.send(Cmd::Accept(self.id));
    }
    pub fn fin(&self) {
        self.send(Cmd::Fin(self.id));
    }
    pub fn exit(&self, e: Exit) {
        self.send(Cmd::Exit(self.id, e));
    }
    pub fn reset(&self, r: Reason) {
        self.send(Cmd::Reset(self.id, r));
    }
    pub fn resize(&self, cols: u16, rows: u16) {
        self.send(Cmd::Resize(self.id, cols, rows));
    }
    /// Returns credit for bytes that reached the local sink.
    pub fn consumed(&self, n: usize) {
        self.send(Cmd::Consumed(self.id, n));
    }
    /// Acknowledges FIN or EXIT after the local sink was flushed.
    pub fn sink_done(&self) {
        self.send(Cmd::SinkDone(self.id));
    }
}

/// Opens streams and ends the connection.
#[derive(Clone)]
pub struct Conn(mpsc::UnboundedSender<Cmd>);

impl Conn {
    /// `None` if the connection is gone, drains or is at its stream limit.
    pub async fn open(&self, what: Open) -> Option<Stream> {
        let (tx, rx) = oneshot::channel();
        self.0.send(Cmd::Open(what, tx)).ok()?;
        rx.await.ok()?
    }

    pub fn drain(&self) {
        let _ = self.0.send(Cmd::Drain);
    }
}

struct Local {
    events: mpsc::UnboundedSender<Event>,
    room: Arc<Semaphore>,
}

pub struct Driver {
    channel: Channel,
    mux: Mux,
    cmd_tx: mpsc::UnboundedSender<Cmd>,
    cmd_rx: mpsc::UnboundedReceiver<Cmd>,
    local: HashMap<u32, Local>,
    incoming: mpsc::UnboundedSender<(Open, Stream)>,
}

impl Driver {
    /// `incoming` receives the peer's opens. On the client it stays silent.
    pub fn new(
        channel: Channel,
        role: Role,
        limit: u16,
    ) -> (Self, Conn, mpsc::UnboundedReceiver<(Open, Stream)>) {
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (incoming, opens) = mpsc::unbounded_channel();
        let conn = Conn(cmd_tx.clone());
        let mux = Mux::new(role, limit, Instant::now().into_std());
        let local = HashMap::new();
        (
            Driver {
                channel,
                mux,
                cmd_tx,
                cmd_rx,
                local,
                incoming,
            },
            conn,
            opens,
        )
    }

    /// Runs until both sides drained. Any other end is an error, and every stream receiver then
    /// reports a lost connection.
    pub async fn run(
        mut self,
        mut from_peer: mpsc::Receiver<Vec<u8>>,
        to_peer: mpsc::Sender<Vec<u8>>,
    ) -> Result<()> {
        let mut pending: Option<Msg> = None;
        let mut stuck_at = Instant::now() + STUCK_WRITE;
        loop {
            let now = Instant::now();
            let next = Instant::from_std(self.mux.tick(now.into_std())?);
            if pending.is_none() {
                pending = self.mux.poll_send(now.into_std());
                stuck_at = now + STUCK_WRITE;
            }
            if pending.is_none() && self.mux.finished() {
                return Ok(());
            }
            tokio::select! {
                biased;
                permit = to_peer.reserve(), if pending.is_some() => {
                    let permit = permit.map_err(|_| Error::Truncated)?;
                    if self.channel.tx.update_due() {
                        permit.send(self.channel.tx.seal(&Msg::KeyUpdate.encode())?);
                        self.channel.tx.advance()?;
                        continue;
                    }
                    let msg = pending.take().expect("guarded");
                    permit.send(self.channel.tx.seal(&msg.encode())?);
                    if let Msg::Data(id, d) = &msg && let Some(l) = self.local.get(id) {
                        l.room.add_permits(d.len());
                    }
                }
                Some(cmd) = self.cmd_rx.recv() => self.command(cmd),
                wire = from_peer.recv() => {
                    let wire = wire.ok_or(Error::Truncated)?;
                    self.receive(&wire)?;
                }
                () = tokio::time::sleep_until(next) => {}
                () = tokio::time::sleep_until(stuck_at), if pending.is_some() => return Err(Error::Timeout),
            }
        }
    }

    fn receive(&mut self, wire: &[u8]) -> Result<()> {
        let plain = self.channel.rx.open(wire)?;
        let msg = Msg::decode(&plain)?;
        if msg == Msg::KeyUpdate {
            return self.channel.rx.advance();
        }
        match self.mux.receive(msg, std::time::Instant::now())? {
            Some((id, Event::Open(what))) => {
                let stream = self.register(id);
                let _ = self.incoming.send((what, stream));
            }
            Some((id, event)) => {
                let last = matches!(event, Event::Reset(_));
                if let Some(l) = self.local.get(&id) {
                    let _ = l.events.send(event);
                }
                if last {
                    self.unregister(id);
                }
            }
            None => {}
        }
        Ok(())
    }

    fn register(&mut self, id: u32) -> Stream {
        // Streams that ended normally leave their entry behind until the next open.
        self.local.retain(|_, l| !l.events.is_closed());
        let (events, rx) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(WRITE_QUEUE));
        self.local.insert(
            id,
            Local {
                events,
                room: room.clone(),
            },
        );
        Stream {
            tx: StreamTx {
                id,
                cmd: self.cmd_tx.clone(),
                room,
            },
            rx,
        }
    }

    fn unregister(&mut self, id: u32) {
        if let Some(l) = self.local.remove(&id) {
            l.room.close();
        }
    }

    fn command(&mut self, cmd: Cmd) {
        let now = std::time::Instant::now();
        match cmd {
            Cmd::Open(what, reply) => {
                let stream = self.mux.open(what, now).map(|id| self.register(id));
                let _ = reply.send(stream);
            }
            Cmd::Accept(id) => self.mux.accept(id),
            Cmd::Write(id, data) => self.mux.write(id, &data),
            Cmd::Fin(id) => self.mux.fin(id),
            Cmd::Exit(id, e) => self.mux.exit(id, e),
            Cmd::Reset(id, r) => {
                self.mux.reset(id, r, now);
                self.unregister(id);
            }
            Cmd::Resize(id, c, r) => self.mux.resize(id, c, r),
            Cmd::Consumed(id, n) => self.mux.consumed(id, n),
            Cmd::SinkDone(id) => self.mux.sink_done(id, now),
            Cmd::Drain => self.mux.drain(now),
        }
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        for l in self.local.values() {
            l.room.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handshake;
    use crate::msg::TcpDest;

    /// Two real drivers over in-memory queues; the server echoes TCP streams.
    #[tokio::test]
    async fn echo_through_sealed_records() {
        let (c, s) = handshake::tests::pair(2);
        let (c, conn, _none) = Driver::new(c, Role::Client, 2);
        let (s, _sconn, mut opens) = Driver::new(s, Role::Server, 2);
        let (up_tx, up_rx) = mpsc::channel(4);
        let (down_tx, down_rx) = mpsc::channel(4);
        let c = tokio::spawn(c.run(down_rx, up_tx));
        let s = tokio::spawn(s.run(up_rx, down_tx));
        tokio::spawn(async move {
            while let Some((_, mut st)) = opens.recv().await {
                st.tx.accept();
                tokio::spawn(async move {
                    while let Some(ev) = st.rx.recv().await {
                        match ev {
                            Event::Data(d) => {
                                let n = d.len();
                                st.tx.write(d).await.unwrap();
                                st.tx.consumed(n);
                            }
                            Event::Fin => {
                                st.tx.sink_done();
                                st.tx.fin();
                            }
                            _ => {}
                        }
                    }
                });
            }
        });

        let open = |conn: Conn| async move {
            let dest = TcpDest::Name("a.example".into());
            let mut st = conn.open(Open::Tcp { dest, port: 1 }).await.unwrap();
            assert_eq!(st.rx.recv().await, Some(Event::Opened));
            let data: Vec<u8> = (0..3_000_000u32).map(|i| (i * 7) as u8).collect();
            let (tx, sent) = (st.tx.clone(), data.clone());
            tokio::spawn(async move {
                for c in sent.chunks(50_000) {
                    tx.write(c.to_vec()).await.unwrap();
                }
                tx.fin();
            });
            let mut got = Vec::new();
            loop {
                match st.rx.recv().await.unwrap() {
                    Event::Data(d) => {
                        st.tx.consumed(d.len());
                        got.extend(d);
                    }
                    Event::Fin => break st.tx.sink_done(),
                    e => panic!("{e:?}"),
                }
            }
            assert!(got == data);
        };
        tokio::join!(open(conn.clone()), open(conn.clone()));
        conn.drain();
        c.await.unwrap().unwrap();
        s.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn a_dropped_transport_is_an_error() {
        let (c, _) = handshake::tests::pair(1);
        let (c, conn, _none) = Driver::new(c, Role::Client, 1);
        let (down_tx, down_rx) = mpsc::channel(4);
        let (up_tx, _up_rx) = mpsc::channel(4);
        let run = tokio::spawn(c.run(down_rx, up_tx));
        let mut st = conn
            .open(Open::Pty {
                term: "x".into(),
                cols: 1,
                rows: 1,
            })
            .await
            .unwrap();
        drop(down_tx);
        assert_eq!(run.await.unwrap(), Err(Error::Truncated));
        assert_eq!(st.rx.recv().await, None);
    }
}
