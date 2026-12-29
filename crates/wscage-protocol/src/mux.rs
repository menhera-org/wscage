//! Stream states, flow control and scheduling, without I/O. Both peers run the same machine.

use crate::msg::{Exit, Msg, Reason, TcpDest};
use crate::{Error, MAX_DATA, Result, WINDOW, random};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

/// Time allowed for a peer to acknowledge a close, a drain or a ping.
pub const ACK_TIMEOUT: Duration = Duration::from_secs(15);
/// Inactivity before a ping.
pub const PING_AFTER: Duration = Duration::from_secs(30);
/// How long a connection may stay without streams.
pub const IDLE_CONNECTION: Duration = Duration::from_secs(30);
/// Longest wait of the client for OPEN_OK. The server enforces its own shorter deadlines.
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
/// Consumed bytes that trigger a CREDIT.
const CREDIT_STEP: u32 = WINDOW / 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Client,
    Server,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Open {
    Pty { term: String, cols: u16, rows: u16 },
    Tcp { dest: TcpDest, port: u16 },
}

/// What the application must act on.
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    /// Server only. Answer with [`Mux::accept`] or [`Mux::reset`].
    Open(Open),
    Opened,
    Data(Vec<u8>),
    /// TCP end of data. Flush, then call [`Mux::sink_done`].
    Fin,
    Resize(u16, u16),
    /// The shell ended. Flush, then call [`Mux::sink_done`].
    Exit(Exit),
    /// The stream is gone.
    Reset(Reason),
}

struct Stream {
    pty: bool,
    open: bool,
    /// Bytes we may still send.
    credit: u32,
    /// Bytes the peer may still send.
    window: u32,
    /// Consumed bytes not yet returned as credit.
    owed: u32,
    out: VecDeque<u8>,
    /// The local source ended. FIN or EXIT follows the queued data.
    ending: Option<End>,
    fin_sent: bool,
    fin_received: bool,
    sink_done: bool,
    closed_sent: bool,
    closed_received: bool,
    reset_sent: bool,
    exited: bool,
    /// When a pending peer action becomes a failure.
    deadline: Option<Instant>,
}

#[derive(Clone, Copy)]
enum End {
    Fin,
    Exit(Exit),
}

/// A token bucket for messages that cost the sender nothing.
struct Bucket {
    tokens: f64,
    rate: f64,
    burst: f64,
    at: Instant,
}

impl Bucket {
    fn new(burst: f64, rate: f64, at: Instant) -> Self {
        Bucket {
            tokens: burst,
            rate,
            burst,
            at,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let gained = now.saturating_duration_since(self.at).as_secs_f64() * self.rate;
        self.tokens = (self.tokens + gained).min(self.burst);
        self.at = now;
        let ok = self.tokens >= 1.0;
        if ok {
            self.tokens -= 1.0;
        }
        ok
    }
}

pub struct Mux {
    role: Role,
    limit: u16,
    streams: BTreeMap<u32, Stream>,
    /// Lowest ID that was never opened. A u64 so that the last ID can be used up.
    next_id: u64,
    control: VecDeque<Msg>,
    /// Stream that sent DATA last.
    cursor: u32,
    ping: Option<([u8; 16], Instant)>,
    heard: Instant,
    idle_since: Instant,
    drain_sent: Option<Instant>,
    drain_received: bool,
    opens: Bucket,
    small: Bucket,
}

impl Mux {
    pub fn new(role: Role, limit: u16, now: Instant) -> Self {
        Mux {
            role,
            limit,
            streams: BTreeMap::new(),
            next_id: 1,
            control: VecDeque::new(),
            cursor: 0,
            ping: None,
            heard: now,
            idle_since: now,
            drain_sent: None,
            drain_received: false,
            opens: Bucket::new(32.0, 4.0, now),
            small: Bucket::new(2000.0, 500.0, now),
        }
    }

    // ---- local side ----

    /// Client only. `None` if the connection takes no more streams.
    pub fn open(&mut self, what: Open, now: Instant) -> Option<u32> {
        let id = u32::try_from(self.next_id).ok()?;
        if self.role != Role::Client || self.draining() || self.streams.len() >= self.limit.into() {
            return None;
        }
        self.next_id += 2;
        self.add(
            id,
            matches!(what, Open::Pty { .. }),
            Some(now + OPEN_TIMEOUT),
        );
        self.control.push_back(match what {
            Open::Pty { term, cols, rows } => Msg::OpenPty {
                id,
                term,
                cols,
                rows,
            },
            Open::Tcp { dest, port } => Msg::OpenTcp { id, dest, port },
        });
        Some(id)
    }

    fn add(&mut self, id: u32, pty: bool, deadline: Option<Instant>) {
        self.streams.insert(
            id,
            Stream {
                pty,
                open: false,
                credit: WINDOW,
                window: WINDOW,
                owed: 0,
                out: VecDeque::new(),
                ending: None,
                fin_sent: false,
                fin_received: false,
                sink_done: false,
                closed_sent: false,
                closed_received: false,
                reset_sent: false,
                exited: false,
                deadline,
            },
        );
    }

    /// Server only: the shell or target is ready.
    pub fn accept(&mut self, id: u32) {
        if let Some(s) = self
            .streams
            .get_mut(&id)
            .filter(|s| !s.open && !s.reset_sent)
        {
            s.open = true;
            self.control.push_back(Msg::OpenOk(id));
        }
    }

    /// Queues bytes. The caller bounds the queue with [`Self::poll_send`]'s report.
    pub fn write(&mut self, id: u32, data: &[u8]) {
        if let Some(s) = self.streams.get_mut(&id)
            && !s.reset_sent
            && s.ending.is_none()
        {
            s.out.extend(data);
        }
    }

    pub fn fin(&mut self, id: u32) {
        self.end(id, End::Fin);
    }

    pub fn exit(&mut self, id: u32, exit: Exit) {
        self.end(id, End::Exit(exit));
    }

    fn end(&mut self, id: u32, end: End) {
        if let Some(s) = self.streams.get_mut(&id).filter(|s| s.ending.is_none()) {
            s.ending = Some(end);
        }
    }

    pub fn resize(&mut self, id: u32, cols: u16, rows: u16) {
        if self
            .streams
            .get(&id)
            .is_some_and(|s| s.open && !s.exited && !s.reset_sent)
        {
            self.control.push_back(Msg::Resize { id, cols, rows });
        }
    }

    pub fn reset(&mut self, id: u32, reason: Reason, now: Instant) {
        if let Some(s) = self.streams.get_mut(&id).filter(|s| !s.reset_sent) {
            s.reset_sent = true;
            s.out.clear();
            s.deadline = Some(now + ACK_TIMEOUT);
            self.control.push_back(Msg::Reset(id, reason));
        }
    }

    /// Reports that `n` received bytes left our buffers.
    pub fn consumed(&mut self, id: u32, n: usize) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        s.owed += n as u32;
        if s.owed >= CREDIT_STEP && !s.fin_received && !s.exited && !s.reset_sent {
            s.window += s.owed;
            self.control.push_back(Msg::Credit(id, s.owed));
            s.owed = 0;
        }
    }

    /// Reports that everything received before FIN or EXIT was written.
    pub fn sink_done(&mut self, id: u32, now: Instant) {
        if let Some(s) = self.streams.get_mut(&id) {
            s.sink_done = true;
        }
        self.settle(id, now);
    }

    /// Stops opening streams and asks for a normal close once the current ones end.
    pub fn drain(&mut self, now: Instant) {
        if self.drain_sent.is_none() {
            self.drain_sent = Some(now);
            self.control.push_back(Msg::Drain);
        }
    }

    fn draining(&self) -> bool {
        self.drain_sent.is_some() || self.drain_received
    }

    pub fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Both sides drained and every stream was acknowledged.
    pub fn finished(&self) -> bool {
        self.drain_sent.is_some()
            && self.drain_received
            && self.streams.is_empty()
            && self.control.is_empty()
    }

    // ---- sending ----

    /// Picks the next message: control first, then one DATA chunk per stream in turn.
    pub fn poll_send(&mut self, now: Instant) -> Option<Msg> {
        if let Some(m) = self.control.pop_front() {
            return Some(m);
        }
        let ready = |(_, s): &(&u32, &Stream)| {
            s.open
                && !s.reset_sent
                && (!s.out.is_empty() && s.credit > 0
                    || s.out.is_empty() && s.ending.is_some() && !s.fin_sent && !s.exited)
        };
        let after = self.streams.range(self.cursor.saturating_add(1)..);
        let id = *after
            .chain(self.streams.range(..=self.cursor))
            .find(ready)?
            .0;
        self.cursor = id;
        let s = self.streams.get_mut(&id).expect("just found");
        if !s.out.is_empty() {
            let n = s.out.len().min(s.credit as usize).min(MAX_DATA);
            s.credit -= n as u32;
            return Some(Msg::Data(id, s.out.drain(..n).collect()));
        }
        match s.ending.expect("ready implies an end") {
            End::Fin => {
                s.fin_sent = true;
                self.settle(id, now);
                Some(Msg::Fin(id))
            }
            End::Exit(exit) => {
                s.exited = true;
                s.deadline = Some(now + ACK_TIMEOUT);
                Some(Msg::Exit(id, exit))
            }
        }
    }

    /// Sends CLOSED when this side is finished, and forgets a stream that both sides closed.
    fn settle(&mut self, id: u32, now: Instant) {
        let Some(s) = self.streams.get_mut(&id) else {
            return;
        };
        let done = if s.pty {
            self.role == Role::Client && s.exited && s.sink_done
        } else {
            s.fin_sent && s.fin_received && s.sink_done
        };
        if done && !s.closed_sent && !s.reset_sent {
            s.closed_sent = true;
            s.closed_received |= s.pty;
            s.deadline = Some(now + ACK_TIMEOUT);
            self.control.push_back(Msg::Closed(id));
        }
        if s.closed_sent && s.closed_received {
            self.forget(id, now);
        }
    }

    fn forget(&mut self, id: u32, now: Instant) {
        self.streams.remove(&id);
        if self.streams.is_empty() {
            self.idle_since = now;
        }
    }

    // ---- receiving ----

    /// Processes one authenticated message. An error ends the connection.
    pub fn receive(&mut self, msg: Msg, now: Instant) -> Result<Option<(u32, Event)>> {
        self.heard = now;
        let server = self.role == Role::Server;
        let small = !matches!(msg, Msg::Data(..) | Msg::Credit(..));
        if small && !self.small.take(now) {
            return Err(Error::Limit);
        }
        let id = match &msg {
            Msg::Ping(c) => {
                self.control.push_back(Msg::Pong(*c));
                return Ok(None);
            }
            Msg::Pong(c) => {
                return match self.ping.take() {
                    Some((want, _)) if want == *c => Ok(None),
                    _ => Err(Error::Unexpected),
                };
            }
            Msg::Drain => {
                if std::mem::replace(&mut self.drain_received, true) {
                    return Err(Error::Unexpected);
                }
                self.drain(now);
                return Ok(None);
            }
            Msg::OpenPty { id, .. } | Msg::OpenTcp { id, .. } => {
                return self.receive_open(*id, msg, now);
            }
            Msg::OpenOk(id)
            | Msg::Data(id, _)
            | Msg::Credit(id, _)
            | Msg::Resize { id, .. }
            | Msg::Fin(id)
            | Msg::Exit(id, _)
            | Msg::Reset(id, _)
            | Msg::Closed(id) => *id,
            Msg::Accept(_) | Msg::Confirm | Msg::KeyUpdate => return Err(Error::Unexpected),
        };
        let Some(s) = self.streams.get_mut(&id) else {
            // A message may cross our own CLOSED. It has no effect on a stream that is gone.
            return if u64::from(id) < self.next_id {
                Ok(None)
            } else {
                Err(Error::Unexpected)
            };
        };
        // While our RESET is unacknowledged only the peer's RESET and CLOSED matter.
        if s.reset_sent && !matches!(msg, Msg::Reset(..) | Msg::Closed(_)) {
            return Ok(None);
        }
        let misuse = match msg {
            Msg::OpenOk(_) if !server && !s.open => {
                s.open = true;
                s.deadline = None;
                return Ok(Some((id, Event::Opened)));
            }
            Msg::Data(_, data) if s.open && !s.fin_received && !(s.pty && s.exited) => {
                let n = data.len() as u32;
                if n <= s.window {
                    s.window -= n;
                    return Ok(Some((id, Event::Data(data))));
                }
                true
            }
            // Input that crossed our EXIT.
            Msg::Data(..) | Msg::Resize { .. } if server && s.pty && s.exited => false,
            Msg::Credit(_, n) if s.open => match s.credit.checked_add(n).filter(|c| *c <= WINDOW) {
                Some(c) => {
                    s.credit = c;
                    false
                }
                None => true,
            },
            Msg::Resize { cols, rows, .. } if server && s.pty && s.open => {
                return Ok(Some((id, Event::Resize(cols, rows))));
            }
            Msg::Fin(_) if s.open && !s.pty && !s.fin_received => {
                s.fin_received = true;
                return Ok(Some((id, Event::Fin)));
            }
            Msg::Exit(_, exit) if !server && s.open && s.pty && !s.exited => {
                s.exited = true;
                s.out.clear();
                return Ok(Some((id, Event::Exit(exit))));
            }
            Msg::Reset(_, reason) => {
                self.control.push_back(Msg::Closed(id));
                if s.reset_sent {
                    return Ok(None); // Crossed. The peer still owes us a CLOSED.
                }
                self.forget(id, now);
                return Ok(Some((id, Event::Reset(reason))));
            }
            Msg::Closed(_) => {
                let expected = s.reset_sent
                    || if s.pty {
                        server && s.exited
                    } else {
                        s.fin_sent && s.fin_received
                    };
                if expected {
                    s.closed_received = true;
                    if s.reset_sent || s.pty {
                        self.forget(id, now);
                    } else {
                        self.settle(id, now);
                    }
                    return Ok(None);
                }
                true
            }
            _ => true,
        };
        if misuse {
            self.reset(id, Reason::Protocol, now);
            return Ok(Some((id, Event::Reset(Reason::Protocol))));
        }
        Ok(None)
    }

    fn receive_open(&mut self, id: u32, msg: Msg, now: Instant) -> Result<Option<(u32, Event)>> {
        if self.role != Role::Server || u64::from(id) != self.next_id || self.drain_received {
            return Err(Error::Unexpected);
        }
        self.next_id += 2;
        let what = match msg {
            Msg::OpenPty {
                term, cols, rows, ..
            } => Open::Pty { term, cols, rows },
            Msg::OpenTcp { dest, port, .. } => Open::Tcp { dest, port },
            _ => return Err(Error::Unexpected),
        };
        let full = self.streams.len() >= self.limit.into();
        if self.streams.len() >= usize::from(self.limit) + 32 {
            return Err(Error::Limit);
        }
        self.add(id, matches!(what, Open::Pty { .. }), None);
        if full || self.drain_sent.is_some() || !self.opens.take(now) {
            self.reset(id, Reason::Capacity, now);
            return Ok(None);
        }
        Ok(Some((id, Event::Open(what))))
    }

    // ---- time ----

    /// Runs due timers and returns when to call again.
    pub fn tick(&mut self, now: Instant) -> Result<Instant> {
        let mut due: Vec<Instant> = self.streams.values().filter_map(|s| s.deadline).collect();
        due.extend(self.ping.map(|(_, at)| at + ACK_TIMEOUT));
        if self.streams.is_empty() {
            due.extend(
                self.drain_sent
                    .map(|at| at.max(self.idle_since) + ACK_TIMEOUT),
            );
        }
        if due.iter().any(|d| *d <= now) {
            return Err(Error::Timeout);
        }
        if self.ping.is_none() {
            if self.heard + PING_AFTER <= now {
                let c = random();
                self.ping = Some((c, now));
                self.control.push_back(Msg::Ping(c));
                due.push(now + ACK_TIMEOUT);
            } else {
                due.push(self.heard + PING_AFTER);
            }
        }
        if self.role == Role::Server && self.streams.is_empty() && !self.draining() {
            if self.idle_since + IDLE_CONNECTION <= now {
                self.drain(now);
                due.push(now + ACK_TIMEOUT);
            } else {
                due.push(self.idle_since + IDLE_CONNECTION);
            }
        }
        Ok(due.into_iter().min().unwrap_or(now + PING_AFTER))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Pair {
        c: Mux,
        s: Mux,
        now: Instant,
    }

    impl Pair {
        fn new(limit: u16) -> Self {
            let now = Instant::now();
            Pair {
                c: Mux::new(Role::Client, limit, now),
                s: Mux::new(Role::Server, limit, now),
                now,
            }
        }

        /// Exchanges messages until both sides are quiet.
        #[allow(clippy::type_complexity)]
        fn run(&mut self) -> (Vec<(u32, Event)>, Vec<(u32, Event)>) {
            let (mut ce, mut se) = (vec![], vec![]);
            loop {
                let (a, b) = (self.c.poll_send(self.now), self.s.poll_send(self.now));
                if a.is_none() && b.is_none() {
                    return (ce, se);
                }
                if let Some(m) = a {
                    se.extend(self.s.receive(m, self.now).unwrap());
                }
                if let Some(m) = b {
                    ce.extend(self.c.receive(m, self.now).unwrap());
                }
            }
        }

        fn tcp(&mut self) -> u32 {
            let dest = TcpDest::Name("a.example".into());
            let id = self.c.open(Open::Tcp { dest, port: 1 }, self.now).unwrap();
            assert!(matches!(self.run().1[..], [(i, Event::Open(_))] if i == id));
            self.s.accept(id);
            assert_eq!(self.run().0, [(id, Event::Opened)]);
            id
        }

        fn pty(&mut self) -> u32 {
            let open = Open::Pty {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
            };
            let id = self.c.open(open, self.now).unwrap();
            self.run();
            self.s.accept(id);
            self.run();
            id
        }
    }

    #[test]
    fn tcp_half_closes_then_finishes() {
        let mut p = Pair::new(1);
        let id = p.tcp();
        p.c.write(id, b"request");
        p.c.fin(id);
        assert_eq!(
            p.run().1,
            [(id, Event::Data(b"request".to_vec())), (id, Event::Fin)]
        );
        p.s.sink_done(id, p.now);
        p.s.write(id, b"reply");
        p.s.fin(id);
        assert_eq!(
            p.run().0,
            [(id, Event::Data(b"reply".to_vec())), (id, Event::Fin)]
        );
        assert_eq!((p.c.stream_count(), p.s.stream_count()), (1, 1));
        p.c.sink_done(id, p.now);
        p.run();
        assert_eq!((p.c.stream_count(), p.s.stream_count()), (0, 0));
        p.c.drain(p.now);
        p.run();
        assert!(p.c.finished() && p.s.finished());
    }

    #[test]
    fn pty_output_precedes_exit() {
        let mut p = Pair::new(1);
        let id = p.pty();
        p.s.write(id, &vec![1; MAX_DATA + 5]);
        p.s.exit(id, Exit::Status(3));
        let ev = p.run().0;
        assert!(
            matches!(&ev[..], [(_, Event::Data(a)), (_, Event::Data(b)), (_, Event::Exit(Exit::Status(3)))]
            if a.len() == MAX_DATA && b.len() == 5)
        );
        p.c.sink_done(id, p.now);
        p.run();
        assert_eq!((p.c.stream_count(), p.s.stream_count()), (0, 0));
    }

    #[test]
    fn a_stalled_stream_does_not_block_its_sibling() {
        let mut p = Pair::new(2);
        let (a, b) = (p.tcp(), p.pty());
        p.s.write(a, &vec![0; 2 * WINDOW as usize]);
        let got = |ev: &[(u32, Event)], id| -> usize {
            ev.iter()
                .map(|(i, e)| {
                    if let Event::Data(d) = e
                        && *i == id
                    {
                        d.len()
                    } else {
                        0
                    }
                })
                .sum()
        };
        assert_eq!(got(&p.run().0, a), WINDOW as usize);
        p.s.write(b, b"$ ");
        assert_eq!(p.run().0, [(b, Event::Data(b"$ ".to_vec()))]);
        p.c.consumed(a, WINDOW as usize);
        assert_eq!(got(&p.run().0, a), WINDOW as usize);
    }

    #[test]
    fn limits_and_misuse_are_contained() {
        let mut p = Pair::new(1);
        let id = p.tcp();
        let dest = TcpDest::Name("a.example".into());
        assert_eq!(
            p.c.open(
                Open::Tcp {
                    dest: dest.clone(),
                    port: 1
                },
                p.now
            ),
            None
        );
        // A client that ignores the limit gets a RESET, and its sibling survives.
        let over = p.s.receive(
            Msg::OpenTcp {
                id: 3,
                dest: dest.clone(),
                port: 1,
            },
            p.now,
        );
        assert_eq!(over, Ok(None));
        assert_eq!(p.s.poll_send(p.now), Some(Msg::Reset(3, Reason::Capacity)));
        assert_eq!(p.s.receive(Msg::Closed(3), p.now), Ok(None));
        // RESIZE on TCP, and credit beyond the window, reset only that stream.
        assert_eq!(
            p.s.receive(
                Msg::Resize {
                    id,
                    cols: 1,
                    rows: 1
                },
                p.now
            ),
            Ok(Some((id, Event::Reset(Reason::Protocol))))
        );
        assert_eq!(p.s.receive(Msg::Data(id, vec![1]), p.now), Ok(None));
        // Reused, skipped and unknown IDs end the connection.
        for bad in [1, 3, 7] {
            let open = Msg::OpenTcp {
                id: bad,
                dest: dest.clone(),
                port: 1,
            };
            assert_eq!(p.s.receive(open, p.now), Err(Error::Unexpected));
        }
        assert_eq!(p.s.receive(Msg::Fin(99), p.now), Err(Error::Unexpected));
        assert_eq!(
            p.s.receive(Msg::Pong([0; 16]), p.now),
            Err(Error::Unexpected)
        );
    }

    #[test]
    fn excess_credit_and_data_reset_the_stream() {
        for msg in [Msg::Credit(1, 1), Msg::Data(1, vec![0; 2])] {
            let mut p = Pair::new(1);
            p.tcp();
            p.s.streams.get_mut(&1).unwrap().window = 1;
            assert_eq!(
                p.s.receive(msg, p.now),
                Ok(Some((1, Event::Reset(Reason::Protocol))))
            );
        }
    }

    #[test]
    fn crossed_resets_settle() {
        let mut p = Pair::new(1);
        let id = p.tcp();
        p.c.reset(id, Reason::Cancelled, p.now);
        p.s.reset(id, Reason::Timeout, p.now);
        assert_eq!(p.run(), (vec![], vec![]));
        assert_eq!((p.c.stream_count(), p.s.stream_count()), (0, 0));
        p.tcp();
    }

    #[test]
    fn silence_is_detected() {
        let mut p = Pair::new(1);
        let id = p.pty();
        let t = p.now + PING_AFTER;
        p.c.tick(t).unwrap();
        assert!(matches!(p.c.poll_send(t), Some(Msg::Ping(_))));
        assert_eq!(p.c.tick(t + ACK_TIMEOUT), Err(Error::Timeout));
        // An unacknowledged EXIT cannot hold the server forever.
        p.s.exit(id, Exit::Status(0));
        p.s.poll_send(p.now);
        assert_eq!(p.s.tick(p.now + ACK_TIMEOUT), Err(Error::Timeout));
    }

    #[test]
    fn an_idle_connection_drains() {
        let mut p = Pair::new(4);
        p.now += IDLE_CONNECTION;
        p.s.tick(p.now).unwrap();
        p.run();
        assert!(p.c.finished() && p.s.finished());
        assert_eq!(
            p.c.open(
                Open::Pty {
                    term: "x".into(),
                    cols: 1,
                    rows: 1
                },
                p.now
            ),
            None
        );
    }
}
