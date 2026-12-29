//! No sequence of authenticated messages may break the stream states of either side.
#![no_main]

use std::time::{Duration, Instant};
use wscage_protocol::msg::{Msg, TcpDest};
use wscage_protocol::mux::{Event, Mux, Open, Role};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let (role, mut rest) = match data {
        [first, rest @ ..] if first % 2 == 0 => (Role::Server, rest),
        [_, rest @ ..] => (Role::Client, rest),
        [] => return,
    };
    let mut now = Instant::now();
    let mut mux = Mux::new(role, 4, now);
    if role == Role::Client {
        let dest = TcpDest::Ip([192, 0, 2, 1].into());
        mux.open(Open::Tcp { dest, port: 22 }, now);
        mux.open(
            Open::Pty {
                term: "xterm".into(),
                cols: 80,
                rows: 24,
            },
            now,
        );
    }
    // Each message follows its length.
    while let [len, tail @ ..] = rest {
        let (msg, tail) = tail.split_at(tail.len().min(*len as usize));
        rest = tail;
        now += Duration::from_millis(u64::from(*len));
        let Ok(msg) = Msg::decode(msg) else { continue };
        match mux.receive(msg, now) {
            Err(_) => return,
            Ok(Some((id, Event::Open(_)))) => mux.accept(id),
            Ok(Some((id, Event::Data(d)))) => {
                mux.write(id, &d);
                mux.consumed(id, d.len());
            }
            Ok(Some((id, Event::Fin | Event::Exit(_)))) => {
                mux.fin(id);
                mux.sink_done(id, now);
            }
            Ok(_) => {}
        }
        while let Some(m) = mux.poll_send(now) {
            assert!(Msg::decode(&m.encode()).is_ok());
        }
        if mux.tick(now).is_err() {
            return;
        }
    }
});
