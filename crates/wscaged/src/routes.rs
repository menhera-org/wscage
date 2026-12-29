//! The three public routes of a profile, independent of the HTTP version. Everything here is
//! reachable without authentication, so it neither names other profiles nor explains refusals.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;
use wscage_protocol::suite::PublicKey;
use wscage_protocol::{PROTOCOL, keytext, names};
use wscaged_runtime::proto::{Health, PublicProfile, PublicSite};

pub type Uuid = [u8; 16];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Handler {
    Ws,
    Status,
    Metrics,
}

/// Both lead to the same routes.
const PREFIXES: [&str; 2] = ["/.well-known/wscage/", "/api/v1/wscage/"];

/// Compares the raw bytes before the first `?`. Nothing is decoded or normalized.
pub fn parse(target: &str) -> Option<(Uuid, Handler)> {
    let path = target.split('?').next()?;
    let rest = PREFIXES.iter().find_map(|p| path.strip_prefix(p))?;
    let (uuid, name) = rest.split_once('/')?;
    let handler = match name {
        "ws" => Handler::Ws,
        "status" => Handler::Status,
        "metrics" => Handler::Metrics,
        _ => return None,
    };
    Some((names::parse_uuid(uuid)?, handler))
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Version {
    /// RFC 6455 Upgrade.
    Http1,
    /// Extended CONNECT.
    Multiplexed,
}

#[derive(Debug)]
pub struct Reply {
    pub status: u16,
    pub headers: Vec<(&'static str, String)>,
    /// Omitted for HEAD, although its length is still announced.
    pub body: Vec<u8>,
}

impl Reply {
    pub fn error(status: u16) -> Reply {
        let text = match status {
            400 => "bad request\n",
            404 => "not found\n",
            405 => "method not allowed\n",
            426 => "upgrade required\n",
            429 => "too many requests\n",
            505 => "HTTP version not supported\n",
            _ => "unavailable\n",
        };
        Reply {
            status,
            headers: vec![("content-type", "text/plain".into())],
            body: text.into(),
        }
    }

    fn with(mut self, name: &'static str, value: &str) -> Reply {
        self.headers.push((name, value.into()));
        self
    }

    fn document(status: u16, kind: &str, body: String) -> Reply {
        let headers = vec![
            ("content-type", kind.into()),
            ("cache-control", "no-store".into()),
            ("x-content-type-options", "nosniff".into()),
        ];
        Reply {
            status,
            headers,
            body: body.into(),
        }
    }
}

/// What to do with a request.
#[derive(Debug)]
pub enum Action {
    Reply(Reply),
    /// The caller validates the opening handshake, then checks [`Site::admits`].
    Open(Uuid),
}

/// The active public snapshot of one ingress.
pub struct Site {
    pub port: u16,
    profiles: HashMap<Uuid, PublicProfile>,
    host_keys: Vec<PublicKey>,
}

impl Site {
    pub fn new(s: PublicSite) -> Result<Site, String> {
        let host_keys = s
            .host_keys
            .iter()
            .map(|k| PublicKey::from_bytes(k).map_err(|e| e.to_string()));
        Ok(Site {
            port: s.port,
            profiles: s.profiles.into_iter().map(|p| (p.uuid, p)).collect(),
            host_keys: host_keys.collect::<Result<_, _>>()?,
        })
    }

    /// Takes newer counters of known profiles. New routes come only with a new site.
    pub fn update(&mut self, list: Vec<PublicProfile>) {
        for p in list {
            if let Some(old) = self.profiles.get_mut(&p.uuid) {
                *old = p;
            }
        }
    }

    pub fn admits(&self, uuid: &Uuid) -> bool {
        self.profiles.get(uuid).is_some_and(|p| p.accepting)
    }

    /// `opening` tells whether the request asks for a WebSocket.
    pub fn handle(&self, v: Version, method: &str, target: &str, opening: bool) -> Action {
        let Some((p, handler)) = parse(target).and_then(|(u, h)| Some((self.profiles.get(&u)?, h)))
        else {
            return Action::Reply(Reply::error(404));
        };
        let read = matches!(method, "GET" | "HEAD");
        Action::Reply(match (handler, v) {
            (Handler::Status, _) if read => self.status(p),
            (Handler::Metrics, _) if read => {
                Reply::document(200, "text/plain; version=0.0.4; charset=utf-8", metrics(p))
            }
            (Handler::Status | Handler::Metrics, _) => Reply::error(405).with("allow", "GET, HEAD"),
            (Handler::Ws, Version::Http1) if method == "GET" && opening => {
                return Action::Open(p.uuid);
            }
            (Handler::Ws, Version::Multiplexed) if method == "CONNECT" => match opening {
                true => return Action::Open(p.uuid),
                false => Reply::error(400),
            },
            (Handler::Ws, Version::Http1) if method == "GET" => Reply::error(426)
                .with("upgrade", "websocket")
                .with("connection", "Upgrade"),
            (Handler::Ws, Version::Http1) => Reply::error(405).with("allow", "GET"),
            (Handler::Ws, Version::Multiplexed) => Reply::error(405).with("allow", "CONNECT"),
        })
    }

    fn status(&self, p: &PublicProfile) -> Reply {
        let health = if self.host_keys.is_empty() {
            Health::Unavailable
        } else {
            p.health
        };
        let (code, status) = match health {
            Health::Ready => (200, "ready"),
            Health::Degraded => (200, "degraded"),
            Health::Draining => (503, "draining"),
            Health::Unavailable => (503, "unavailable"),
        };
        let keys: Vec<_> = self
            .host_keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                serde_json::json!({
                    "state": if i == 0 { "active" } else { "next" },
                    "algorithm": "MLDSA44-Ed25519-SHA512",
                    "fingerprint": k.fingerprint(),
                    "key": keytext::public_token(k),
                })
            })
            .collect();
        let body = serde_json::json!({
            "status": status,
            "server_uuid": names::format_uuid(&p.uuid),
            "protocol": PROTOCOL,
            "pubkeys": keys,
        });
        Reply::document(code, "application/json", format!("{body}\n"))
    }
}

fn metrics(p: &PublicProfile) -> String {
    let mut out = String::new();
    let mut family = |name: &str, kind: &str, help: &str, samples: &[(&str, u64)]| {
        let _ = write!(out, "# HELP {name} {help}\n# TYPE {name} {kind}\n");
        for (labels, value) in samples {
            let _ = writeln!(out, "{name}{labels} {value}");
        }
    };
    let gauge = "gauge";
    family(
        "wscaged_accepting_connections",
        gauge,
        "Whether the gateway admits new handshakes.",
        &[("", p.accepting.into())],
    );
    family(
        "wscaged_connections",
        gauge,
        "Current authenticated connections.",
        &[("", p.connections)],
    );
    let streams = [("{kind=\"pty\"}", p.ptys), ("{kind=\"tcp\"}", p.tcps)];
    family(
        "wscaged_streams",
        gauge,
        "Current live streams by kind.",
        &streams,
    );
    let results = [
        ("{result=\"accepted\"}", p.accepted),
        ("{result=\"failed\"}", p.failed),
    ];
    family(
        "wscaged_handshakes_total",
        "counter",
        "Completed native handshakes by outcome.",
        &results,
    );
    let cleanup = [("", p.cleanup_failures)];
    family(
        "wscaged_cleanup_failures_total",
        "counter",
        "Sessions quarantined during cleanup.",
        &cleanup,
    );
    out
}

/// One token bucket per client address, or per /64 for IPv6.
pub struct Limiter {
    rate: f64,
    burst: f64,
    peers: HashMap<IpAddr, (f64, Instant)>,
}

impl Limiter {
    const MAX_PEERS: usize = 8192;

    pub fn new(rate: f64, burst: f64) -> Limiter {
        Limiter {
            rate,
            burst,
            peers: HashMap::new(),
        }
    }

    pub fn take(&mut self, peer: IpAddr, now: Instant) -> bool {
        let peer = match peer.to_canonical() {
            IpAddr::V6(a) => Ipv6Addr::from(u128::from(a) >> 64 << 64).into(),
            a => a,
        };
        let (rate, burst) = (self.rate, self.burst);
        let level = |(tokens, at): (f64, Instant)| {
            (tokens + now.saturating_duration_since(at).as_secs_f64() * rate).min(burst)
        };
        if self.peers.len() >= Self::MAX_PEERS && !self.peers.contains_key(&peer) {
            self.peers.retain(|_, b| level(*b) < burst);
            if self.peers.len() >= Self::MAX_PEERS {
                return false;
            }
        }
        let b = self.peers.entry(peer).or_insert((burst, now));
        *b = (level(*b), now);
        let ok = b.0 >= 1.0;
        if ok {
            b.0 -= 1.0;
        }
        ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wscage_protocol::suite::SigningKey;

    const ID: &str = "6d725cab-d0e2-4a53-81f7-2985417b6140";

    fn site(health: Health) -> Site {
        let uuid = names::parse_uuid(ID).unwrap();
        let p = PublicProfile {
            uuid,
            health,
            accepting: health == Health::Ready,
            connections: 2,
            ptys: 2,
            tcps: 1,
            accepted: 12,
            failed: 1,
            cleanup_failures: 0,
        };
        let host_keys = [1, 2]
            .map(|i| {
                SigningKey::from_bytes(&[i; 64])
                    .public()
                    .as_bytes()
                    .to_vec()
            })
            .into();
        Site::new(PublicSite {
            port: 1,
            profiles: vec![p],
            host_keys,
        })
        .unwrap()
    }

    fn code(s: &Site, v: Version, method: &str, target: &str, opening: bool) -> u16 {
        match s.handle(v, method, target, opening) {
            Action::Reply(r) => r.status,
            Action::Open(_) => 0,
        }
    }

    #[test]
    fn only_exact_paths_exist() {
        PREFIXES.into_iter().for_each(exact_paths);
    }

    fn exact_paths(prefix: &str) {
        let s = site(Health::Ready);
        let at = |suffix: &str| format!("{prefix}{ID}{suffix}");
        for (method, suffix, want) in [
            ("GET", "/status", 200),
            ("HEAD", "/status?x=/ws", 200),
            ("POST", "/status", 405),
            ("GET", "/metrics", 200),
            ("GET", "/ws", 426),
            ("HEAD", "/ws", 405),
            ("GET", "/status/", 404),
            ("GET", "/Status", 404),
            ("GET", "/%73tatus", 404),
            ("GET", "//status", 404),
            ("GET", "/./status", 404),
            ("GET", "", 404),
            ("GET", "/", 404),
        ] {
            assert_eq!(
                code(&s, Version::Http1, method, &at(suffix), false),
                want,
                "{method} {suffix}"
            );
        }
        for target in [
            "/",
            "/metrics",
            "*",
            &format!("{prefix}ws"),
            &format!("{prefix}9acd4590-dacf-447b-82ce-a0d12ac926d1/status"),
            &at("/status")[1..],
            &at("/status").to_uppercase(),
            &at("/status").replace("6d725cab", "6D725CAB"),
        ] {
            assert_eq!(
                code(&s, Version::Http1, "GET", target, true),
                404,
                "{target}"
            );
            assert_eq!(
                code(&s, Version::Multiplexed, "CONNECT", target, true),
                404,
                "{target}"
            );
        }
        let ws = at("/ws?token=1");
        assert_eq!(code(&s, Version::Http1, "GET", &ws, true), 0);
        assert_eq!(code(&s, Version::Http1, "POST", &ws, true), 405);
        assert_eq!(code(&s, Version::Multiplexed, "CONNECT", &ws, true), 0);
        assert_eq!(code(&s, Version::Multiplexed, "CONNECT", &ws, false), 400);
        assert_eq!(code(&s, Version::Multiplexed, "GET", &ws, false), 405);
    }

    #[test]
    fn documents() {
        let get = |h, what: &str| match site(h).handle(
            Version::Http1,
            "GET",
            &format!("/.well-known/wscage/{ID}/{what}"),
            false,
        ) {
            Action::Reply(r) => (r.status, String::from_utf8(r.body).unwrap()),
            a => panic!("{a:?}"),
        };
        let (code, body) = get(Health::Ready, "status");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(
            (code, v["status"].as_str(), v["server_uuid"].as_str()),
            (200, Some("ready"), Some(ID))
        );
        assert_eq!(
            (
                v["pubkeys"][0]["state"].as_str(),
                v["pubkeys"][1]["state"].as_str()
            ),
            (Some("active"), Some("next"))
        );
        assert!(
            v["pubkeys"][0]["key"]
                .as_str()
                .unwrap()
                .starts_with("wscage-mldsa44-ed25519 ")
        );
        assert_eq!(get(Health::Draining, "status").0, 503);
        let (code, body) = get(Health::Unavailable, "metrics");
        assert_eq!(code, 200);
        assert!(
            body.contains("\nwscaged_accepting_connections 0\n")
                && body.ends_with("wscaged_cleanup_failures_total 0\n")
        );
        assert!(body.contains("\nwscaged_streams{kind=\"tcp\"} 1\n") && !body.contains(ID));
    }

    #[test]
    fn limits_each_address() {
        let now = Instant::now();
        let mut l = Limiter::new(1.0, 2.0);
        let a = |s: &str| s.parse().unwrap();
        assert!(
            l.take(a("192.0.2.1"), now)
                && l.take(a("::ffff:192.0.2.1"), now)
                && !l.take(a("192.0.2.1"), now)
        );
        assert!(l.take(a("192.0.2.2"), now));
        assert!(
            l.take(a("2001:db8::1"), now)
                && l.take(a("2001:db8::2"), now)
                && !l.take(a("2001:db8::3"), now)
        );
        assert!(l.take(a("192.0.2.1"), now + std::time::Duration::from_secs(1)));
    }
}
