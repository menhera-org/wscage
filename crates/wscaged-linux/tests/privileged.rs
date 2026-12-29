//! Tests that need root. They run only with `WSCAGE_PRIVILEGED_TESTS=1`, inside a disposable
//! container or virtual machine, and change nothing outside namespaces that they create.
//! There is no test harness, because forking requires a single-threaded process.

use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsFd as _;
use std::time::Duration;
use wscaged_linux::netlink::Netlink;
use wscaged_linux::nft::{self, Acl};
use wscaged_linux::process::{self, Ended};
use wscaged_linux::seccomp::{self, Role};
use wscaged_linux::{ipc, ns, privilege};

fn main() {
    if std::env::var_os("WSCAGE_PRIVILEGED_TESTS").is_none_or(|v| v != "1") {
        println!("skipped: set WSCAGE_PRIVILEGED_TESTS=1 in a disposable container");
        return;
    }
    for (name, test) in [
        ("privilege_drop", privilege_drop as fn()),
        ("signals_and_status", signals_and_status),
        ("isolated_results", isolated_results),
        ("cage_policy", cage_policy),
        ("dial_policy", dial_policy),
    ] {
        // A fresh network namespace per test. A panic becomes status 101.
        let child = process::spawn(process::NEWNET | process::NEWNS, None, || {
            test();
            0
        });
        let end = child.expect("spawn").reap(true).expect("reap");
        assert_eq!(end, Some(Ended::Status(0)), "{name}");
        println!("{name} ok");
    }
}

fn privilege_drop() {
    privilege::drop_to(12345, 12346, Some(std::path::Path::new("/var"))).unwrap();
    assert!(std::fs::read("/etc/passwd").is_err());
    seccomp::apply(Role::Sealed).unwrap();
    assert!(std::fs::File::open("/etc/passwd").is_err());
    assert!(privilege::drop_to(0, 0, None).is_err());
}

fn signals_and_status() {
    let c = process::spawn(0, None, || 7).unwrap();
    assert_eq!(c.reap(true).unwrap(), Some(Ended::Status(7)));
    let c = process::spawn(0, None, || {
        std::thread::sleep(Duration::from_secs(60));
        0
    })
    .unwrap();
    assert_eq!(c.reap(false).unwrap(), None);
    c.kill(9).unwrap();
    assert_eq!(c.reap(true).unwrap(), Some(Ended::Signal(9)));
}

fn isolated_results() {
    let (v, fds) = process::isolated(|| Ok((vec![1u8; 100_000], vec![ns::own_net()?]))).unwrap();
    assert_eq!((v.len(), fds.len()), (100_000, 1));
    assert_eq!(
        ns::id_of(&fds[0]).unwrap(),
        ns::id_of(ns::own_net().unwrap()).unwrap()
    );
    assert_eq!(
        process::isolated::<()>(|| Err("no".into())).unwrap_err(),
        "no"
    );
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn reachable(to: &str) -> bool {
    TcpStream::connect_timeout(
        &to.parse::<SocketAddr>().unwrap(),
        Duration::from_millis(400),
    )
    .is_ok()
}

/// Builds the host side and the cage side of a session network, then changes its policy.
fn cage_policy() {
    let (ours, theirs) = ipc::pair().unwrap();
    let cage = process::spawn(process::NEWNET, None, || {
        let wait = || ipc::recv::<Vec<String>>(&theirs, true).unwrap().unwrap().0;
        wait();
        let nl = Netlink::route().unwrap();
        let eth = ns::interface_index("eth0").unwrap();
        for (a, len, gw) in [("10.9.0.2", 32, "10.9.0.1"), ("fd00:9::2", 128, "fe80::1")] {
            nl.add_address(eth, ip(a), len).unwrap();
            nl.set_up(eth).unwrap();
            nl.add_route(None, Some(ip(gw)), eth).unwrap();
        }
        // An address that was not assigned to this cage.
        nl.add_address(eth, ip("10.9.0.66"), 32).unwrap();
        ipc::send(&theirs, &true, &[], true).unwrap();
        loop {
            let targets = wait();
            if targets.is_empty() {
                return 0;
            }
            let r: Vec<bool> = targets
                .iter()
                .map(|t| match t.strip_prefix("spoof ") {
                    None => reachable(t),
                    Some(t) => {
                        let s = std::net::UdpSocket::bind("10.9.0.66:0").unwrap();
                        s.send_to(b"x", t).is_ok()
                    }
                })
                .collect();
            ipc::send(&theirs, &r, &[], true).unwrap();
        }
    })
    .unwrap();
    let nl = Netlink::route().unwrap();
    nl.set_up(ns::interface_index("lo").unwrap()).unwrap();
    nl.add_veth("wsc0", "eth0", cage.pid).unwrap();
    let host = ns::interface_index("wsc0").unwrap();
    for a in ["10.9.0.1", "10.9.0.100", "10.9.0.200"] {
        nl.add_address(host, ip(a), 32).unwrap();
    }
    for (a, len) in [("fe80::1", 64), ("fd00:9::100", 128)] {
        nl.add_address(host, ip(a), len).unwrap();
    }
    nl.set_up(host).unwrap();
    nl.add_route(Some(ip("10.9.0.2")), None, host).unwrap();
    nl.add_route(Some(ip("fd00:9::2")), None, host).unwrap();
    let _l = TcpListener::bind("[::]:80").unwrap();
    let spoofed = std::net::UdpSocket::bind("10.9.0.100:53").unwrap();
    spoofed
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();

    let nf = Netlink::netfilter().unwrap();
    let addresses = [ip("10.9.0.2"), ip("fd00:9::2")];
    let set = |allow: &[&str], deny: &[&str], deny_host| {
        let list = |l: &[&str]| l.iter().map(|p| p.parse().unwrap()).collect();
        let acl = Acl {
            allow: list(allow),
            deny: list(deny),
            deny_host,
        };
        nft::set_cage(&nf, "wscage_0", "wsc0", &addresses, &acl).unwrap();
    };
    let ask = |t: &[&str]| {
        let t: Vec<String> = t.iter().map(|s| s.to_string()).collect();
        ipc::send(&ours, &t, &[], true).unwrap();
    };
    let all = ["10.9.0.100:80", "10.9.0.200:80", "[fd00:9::100]:80"];
    let results = || ipc::recv::<Vec<bool>>(&ours, true).unwrap().unwrap().0;
    set(&["0.0.0.0/0", "::/0"], &[], false);
    ask(&["configure"]);
    assert!(ipc::recv::<bool>(&ours, true).unwrap().unwrap().0);
    let check = |want: [bool; 3], what: &str| {
        ask(&all);
        assert_eq!(results(), want, "{what}");
    };
    check([true, true, true], "allow all");
    set(&["0.0.0.0/0", "::/0"], &["10.9.0.200/32"], false);
    check([true, false, true], "deny wins over allow");
    set(&["10.9.0.200/32"], &[], false);
    check([false, true, false], "default deny");
    set(&["0.0.0.0/0", "::/0"], &[], true);
    check([false, false, false], "deny_host");
    set(&["0.0.0.0/0", "::/0"], &[], false);
    ask(&["spoof 10.9.0.100:53"]);
    results();
    assert!(
        spoofed.recv(&mut [0; 8]).is_err(),
        "a foreign source address passed"
    );
    // The host may not open connections into the cage: the cage answers with a reset at best,
    // but the policy must drop the packet, so that this times out.
    let to = "10.9.0.2:81".parse().unwrap();
    let e = TcpStream::connect_timeout(&to, Duration::from_millis(400)).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::TimedOut, "{e}");
    nf.forget_flows(addresses[0]).unwrap();
    nf.forget_flows(addresses[1]).unwrap();
    nft::remove(&nf, "wscage_0").unwrap();
    nft::remove(&nf, "wscage_0").unwrap();
    ask(&[]);
    assert_eq!(cage.reap(true).unwrap(), Some(Ended::Status(0)));
}

fn dial_policy() {
    let nl = Netlink::route().unwrap();
    nl.set_up(ns::interface_index("lo").unwrap()).unwrap();
    let _a = TcpListener::bind("127.0.0.1:80").unwrap();
    let _b = TcpListener::bind("127.0.0.1:81").unwrap();
    let nf = Netlink::netfilter().unwrap();
    nft::set_dial(&nf, "wscage_dial", 12345, ip("127.0.0.1"), 80).unwrap();
    let c = process::spawn(0, None, || {
        privilege::drop_to(12345, 12345, None).unwrap();
        assert!(reachable("127.0.0.1:80"));
        assert!(!reachable("127.0.0.1:81"));
        0
    })
    .unwrap();
    assert_eq!(c.reap(true).unwrap(), Some(Ended::Status(0)));
    assert!(reachable("127.0.0.1:81"), "other users are unaffected");
    let _ = nl.delete_link("missing").unwrap_err();
    let _ = c.pidfd.as_fd();
}
