//! Installs the server in a fresh, disposable container or virtual machine and uses it through the
//! real programs. It changes accounts, /etc/resolv.conf, routes and sysctls, and therefore runs
//! only as root with `WSCAGE_PRIVILEGED_TESTS=1`.
//!
//! The programs are taken from `WSCAGE_BIN_DIR`, or /usr/local/bin. The system needs `ip`, `script`
//! and `sysctl`, and the parts for sshd and systemd are skipped where those are missing.

#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use wscaged_linux::ns;

const V4: &str = "198.51.100.2";
const V6: &str = "[2001:db8:1::2]";
const ECHO: u16 = 7000;
const HOLD: u16 = 7001;
const EDGE: &str = "11111111-2222-4333-8444-555555555555";
const DROP_INS: &str = "/etc/wscaged.toml.d";

fn main() {
    if std::env::var_os("WSCAGE_PRIVILEGED_TESTS").is_none_or(|v| v != "1") {
        println!("skipped: set WSCAGE_PRIVILEGED_TESTS=1 in a disposable container");
        return;
    }
    assert!(
        !Path::new("/etc/wscaged.toml").exists(),
        "this system has an installation of wscaged"
    );
    let bin = std::env::var("WSCAGE_BIN_DIR").unwrap_or("/usr/local/bin".into());
    let path = format!("{bin}:/usr/sbin:/usr/bin:/sbin:/bin");
    // SAFETY: there is only one thread yet.
    unsafe {
        std::env::set_var("PATH", path);
        std::env::set_var("HOME", "/root");
        std::env::set_var("TERM", "xterm");
    }
    network();
    std::thread::spawn(peers).join().unwrap();

    let mut t = Test {
        gateway: String::new(),
        server: None,
    };
    let steps: &[Step] = &[
        ("setup_and_check", setup_and_check),
        ("key_exchange", key_exchange),
        ("terminal", terminal),
        ("cages_are_separate", cages_are_separate),
        ("streams_over_every_transport", streams_over_every_transport),
        ("policy", policy),
        ("multiplexing", multiplexing),
        ("certificate_rotation", certificate_rotation),
        ("revocation", revocation),
        ("crashes", crashes),
        ("ssh", ssh),
        ("translation", translation),
        ("systemd", systemd),
    ];
    for (name, step) in steps {
        step(&mut t);
        println!("{name} ok");
    }
}

type Step = (&'static str, fn(&mut Test));

struct Test {
    /// Address of the default profile.
    gateway: String,
    server: Option<Child>,
}

impl Test {
    fn serve(&mut self) {
        let log = fs::File::create("/root/serve.log").unwrap();
        let c = Command::new("wscaged").arg("serve").stderr(log).spawn();
        self.server = Some(c.unwrap());
        until("the server is ready", || {
            fs::read_to_string("/root/serve.log")
                .unwrap()
                .contains("ready")
        });
    }

    fn stop(&mut self) {
        let mut c = self.server.take().unwrap();
        ok("kill", &["-TERM", &c.id().to_string()]);
        assert!(c.wait().unwrap().success(), "a clean shutdown");
        assert_clean();
    }
}

fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !f() {
        assert!(
            Instant::now() < end,
            "timeout: {what}\n{}",
            fs::read_to_string("/root/serve.log").unwrap_or_default()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Runs a command. Returns its status, stdout and stderr.
fn run(program: &str, args: &[&str], input: &[u8]) -> (i32, Vec<u8>, String) {
    let mut c = Command::new("timeout")
        .args(["40", program])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = c.stdin.take().unwrap();
    let input = input.to_vec();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(&input);
    });
    let out = c.wait_with_output().unwrap();
    writer.join().unwrap();
    let err = String::from_utf8_lossy(&out.stderr).into_owned();
    (out.status.code().unwrap_or(-1), out.stdout, err)
}

fn ok_with(program: &str, args: &[&str], input: &[u8]) -> String {
    let (status, out, err) = run(program, args, input);
    assert_eq!(status, 0, "{program} {args:?}: {err}");
    String::from_utf8_lossy(&out).into_owned()
}

fn ok(program: &str, args: &[&str]) -> String {
    ok_with(program, args, b"")
}

fn fails(program: &str, args: &[&str], why: &str) {
    let (status, out, err) = run(program, args, b"");
    assert!(
        status != 0 && err.contains(why),
        "{program} {args:?}: {status} {err}"
    );
    assert!(
        out.is_empty(),
        "{program} {args:?} wrote to stdout: {out:?}"
    );
}

fn drop_in(name: &str, text: &str) {
    let p = format!("{DROP_INS}/{name}");
    fs::write(&p, text).unwrap();
    ok("chmod", &["600", &p]);
}

/// Types `input` into a terminal and returns everything that it shows.
fn shell(args: &str, input: &str) -> (i32, String) {
    let cmd = format!("wscage {args}");
    let (status, out, _) = run("script", &["-qec", &cmd, "/dev/null"], input.as_bytes());
    (
        status,
        String::from_utf8_lossy(&out)
            .replace('\r', "")
            .replace("\u{1b}[?2004h", "")
            .replace("\u{1b}[?2004l", ""),
    )
}

fn blob() -> Vec<u8> {
    let mut x = 1u32;
    let next = |_| {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        x as u8
    };
    (0..3_000_000).map(next).collect()
}

/// Sends a file through the echo service, which checks both directions and both ends of data.
fn echo(args: &[&str], host: &str) {
    let data = blob();
    let to = format!("{host}:{ECHO}");
    let (status, out, err) = run("wscage", &[&["proxy"], args, &[&to]].concat(), &data);
    assert_eq!(status, 0, "{args:?} {host}: {err}");
    assert!(
        out == data,
        "{args:?} {host}: {} of {} bytes",
        out.len(),
        data.len()
    );
}

/// A stream that stays open until its standard input closes.
fn hold(args: &[&str]) -> Child {
    let to = format!("{V4}:{HOLD}");
    let mut c = Command::new("wscage")
        .arg("proxy")
        .args(args)
        .arg(to)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    // The service greets, so that the stream is known to be open.
    let mut hello = [0; 3];
    c.stdout.as_mut().unwrap().read_exact(&mut hello).unwrap();
    assert_eq!(&hello, b"hi\n");
    c
}

fn still_works(c: &mut Child) {
    c.stdin.as_mut().unwrap().write_all(b"ping\n").unwrap();
    let mut b = [0; 5];
    c.stdout.as_mut().unwrap().read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping\n");
}

fn ends_badly(mut c: Child) {
    let mut status = None;
    until("the stream ends", || {
        status = c.try_wait().unwrap();
        status.is_some()
    });
    assert!(!status.unwrap().success());
}

fn sessions() -> Vec<String> {
    let t = ok("wscaged", &["sessions"]);
    t.lines().skip(1).map(Into::into).collect()
}

/// Nothing may outlive the sessions and the server.
fn assert_clean() {
    until("everything is reclaimed", || {
        let links = ok("ip", &["-o", "link"]);
        let journal = fs::read_dir("/run/wscaged/journal").map_or(0, |d| d.count());
        let cgroups = fs::read_dir("/sys/fs/cgroup/wscaged/connections").map_or(0, |d| {
            d.filter(|e| e.as_ref().unwrap().path().is_dir()).count()
        });
        !links.contains("wsc") && journal == 0 && cgroups == 0
    });
}

// ---- surroundings ----

/// The namespace `up` plays the rest of the network.
fn network() {
    let ip = |args: &str| ok("ip", &args.split(' ').collect::<Vec<_>>());
    if Path::new("/run/netns/up").exists() {
        ip("netns del up");
    }
    ip("netns add up");
    ip("link add up0 type veth peer name eth0 netns up");
    ip("addr add 198.51.100.1/24 dev up0");
    ip("addr add 2001:db8:1::1/64 dev up0 nodad");
    ip("link set up0 up");
    ip("route replace default via 198.51.100.2");
    ip("route replace default via 2001:db8:1::2");
    ip("-n up link set lo up");
    ip("-n up addr add 198.51.100.2/24 dev eth0");
    ip("-n up addr add 2001:db8:1::2/64 dev eth0 nodad");
    ip("-n up link set eth0 up");
    ip("-n up route add default via 198.51.100.1");
    ip("-n up route add default via 2001:db8:1::1");
    ok("sysctl", &["-qw", "net.ipv4.ip_forward=1"]);
    ok("sysctl", &["-qw", "net.ipv6.conf.all.forwarding=1"]);
    let _ = fs::remove_file("/etc/resolv.conf");
    fs::write("/etc/resolv.conf", format!("nameserver {V4}\n")).unwrap();
    ok("chmod", &["644", "/etc/resolv.conf"]);
    let cg = Path::new("/sys/fs/cgroup");
    fs::write(cg.join("cgroup.subtree_control"), "+cpu +memory +pids").unwrap();
    let _ = fs::create_dir(cg.join("wscaged"));
}

/// Echo, a service that talks first, and a name server that knows one name.
fn peers() {
    ns::enter_net(ns::named_net("up").unwrap()).unwrap();
    let copy = |mut s: TcpStream| {
        let mut b = vec![0; 65536];
        while let Ok(n @ 1..) = s.read(&mut b) {
            if s.write_all(&b[..n]).is_err() {
                return;
            }
        }
        let _ = s.shutdown(std::net::Shutdown::Write);
    };
    let listen = |port: u16, greeting: &'static [u8]| {
        let l = TcpListener::bind(("::", port)).unwrap();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                std::thread::spawn(move || {
                    let _ = s.write_all(greeting);
                    copy(s);
                });
            }
        });
    };
    listen(ECHO, b"");
    listen(HOLD, b"hi\n");
    let dns = UdpSocket::bind((V4, 53)).unwrap();
    std::thread::spawn(move || {
        let mut b = [0; 512];
        while let Ok((n, from)) = dns.recv_from(&mut b) {
            let _ = dns.send_to(&dns_answer(&b[..n]), from);
        }
    });
}

fn dns_answer(q: &[u8]) -> Vec<u8> {
    let end = 12 + q[12..].iter().position(|b| *b == 0).unwrap() + 5;
    let known = q[12..end - 4].eq_ignore_ascii_case(b"\x06target\x04test\x00");
    let data: &[u8] = match q[end - 3] {
        1 => &[198, 51, 100, 2],
        _ => &[0x20, 1, 0x0d, 0xb8, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
    };
    let mut a = q[..2].to_vec();
    a.extend([0x81, if known { 0x80 } else { 0x83 }]);
    a.extend([0, 1, 0, known.into(), 0, 0, 0, 0]);
    a.extend(&q[12..end]);
    if known {
        a.extend([
            0xc0,
            12,
            0,
            q[end - 3],
            0,
            1,
            0,
            0,
            0,
            1,
            0,
            data.len() as u8,
        ]);
        a.extend(data);
    }
    a
}

/// Writes a self-signed certificate for `gw.test`.
fn certificate(cert: &str, key: &str) {
    let k = rcgen::generate_simple_self_signed(["gw.test".to_string()]).unwrap();
    fs::write(cert, k.cert.pem()).unwrap();
    let _ = fs::remove_file(key);
    fs::write(key, k.signing_key.serialize_pem()).unwrap();
    ok("chmod", &["600", key]);
}

// ---- steps ----

fn setup_and_check(t: &mut Test) {
    fails("wscaged", &["check"], "does not exist");
    let first = ok("wscaged", &["setup", "-n"]);
    let files = || {
        let read = |p| fs::read(p).unwrap();
        (
            read("/etc/wscaged.toml"),
            read("/var/lib/wscaged/host.wscage.priv"),
        )
    };
    let before = files();
    assert!(first.contains("Installed.") && !first.contains("Still needed"));
    assert!(ok("wscaged", &["setup", "-n"]).contains("nothing was changed"));
    assert_eq!(files(), before);
    // The defaults suffice, and an empty manifest does not.
    assert_eq!(ok("wscaged", &["check"]), "The check passed.\n");
    assert_clean();
    let exports = fs::read_to_string("/etc/wscaged/exports.toml").unwrap();
    fs::write("/etc/wscaged/exports.toml", "").unwrap();
    fails("wscaged", &["check"], "unfinished");
    fs::write("/etc/wscaged/exports.toml", exports).unwrap();
    drop_in(
        "10-site.toml",
        &format!(
            "[network]\nipv4_pool = \"10.77.0.0/24\"\nipv6_pool = \"2001:db8:77::/64\"\ndns = [\"{V4}\"]\n"
        ),
    );
    assert_eq!(ok("wscaged", &["check"]), "The check passed.\n");
    assert_clean();
    t.serve();
    t.gateway = format!("{}@127.0.0.1", ok("wscaged", &["server-uuid"]).trim());
}

fn key_exchange(t: &mut Test) {
    let g = t.gateway.as_str();
    let to = format!("{V4}:{ECHO}");
    fails(
        "wscage",
        &["proxy", "--no-tls", g, &to],
        "No default client key found",
    );
    let line = ok("wscage", &["keygen"]);
    assert_eq!(line, ok("wscage", &["public-key"]));
    fails("wscage", &["proxy", "--no-tls", g, &to], "no trusted key");
    // A pin that names another gateway key must hold against --tofu.
    let other = ok("wscage", &["keygen", "other"]);
    ok_with("wscage", &["trust-gateway", g], other.as_bytes());
    fails(
        "wscage",
        &["proxy", "--no-tls", "--tofu", g, &to],
        "wscage:",
    );
    fs::remove_file("/root/.wscage/known_gateways").unwrap();
    let host = ok("wscaged", &["public-key"]);
    ok_with("wscage", &["trust-gateway", g], host.as_bytes());
    // Not enrolled yet.
    fails("wscage", &["proxy", "--no-tls", g, &to], "wscage:");
    ok_with("wscaged", &["authorize-client"], line.as_bytes());
    echo(&["--no-tls", g], V4);
    fails(
        "wscage",
        &["proxy", "--no-tls", "--identity", "other", g, &to],
        "wscage:",
    );
}

fn terminal(t: &mut Test) {
    fs::write("/root/canary", "canary").unwrap();
    fs::write("/usr/share/exported", "exported").unwrap();
    let script = "stty -echo; PS1=\nid -u; pwd; cat /usr/share/exported; echo\n\
         ls /root /home /var/lib/wscaged /run/wscaged /etc/shadow; ls -A /home\n\
         grep CapEff /proc/self/status; grep NoNewPrivs /proc/self/status; ps -e | wc -l\n\
         touch /usr/share/x; unshare -U true; mount -t tmpfs none /tmp\n\
         X=kept; cd /tmp\necho $X $PWD; getent ahostsv4 target.test | head -1\n\
         stty size; exec 3<>/dev/tcp/198.51.100.2/7001; head -c 3 <&3\nexit 7\n";
    let (status, out) = shell(&format!("--no-tls {}", t.gateway), script);
    for want in [
        "1000\n/work\nexported\n",
        "cannot access '/root'",
        "cannot access '/var/lib/wscaged'",
        "cannot access '/etc/shadow'",
        "CapEff:\t0000000000000000",
        "NoNewPrivs:\t1",
        "'/usr/share/x': Read-only file system",
        "unshare failed: Operation not permitted",
        "kept /tmp\n198.51.100.2",
        "hi\n",
    ] {
        assert!(out.contains(want), "{want:?} is missing from {out}");
    }
    assert!(!out.contains("canary"), "{out}");
    assert_eq!(status, 7, "{out}");
    until("the session ends", || sessions().is_empty());
    assert_clean();
}

fn cages_are_separate(t: &mut Test) {
    let g = t.gateway.clone();
    let a = std::thread::spawn(move || {
        shell(
            &format!("--no-tls {g}"),
            "echo A > mine; sleep 4; cat mine; ls /proc | grep -c '^[0-9]'\nexit\n",
        )
    });
    std::thread::sleep(Duration::from_secs(1));
    let (_, b) = shell(&format!("--no-tls {}", t.gateway), "ls -A | wc -l\nexit\n");
    assert!(b.contains("\n0\n"), "{b}");
    let (_, a) = a.join().unwrap();
    assert!(a.contains("\nA\n"), "{a}");
}

fn streams_over_every_transport(t: &mut Test) {
    fs::write("/etc/hosts", "127.0.0.1 localhost gw.test\n").unwrap();
    certificate("/etc/wscaged/tls.crt", "/etc/wscaged/tls.key");
    fs::copy("/etc/wscaged/tls.crt", "/root/ca.crt").unwrap();
    drop_in(
        "50-tls.toml",
        &format!(
            "[ingress.tls]\nbind_address = \"127.0.0.1\"\nport = 8443\ntls = true\n\
             tls_cert_chain = \"/etc/wscaged/tls.crt\"\ntls_private_key = \"/etc/wscaged/tls.key\"\n\
             [profile.edge]\nuuid = \"{EDGE}\"\ningress = {{ endpoint = \"tls\" }}\nmax_channels_per_connection = 4\n\
             [profile.edge.egress]\nendpoint = \"default\"\nallow = [\"198.51.100.0/24\"]\n\
             [principal.default]\nprofiles = [\"default\", \"edge\"]\n"
        ),
    );
    // A new listener needs a restart.
    fails("wscaged", &["reload"], "restart");
    t.stop();
    t.serve();
    let host = ok("wscaged", &["public-key"]);
    ok_with(
        "wscage",
        &["trust-gateway", &format!("{EDGE}@gw.test:8443")],
        host.as_bytes(),
    );
    let mut settings = String::new();
    for v in ["http1", "h2", "h3"] {
        settings += &format!(
            "[gateways.{v}]\nauthority = \"gw.test:8443\"\nserver_uuid = \"{EDGE}\"\n\
             http_version = \"{v}\"\nca_file = \"/root/ca.crt\"\n"
        );
    }
    fs::write("/root/.wscage/config.toml", settings).unwrap();
    echo(&["--no-tls", &t.gateway], V6);
    echo(&["--no-tls", "--use-api", &t.gateway], V6);
    echo(&["--no-tls", &t.gateway], "target.test");
    for v in ["http1", "h2", "h3"] {
        echo(&[v], V4);
        echo(&["--use-api", "--ua", "e2e/1 (test)", v], V4);
        let (status, out) = shell(&format!("terminal {v}"), "echo $((6*7))\nexit 3\n");
        assert!(status == 3 && out.contains("\n42\n"), "{v}: {out}");
    }
    fails(
        "wscage",
        &["proxy", "h2", &format!("{V6}:{ECHO}")],
        "did not open",
    );
    fails(
        "wscage",
        &["proxy", "h2", "unknown.test:22"],
        "did not open",
    );
}

fn policy(t: &mut Test) {
    let mut held = hold(&["--no-tls", &t.gateway]);
    still_works(&mut held);
    // Unrelated changes leave the stream alone, and invalid ones change nothing.
    drop_in("90-acl.toml", "[profile.edge.egress]\nallow = []\n");
    ok("wscaged", &["reload"]);
    still_works(&mut held);
    fails(
        "wscage",
        &["proxy", "h2", &format!("{V4}:{ECHO}")],
        "did not open",
    );
    drop_in("90-acl.toml", "[profile.default.egress]\nallow = 1\n");
    fails("wscaged", &["reload"], "90-acl.toml");
    still_works(&mut held);
    drop_in(
        "90-acl.toml",
        &format!("[profile.default.egress]\ndeny = [\"{V4}/32\"]\n"),
    );
    ok("wscaged", &["reload"]);
    ends_badly(held);
    let (_, out) = shell(
        &format!("--no-tls {}", t.gateway),
        "timeout 3 bash -c 'exec 3<>/dev/tcp/198.51.100.2/7001; head -c 3 <&3' || echo blocked\nexit\n",
    );
    assert!(out.contains("\nblocked\n"), "{out}");
    fs::remove_file(format!("{DROP_INS}/90-acl.toml")).unwrap();
    ok("wscaged", &["reload"]);
    echo(&["--no-tls", &t.gateway], V4);
}

fn multiplexing(_: &mut Test) {
    let log = fs::File::create("/root/mux.log").unwrap();
    let mut broker = Command::new("wscage")
        .args(["mux", "h2"])
        .stderr(log)
        .spawn()
        .unwrap();
    until("the broker is ready", || {
        fs::read_to_string("/root/mux.log")
            .unwrap()
            .contains("ready")
    });
    let mut held = [hold(&["--mux", "h2"]), hold(&["--mux", "h2"])];
    echo(&["--mux", "h2"], V4);
    let (status, out) = shell("terminal --mux h2", "echo $((6*7))\nexit 5\n");
    assert!(status == 5 && out.contains("\n42\n"), "{out}");
    let more = [hold(&["--mux", "h2"]), hold(&["--mux", "h2"])];
    fails(
        "wscage",
        &["proxy", "--mux", "h2", &format!("{V4}:{ECHO}")],
        "no more streams",
    );
    held.iter_mut().for_each(still_works);
    for mut c in held.into_iter().chain(more) {
        drop(c.stdin.take());
        assert!(c.wait().unwrap().success());
    }
    ok("kill", &["-INT", &broker.id().to_string()]);
    assert!(broker.wait().unwrap().success());
}

fn certificate_rotation(_: &mut Test) {
    let mut held = [hold(&["h2"]), hold(&["h3"])];
    let old_key = fs::read("/etc/wscaged/tls.key").unwrap();
    certificate("/etc/wscaged/tls.crt", "/etc/wscaged/tls.key");
    let new_key = fs::read("/etc/wscaged/tls.key").unwrap();
    fs::write("/etc/wscaged/tls.key", old_key).unwrap();
    fails("wscaged", &["reload"], "does not fit");
    echo(&["h3"], V4);
    fs::write("/etc/wscaged/tls.key", new_key).unwrap();
    ok("wscaged", &["reload"]);
    for v in ["http1", "h2", "h3"] {
        let to = format!("{V4}:{ECHO}");
        fails("wscage", &["proxy", v, &to], "wscage:");
    }
    fs::copy("/etc/wscaged/tls.crt", "/root/ca.crt").unwrap();
    echo(&["h2"], V4);
    echo(&["h3"], V4);
    for c in &mut held {
        still_works(c);
        drop(c.stdin.take());
        assert!(c.wait().unwrap().success());
    }
}

fn revocation(t: &mut Test) {
    let line = ok("wscage", &["public-key", "other"]);
    ok_with("wscaged", &["authorize-client"], line.as_bytes());
    let mut kept = hold(&["--no-tls", &t.gateway]);
    let lost = hold(&["--no-tls", "--identity", "other", &t.gateway]);
    let print = ok("wscage", &["fingerprint", "other"]);
    ok("wscaged", &["revoke-client", print.trim()]);
    ends_badly(lost);
    still_works(&mut kept);
    let (_, _, err) = run("wscaged", &["authorize-client"], line.as_bytes());
    assert!(err.contains("revoked"), "{err}");
    let id = sessions()[0].split(' ').next().unwrap().to_string();
    ok("wscaged", &["terminate", &id]);
    ends_badly(kept);
}

/// Kills one process of the server by its account, or a worker by its parent.
fn kill_role(account: &str) {
    ok("pkill", &["-KILL", "-u", account]);
}

fn crashes(t: &mut Test) {
    for account in ["wscaged-worker", "wscaged-auth", "wscaged"] {
        let c = hold(&["--no-tls", &t.gateway]);
        kill_role(account);
        if account == "wscaged-auth" {
            // Established connections do not need the authenticator.
            let mut c = c;
            still_works(&mut c);
            drop(c.stdin.take());
            c.wait().unwrap();
        } else {
            ends_badly(c);
        }
        let to = format!("{V4}:{ECHO}");
        until("a replacement serves", || {
            run("wscage", &["proxy", "--no-tls", &t.gateway, &to], b"x").1 == b"x"
        });
    }
    // The manager itself dies in the middle of a session.
    let g = t.gateway.clone();
    let user =
        std::thread::spawn(move || shell(&format!("--no-tls {g}"), "sleep 1000 & sleep 1000\n"));
    until("the terminal runs", || {
        sessions().iter().any(|s| s.contains("terminal"))
    });
    let mut server = t.server.take().unwrap();
    server.kill().unwrap();
    server.wait().unwrap();
    assert_ne!(user.join().unwrap().0, 0);
    t.serve();
    assert_clean();
    let left = run("pgrep", &["-x", "sleep"], b"").0;
    assert_ne!(left, 0, "a process of the lost cage survived");
    echo(&["--no-tls", &t.gateway], V4);
}

fn ssh(t: &mut Test) {
    if !Path::new("/usr/sbin/sshd").exists() {
        print!("(skipped: no sshd) ");
        return;
    }
    let _ = fs::create_dir("/run/sshd");
    fs::create_dir_all("/root/.ssh").unwrap();
    for key in ["/root/host", "/root/.ssh/id"] {
        let _ = fs::remove_file(key);
        ok("ssh-keygen", &["-q", "-t", "ed25519", "-N", "", "-f", key]);
    }
    fs::copy("/root/.ssh/id.pub", "/root/.ssh/authorized_keys").unwrap();
    ok("chmod", &["-R", "go=", "/root/.ssh"]);
    ok(
        "ip",
        &[
            "netns",
            "exec",
            "up",
            "/usr/sbin/sshd",
            "-f",
            "/dev/null",
            "-h",
            "/root/host",
            "-p",
            "22",
            "-o",
            "PidFile=/run/sshd-e2e.pid",
            "-o",
            "Subsystem=sftp internal-sftp",
        ],
    );
    let host = fs::read_to_string("/root/host.pub").unwrap();
    fs::write("/root/.ssh/known_hosts", format!("target.test {host}")).unwrap();
    let config = format!(
        "Host target.test\n  ProxyCommand wscage proxy --no-tls {} %h:%p\n  IdentityFile /root/.ssh/id\n  BatchMode yes\n",
        t.gateway
    );
    fs::write("/root/.ssh/config", config).unwrap();
    let (status, out, err) = run("ssh", &["target.test", "wc -c; exit 9"], &blob());
    assert_eq!((status, &out[..]), (9, &b"3000000\n"[..]), "{err}");
    fs::write("/root/blob", blob()).unwrap();
    ok(
        "scp",
        &["-q", "/root/blob", "target.test:/root/blob-copied"],
    );
    assert!(fs::read("/root/blob-copied").unwrap() == blob());
    let pid = fs::read_to_string("/run/sshd-e2e.pid").unwrap();
    ok("kill", &[pid.trim()]);
}

/// Without pools and resolvers, terminals use a private pool with NAT and the host's resolver.
fn translation(t: &mut Test) {
    // The peer has a route back to the host. Without translation its answers would arrive.
    let route = "-n up route add blackhole 10.213.0.0/19";
    ok("ip", &route.split(' ').collect::<Vec<_>>());
    let site = format!("{DROP_INS}/10-site.toml");
    let text = fs::read_to_string(&site).unwrap();
    fs::remove_file(&site).unwrap();
    fails("wscaged", &["reload"], "restart");
    t.stop();
    t.serve();
    let (status, out) = shell(
        &format!("--no-tls {}", t.gateway),
        "getent ahostsv4 target.test | head -1\n\
         exec 3<>/dev/tcp/198.51.100.2/7001; head -c 3 <&3\nexit 6\n",
    );
    assert!(
        out.contains("198.51.100.2 ") && out.contains("hi\n"),
        "{out}"
    );
    assert_eq!(status, 6, "{out}");
    drop_in("10-site.toml", &text);
    t.stop();
    t.serve();
}

fn systemd(t: &mut Test) {
    t.stop();
    if !Path::new("/run/systemd/system").exists() {
        print!("(skipped: no systemd) ");
        return;
    }
    if run("wscaged", &["install-systemd", "--help"], b"").0 != 0 {
        print!("(skipped: built without install-systemd) ");
        return;
    }
    let out = ok("wscaged", &["install-systemd", "-n"]);
    assert!(out.contains("enabled and running"), "{out}");
    for unit in ["wscaged", "wscaged-check"] {
        let state = ok("systemctl", &["--no-pager", "is-enabled", unit]);
        assert_eq!(state, "enabled\n");
    }
    echo(&["--no-tls", &t.gateway], V4);
    let (status, _) = shell(&format!("--no-tls {}", t.gateway), "exit 4\n");
    assert_eq!(status, 4);
    let mut held = hold(&["--no-tls", &t.gateway]);
    ok("systemctl", &["--no-pager", "reload", "wscaged"]);
    still_works(&mut held);
    drop_in("90-bad.toml", "x = 1\n");
    let bad = run("systemctl", &["--no-pager", "reload", "wscaged"], b"");
    assert_ne!(bad.0, 0, "a rejected reload must be visible");
    fs::remove_file(format!("{DROP_INS}/90-bad.toml")).unwrap();
    still_works(&mut held);
    drop(held);
    let again = ok("wscaged", &["install-systemd", "-n"]);
    assert!(again.contains("enabled and running"), "{again}");
    ok("systemctl", &["--no-pager", "restart", "wscaged"]);
    echo(&["--no-tls", &t.gateway], V4);
    ok("systemctl", &["--no-pager", "stop", "wscaged"]);
    let state = run("systemctl", &["--no-pager", "is-failed", "wscaged"], b"");
    assert_ne!(state.0, 0, "{:?}", String::from_utf8_lossy(&state.1));
}
