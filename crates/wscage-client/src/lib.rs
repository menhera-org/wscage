//! The `wscage` command. See the `wscage` crate for the installable binary.

#![forbid(unsafe_code)]

/// Exposed for the fuzz targets only.
#[doc(hidden)]
pub mod addr;
mod proxy;
mod session;
mod store;
mod transport;

use clap::{Args, CommandFactory as _, Parser, Subcommand};
use session::{FirstUse, Session};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use store::{Config, Store, Target};
use wscage_protocol::keytext;
use wscage_protocol::mux::Open;
use wscage_protocol::suite::SigningKey;

type Res<T> = Result<T, String>;

/// Exit status of a connection command that failed before or without a remote result.
const CONNECTION_FAILED: u8 = 255;

/// Disposable terminals and TCP forwarding over untrusted WebSockets.
///
/// `wscage <UUID>@<HOST>[:PORT]` opens a terminal.
#[derive(Parser)]
#[command(name = "wscage", version, subcommand_negates_reqs = true)]
#[command(arg_required_else_help = true)]
struct Cli {
    /// Directory for keys, pins and settings instead of ~/.wscage; overrides WSCAGE_HOME
    #[arg(long, value_name = "DIR", global = true)]
    home: Option<PathBuf>,
    /// Settings file to use instead of config.toml in the wscage directory
    #[arg(long, value_name = "PATH", global = true)]
    config: Option<PathBuf>,
    /// Request /api/v1/wscage/<UUID>/ws from the gateway instead of /.well-known/wscage/<UUID>/ws
    #[arg(long, global = true)]
    use_api: bool,
    #[command(subcommand)]
    command: Option<Cmd>,
    /// Direct address: <UUID>@<HOST>[:PORT], or a WebSocket URL with the standard path
    #[arg(value_name = "GATEWAY", required = true, value_parser = direct_operand)]
    gateway: Option<String>,
    #[command(flatten)]
    connect: ConnectArgs,
}

/// A misspelled command must not look like a gateway.
fn direct_operand(s: &str) -> Result<String, String> {
    // `--no-tls` is unknown here, so accept whatever is valid with or without it.
    addr::parse_direct(s, false).map(|_| s.into())
}

/// Accepts only what cannot end the header or change on the way.
fn user_agent(s: &str) -> Result<http::HeaderValue, &'static str> {
    if s.is_empty() || s.trim() != s {
        return Err("must not be empty or begin or end with a space");
    }
    http::HeaderValue::from_str(s).map_err(|_| "must consist of printable ASCII characters")
}

#[derive(Subcommand)]
enum Cmd {
    /// Open one terminal
    Terminal {
        /// <UUID>@<HOST>[:PORT], a WebSocket URL with the standard path, or a name from config.toml
        gateway: String,
        #[command(flatten)]
        connect: ConnectArgs,
    },
    /// Relay stdin and stdout to a TCP destination, for use as an OpenSSH ProxyCommand
    Proxy {
        /// <UUID>@<HOST>[:PORT], a WebSocket URL with the standard path, or a name from config.toml
        gateway: String,
        /// FQDN:port, IPv4:port or [IPv6]:port
        destination: String,
        #[command(flatten)]
        connect: ConnectArgs,
    },
    /// Share one connection with other invocations that pass --mux
    Mux {
        /// <UUID>@<HOST>[:PORT], a WebSocket URL with the standard path, or a name from config.toml
        gateway: String,
        #[command(flatten)]
        connect: ConnectArgs,
    },
    /// Create a key pair and print its public key line
    Keygen {
        /// Name of the key pair
        #[arg(default_value = "default")]
        name: String,
        /// Label stored with the public key; empty for none
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,
    },
    /// Print a saved public key
    PublicKey {
        /// Name of the key pair
        #[arg(default_value = "default")]
        name: String,
        /// Print only the Base64 field
        #[arg(long)]
        base64: bool,
    },
    /// Print the fingerprint of a saved public key
    Fingerprint {
        /// Name of the key pair
        #[arg(default_value = "default")]
        name: String,
    },
    /// Read a gateway public key from stdin and pin it to a profile UUID
    TrustGateway {
        /// <UUID>@<HOST>[:PORT], a WebSocket URL with the standard path, or a name from config.toml
        gateway: String,
        /// Accept a replacement key, and let the current pins expire after this many days
        #[arg(long, value_name = "DAYS", num_args = 0..=1, default_missing_value = "30")]
        rotate: Option<u32>,
    },
    /// Print a shell completion script
    #[command(hide = true)]
    Completions { shell: String },
}

#[derive(Args, Clone, Default, PartialEq)]
struct ConnectArgs {
    /// Use ws:// and port 10987; wscage still authenticates and encrypts
    #[arg(long)]
    no_tls: bool,
    /// Verify TLS certificates with the system's trust store instead of the built-in roots
    #[arg(long)]
    system_roots: bool,
    /// Key pair to use for this invocation
    #[arg(long, value_name = "NAME")]
    identity: Option<String>,
    /// Ask before trusting an unknown gateway
    #[arg(long, conflicts_with = "tofu")]
    ask_tofu: bool,
    /// Trust an unknown gateway without asking
    #[arg(long)]
    tofu: bool,
    /// http, https, socks5 or socks5h URL, or 'direct'; overrides the environment
    #[arg(long, value_name = "URL")]
    forward_proxy: Option<String>,
    /// Send this User-Agent header to the gateway and an HTTP proxy; none is sent by default
    #[arg(long, value_name = "TEXT", value_parser = user_agent)]
    ua: Option<http::HeaderValue>,
    /// Attach to a running 'wscage mux' instead of connecting
    #[arg(long, conflicts_with_all = ["ask_tofu", "tofu", "ua"])]
    mux: bool,
}

fn parse(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Cli, clap::Error> {
    let cli = Cli::try_parse_from(args)?;
    // clap can forbid this itself only by also forbidding global options before a subcommand.
    if cli.command.is_some() && (cli.gateway.is_some() || cli.connect != ConnectArgs::default()) {
        let e = "connection options and the gateway belong after the subcommand";
        return Err(Cli::command().error(clap::error::ErrorKind::ArgumentConflict, e));
    }
    Ok(cli)
}

/// Runs the command line and returns the process status.
pub fn main() -> ExitCode {
    let cli = parse(std::env::args_os()).unwrap_or_else(|e| e.exit());
    match run(cli) {
        // Tokio's stdin thread may still block in read(2), so do not wait for it.
        Ok(code) => std::process::exit(code.into()),
        Err((code, e)) => {
            eprintln!("wscage: {e}");
            std::process::exit(code.into());
        }
    }
}

fn run(cli: Cli) -> Result<u8, (u8, String)> {
    let local = |r: Res<()>| r.map(|()| 0).map_err(|e| (1, e));
    let home = cli.home;
    let open = || Store::open(home.clone()).map_err(|e| (1, e));
    let (gateway, connect, what) = match cli.command {
        None => (cli.gateway.unwrap_or_default(), cli.connect, What::Terminal),
        Some(Cmd::Terminal { gateway, connect }) => (gateway, connect, What::Terminal),
        Some(Cmd::Mux { gateway, connect }) => (gateway, connect, What::Mux),
        Some(Cmd::Proxy {
            gateway,
            destination,
            connect,
        }) => (gateway, connect, What::Proxy(destination)),
        Some(Cmd::Keygen { name, comment }) => return local(keygen(&open()?, &name, comment)),
        Some(Cmd::PublicKey { name, base64 }) => return local(public_key(&open()?, &name, base64)),
        Some(Cmd::Fingerprint { name }) => {
            return local(
                open()?
                    .public_key(&name)
                    .and_then(|k| print(&k.0.fingerprint())),
            );
        }
        Some(Cmd::TrustGateway { gateway, rotate }) => {
            return local(trust_gateway(&open()?, cli.config, &gateway, rotate));
        }
        Some(Cmd::Completions { shell }) => return local(completions(&shell)),
    };
    Store::open(home)
        .and_then(|s| connection(&s, cli.config, cli.use_api, &gateway, connect, what))
        .map_err(|e| (CONNECTION_FAILED, e))
}

enum What {
    Terminal,
    Proxy(String),
    Mux,
}

fn connection(
    store: &Store,
    config: Option<PathBuf>,
    use_api: bool,
    gateway: &str,
    args: ConnectArgs,
    what: What,
) -> Res<u8> {
    // Every local decision comes first, so that a mistake never causes network traffic.
    let config = Config::load(store, config.as_deref())?;
    let mut target = config.resolve(gateway, args.no_tls, args.identity.as_deref())?;
    target.system_roots |= args.system_roots;
    target.endpoint.user_agent = args.ua;
    if use_api {
        target.endpoint.use_api()?;
    }
    let open = match &what {
        What::Proxy(dest) => {
            let (dest, port) = addr::parse_dest(dest).map_err(|e| format!("destination: {e}"))?;
            Some(Open::Tcp { dest, port })
        }
        What::Terminal => Some(session::open_pty()),
        What::Mux if args.mux => return Err("--mux does not apply to 'wscage mux'".into()),
        What::Mux => None,
    };
    let env = |n: &str| std::env::var_os(n).map(|v| v.to_string_lossy().into_owned());
    let e = &target.endpoint;
    let route = proxy::select(args.forward_proxy.as_deref(), env, e.tls, &e.host, e.port)?;
    let key = store.identity(&target.identity, &target.source)?;
    let first = match (args.tofu, args.ask_tofu) {
        (true, _) => FirstUse::Accept,
        (_, true) => FirstUse::Ask,
        _ => FirstUse::Refuse,
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())
        .and_then(|rt| {
            let r = rt.block_on(connected(
                store, &target, &key, route, first, args.mux, open, &what,
            ));
            rt.shutdown_background();
            r
        })
}

#[allow(clippy::too_many_arguments)]
async fn connected(
    store: &Store,
    target: &Target,
    key: &SigningKey,
    route: Option<proxy::Proxy>,
    first: FirstUse,
    attach: bool,
    open: Option<Open>,
    what: &What,
) -> Res<u8> {
    let scope = session::scope(target, key, route.as_ref());
    if attach {
        let link = session::attach(store, &scope, open.expect("mux was rejected")).await?;
        return front_end(link, what).await;
    }
    let mut s: Session = session::connect(store, target, key, route.as_ref(), first).await?;
    let Some(open) = open else {
        return session::broker(store, target, s, scope).await.map(|()| 0);
    };
    let link = session::open_direct(&s, open).await?;
    let result = front_end(link, what).await;
    s.conn.drain();
    // The stream already has its authenticated result; a rude close cannot change it.
    let _ = session::finish(&mut s.done).await;
    result
}

async fn front_end(
    link: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + 'static,
    what: &What,
) -> Res<u8> {
    match what {
        What::Proxy(_) => session::relay(link).await.map(|()| 0),
        _ => session::terminal(link).await,
    }
}

fn print(line: &str) -> Res<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("cannot write to stdout: {e}"))
}

fn keygen(store: &Store, name: &str, comment: Option<String>) -> Res<()> {
    let line = store.keygen(name, comment)?;
    print(&line).map_err(|e| {
        format!("{e}\nThe key pair was created. Print its public key again with 'wscage public-key {name}'.")
    })
}

fn public_key(store: &Store, name: &str, base64: bool) -> Res<()> {
    let (key, comment) = store.public_key(name)?;
    print(&if base64 {
        keytext::encode_base64(key.as_bytes())
    } else {
        keytext::format_line(&key, &comment)
    })
}

fn trust_gateway(
    store: &Store,
    config: Option<PathBuf>,
    gateway: &str,
    rotate: Option<u32>,
) -> Res<()> {
    let target = Config::load(store, config.as_deref())?
        .resolve(gateway, false, None)
        .or_else(|e| {
            // The transport does not matter for a pin, so that ws:// aliases work as well.
            Config::load(store, config.as_deref())?
                .resolve(gateway, true, None)
                .map_err(|_| e)
        })?;
    let key = keytext::parse_record(&read_line()?)?.0;
    match rotate {
        Some(days) => store.rotate(&target.endpoint.uuid, &key, days)?,
        None => store.pin(&target.endpoint.uuid, &key).map_err(|e| {
            format!("{e}\nAfter checking the new key independently, use 'wscage trust-gateway --rotate'.")
        })?,
    }
    eprintln!("wscage: pinned {}", key.fingerprint());
    Ok(())
}

/// Reads one line from a terminal, or everything from a pipe so that extra records are noticed.
fn read_line() -> Res<Vec<u8>> {
    let stdin = std::io::stdin();
    let tty = rustix::termios::isatty(&stdin);
    if tty {
        eprintln!("Paste the public key line and press Enter:");
        // The line is longer than the 4,095 bytes that some systems buffer in canonical mode
        // only with a long comment, which the size check below then reports.
    }
    let mut buf = Vec::new();
    let r = if tty {
        use std::io::BufRead as _;
        stdin
            .lock()
            .take(keytext::MAX_INPUT as u64 + 1)
            .read_until(b'\n', &mut buf)
    } else {
        stdin
            .lock()
            .take(keytext::MAX_INPUT as u64 + 1)
            .read_to_end(&mut buf)
    };
    r.map_err(|e| format!("cannot read stdin: {e}"))?;
    Ok(buf)
}

fn completions(shell: &str) -> Res<()> {
    let shell: clap_complete::Shell = shell.parse()?;
    clap_complete::generate(shell, &mut Cli::command(), "wscage", &mut std::io::stdout());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const G: &str = "6d725cab-d0e2-4a53-81f7-2985417b6140@h.example";

    fn parse_args(args: &[&str]) -> Result<Cli, clap::Error> {
        parse(std::iter::once(&"wscage").chain(args).map(Into::into))
    }

    #[test]
    fn command_line() {
        Cli::command().debug_assert();
        for good in [
            &[G][..],
            &["--no-tls", G],
            &[G, "--tofu"],
            &["terminal", "alias"],
            &["terminal", "--identity", "operator", G],
            &[
                "proxy",
                "--forward-proxy",
                "socks5h://127.0.0.1:1080",
                G,
                "a.example:22",
            ],
            &["proxy", G, "a.example:22", "--tofu"],
            &["mux", "--no-tls", G],
            &["--system-roots", G],
            &["--use-api", G],
            &["--use-api", "terminal", "--no-tls", G],
            &["mux", "--use-api", "alias"],
            &["mux", "--ua", "Mozilla/5.0 (X11; Linux x86_64)", G],
            &["keygen"],
            &["--home", "/x", "keygen"],
            &["keygen", "--home", "/x"],
            &["--home", "/x", G],
            &["keygen", "--comment", "", "laptop"],
            &["public-key", "--base64"],
            &["trust-gateway", G],
            &["trust-gateway", G, "--rotate"],
        ] {
            assert!(
                parse_args(good).is_ok(),
                "{good:?}: {}",
                parse_args(good).err().unwrap()
            );
        }
        for bad in [
            &["termnal"][..],
            &["alias"],
            &["terminal"],
            &[G, "--tofu", "--ask-tofu"],
            &["terminal", G, "--mux", "--tofu"],
            &["terminal", G, "--mux", "--ua", "x"],
            &["--ua", "x\r\nHost: other", G],
            &["--ua", "é", G],
            &["--ua", " x", G],
            &["--ua", "", G],
            &[
                "terminal",
                G,
                "--forward-proxy",
                "direct",
                "--forward-proxy",
                "direct",
            ],
            &["proxy", G],
            &["--no-tls", "terminal", G],
            &[G, "terminal", G],
            &[],
        ] {
            assert!(parse_args(bad).is_err(), "{bad:?}");
        }
    }
}
