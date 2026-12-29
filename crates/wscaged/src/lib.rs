//! The `wscaged` command. See the `wscage` crate for the installable binary.

#![deny(unsafe_code)]
#![cfg(target_os = "linux")]

mod auth;
#[cfg(test)]
#[allow(unsafe_code)]
#[path = "../../wscage-protocol/src/freed.rs"]
mod freed;
mod frontend;
#[cfg(feature = "install-systemd")]
mod install;
mod packets;
mod routes;
mod setup;
mod tls;
mod worker;

use clap::{Args, CommandFactory as _, Parser, Subcommand};
use std::io::{Read as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;
use wscage_protocol::{keytext, names};
use wscaged_linux::Res;
use wscaged_runtime::admin::{self, Reply, Row};
use wscaged_runtime::config::DEFAULT_PATH;
use wscaged_runtime::manager::{self, Roles};
use wscaged_runtime::site::{self, Enrolled, Purpose};

/// Gateway for disposable terminals and TCP forwarding over untrusted WebSockets.
#[derive(Parser)]
#[command(name = "wscaged", version, arg_required_else_help = true)]
struct Cli {
    /// Base configuration file. PATH.d/*.toml takes precedence over it
    #[arg(long, value_name = "PATH", global = true, default_value = DEFAULT_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    command: Cmd,
}

#[derive(Args)]
struct SetupArgs {
    /// Use all defaults and never prompt
    #[arg(short = 'n', long)]
    non_interactive: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the configuration, accounts, directories and host key
    Setup(SetupArgs),
    /// Install both programs and the systemd units, run setup and start the service
    #[cfg(feature = "install-systemd")]
    InstallSystemd(SetupArgs),
    /// Print the UUID of a profile
    ServerUuid {
        #[arg(default_value = "default")]
        profile: String,
    },
    /// Print the public host key for 'wscage trust-gateway'
    PublicKey {
        /// Print only the Base64 field
        #[arg(long, conflicts_with = "comment")]
        base64: bool,
        /// Label to print instead of root@<hostname>; empty for none
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,
    },
    /// Print the fingerprint of the public host key
    Fingerprint,
    /// Read a client's public key line from stdin and enroll it
    AuthorizeClient {
        #[arg(default_value = "default")]
        principal: String,
    },
    /// Refuse a client key from now on and end its connections
    RevokeClient {
        /// As printed by 'wscage fingerprint'
        fingerprint: String,
    },
    /// Validate the installation and test the isolation features without listening
    Check,
    /// Run in the foreground
    Serve,
    /// Activate changed settings, keys and certificates in the running server
    Reload,
    /// List the sessions of the running server
    Sessions {
        /// Print JSON
        #[arg(long)]
        json: bool,
    },
    /// Show one session
    Inspect {
        /// Print JSON
        #[arg(long)]
        json: bool,
        /// Full session ID
        id: String,
    },
    /// End one session
    Terminate {
        /// Full session ID
        id: String,
    },
    /// Print a shell completion script
    #[command(hide = true)]
    Completions { shell: String },
}

/// Runs the command line and returns the process status.
pub fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("wscaged: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> Res<()> {
    // Relative to the caller's directory, but the loader wants every component.
    let base = std::path::absolute(&cli.config).map_err(|e| format!("--config: {e}"))?;
    let site = || site::read(&base, Purpose::Check).map(|r| r.0);
    match cli.command {
        Cmd::Setup(a) => setup::run(&base, a.non_interactive),
        #[cfg(feature = "install-systemd")]
        Cmd::InstallSystemd(a) => {
            if base != std::path::Path::new(DEFAULT_PATH) {
                return Err(format!(
                    "the installed service always uses {DEFAULT_PATH}; omit --config"
                ));
            }
            install::run(a.non_interactive)
        }
        Cmd::ServerUuid { profile } => {
            let s = site()?;
            let p = s
                .config
                .profile(&profile)
                .ok_or_else(|| format!("there is no [profile.{profile}]"))?;
            print(&names::format_uuid(&p.uuid))
        }
        Cmd::PublicKey { base64, comment } => {
            let key = site()?.host_public()?;
            let comment = comment.unwrap_or_else(|| format!("root@{}", site::hostname()));
            keytext::check_comment(&comment)?;
            print(&if base64 {
                keytext::encode_base64(key.as_bytes())
            } else {
                keytext::format_line(&key, &comment)
            })
        }
        Cmd::Fingerprint => print(&site()?.host_public()?.fingerprint()),
        Cmd::AuthorizeClient { principal } => {
            let (key, comment) = keytext::parse_record(&read_line()?)?;
            let done = match site::authorize(&base, &principal, &key, &comment)? {
                Enrolled::Added(p) => format!("enrolled {} in {}", key.fingerprint(), p.display()),
                Enrolled::AlreadyPresent => format!("{} is already enrolled", key.fingerprint()),
            };
            activate(&done)
        }
        Cmd::RevokeClient { fingerprint } => {
            site::revoke(&fingerprint)?;
            activate(&format!("revoked {fingerprint}"))
        }
        Cmd::Check => {
            let notes = manager::check(&base, |chain, key| {
                tls::load(chain, key).map(|t| t.fingerprint)
            })?;
            notes.iter().for_each(|n| eprintln!("wscaged: {n}"));
            print("The check passed.")
        }
        Cmd::Serve => manager::serve(
            &base,
            Roles {
                frontend: frontend::run,
                auth: auth::run,
                worker: worker::run,
            },
        ),
        Cmd::Reload => match call(&admin::Request::Reload)? {
            Reply::Done(m) => print(&m),
            Reply::AwaitingSetup => Err(
                "the server awaits site configuration; restart it to activate the new settings"
                    .into(),
            ),
            _ => Err("unexpected answer".into()),
        },
        Cmd::Sessions { json } => match call(&admin::Request::Sessions)? {
            Reply::Sessions(rows) if json => print_json(&rows),
            Reply::Sessions(rows) => print(&table(&rows)),
            _ => Err("unexpected answer".into()),
        },
        Cmd::Inspect { json, id } => match call(&admin::Request::Inspect(id))? {
            Reply::Sessions(rows) => match &rows[..] {
                [r] if json => print_json(r),
                [r] => details(r),
                _ => Err("unexpected answer".into()),
            },
            _ => Err("unexpected answer".into()),
        },
        Cmd::Terminate { id } => match call(&admin::Request::Terminate(id))? {
            Reply::Done(m) => print(&m),
            _ => Err("unexpected answer".into()),
        },
        Cmd::Completions { shell } => {
            let shell: clap_complete::Shell = shell.parse()?;
            clap_complete::generate(
                shell,
                &mut Cli::command(),
                "wscaged",
                &mut std::io::stdout(),
            );
            Ok(())
        }
    }
}

fn call(r: &admin::Request) -> Res<Reply> {
    admin::call(r)?.ok_or("the server is not running")?
}

/// Applies a durable change to the running server.
fn activate(done: &str) -> Res<()> {
    match admin::call(&admin::Request::Reload) {
        Ok(None | Some(Ok(Reply::AwaitingSetup))) => {
            print(&format!("{done}; effective from the next start"))
        }
        Ok(Some(Ok(_))) => print(&format!("{done}; active now")),
        Ok(Some(Err(e))) | Err(e) => Err(format!(
            "{done}, but the running server did not activate the change: {e}"
        )),
    }
}

fn print(line: &str) -> Res<()> {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}")
        .and_then(|()| out.flush())
        .map_err(|e| format!("cannot write to stdout: {e}"))
}

fn print_json(value: &impl serde::Serialize) -> Res<()> {
    print(&serde_json::to_string(value).map_err(|e| e.to_string())?)
}

/// Removes everything that could control the operator's terminal.
fn plain(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .take(200)
        .collect()
}

fn table(rows: &[Row]) -> String {
    let mut lines = vec![
        [
            "SESSION",
            "KIND",
            "STATE",
            "PRINCIPAL",
            "PROFILE",
            "PEER",
            "ELAPSED",
            "IDLE",
            "ENDPOINT",
        ]
        .map(String::from),
    ];
    lines.extend(rows.iter().map(|r| {
        [
            plain(&r.session),
            plain(&r.kind),
            plain(&r.state),
            plain(&r.principal),
            plain(&r.profile),
            plain(&r.peer),
            format!("{}s", r.elapsed_seconds),
            format!("{}s", r.idle_seconds),
            plain(&r.endpoint),
        ]
    }));
    let width = |i: usize| {
        lines
            .iter()
            .map(|l| l[i].chars().count())
            .max()
            .unwrap_or(0)
    };
    let widths: Vec<usize> = (0..9).map(width).collect();
    let line = |l: &[String; 9]| {
        let cells: Vec<String> = l
            .iter()
            .zip(&widths)
            .map(|(c, w)| format!("{c:w$}"))
            .collect();
        cells.join("  ").trim_end().to_string()
    };
    lines.iter().map(line).collect::<Vec<_>>().join("\n")
}

fn details(r: &Row) -> Res<()> {
    let serde_json::Value::Object(fields) = serde_json::to_value(r).map_err(|e| e.to_string())?
    else {
        return Err("unexpected answer".into());
    };
    let show = |v: &serde_json::Value| v.as_str().map_or_else(|| v.to_string(), plain);
    let lines: Vec<String> = fields
        .iter()
        .filter(|(_, v)| !v.is_null())
        .map(|(k, v)| format!("{k:18} {}", show(v)))
        .collect();
    print(&lines.join("\n"))
}

/// Reads one line from a terminal, or everything from a pipe so that extra records are noticed.
fn read_line() -> Res<Vec<u8>> {
    use std::io::BufRead as _;
    let stdin = std::io::stdin();
    let mut buf = Vec::new();
    let mut input = stdin.lock().take(keytext::MAX_INPUT as u64 + 1);
    let r = if rustix::termios::isatty(std::io::stdin()) {
        eprintln!("Paste the public key line and press Enter:");
        input.read_until(b'\n', &mut buf)
    } else {
        input.read_to_end(&mut buf)
    };
    r.map_err(|e| format!("cannot read stdin: {e}"))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn command_line() {
        Cli::command().debug_assert();
        let parse = |a: &[&str]| Cli::try_parse_from([&["wscaged"], a].concat());
        for good in [
            &["setup"][..],
            &["setup", "-n"],
            &["setup", "--non-interactive"],
            &["--config", "/x", "check"],
            &["check", "--config", "/x"],
            &["server-uuid", "ChatGPT dot"],
            &["public-key", "--comment", ""],
            &["inspect", "--json", "abc"],
            &["inspect", "abc", "--json"],
        ] {
            assert!(parse(good).is_ok(), "{good:?}");
        }
        for bad in [
            &[][..],
            &["public-key", "--base64", "--comment", "x"],
            &["revoke-client"],
            &["chekc"],
            &["serve", "-n"],
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            parse(&["install-systemd", "-n"]).is_ok(),
            cfg!(feature = "install-systemd")
        );
    }

    #[test]
    fn listings_cannot_control_the_terminal() {
        assert_eq!(plain("a\x1b[2Jb\n"), "a?[2Jb?");
        assert!(table(&[]).starts_with("SESSION  KIND"));
    }
}
