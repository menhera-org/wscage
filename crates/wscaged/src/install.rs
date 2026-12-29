//! `wscaged install-systemd`: publishes both programs and the units below /usr/local, runs setup
//! and starts the service.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;
use wscaged_linux::{Context as _, Res};
use wscaged_runtime::config::DEFAULT_PATH;
use wscaged_runtime::{site, trusted};

const UNIT_DIR: &str = "/usr/local/lib/systemd/system";
const UNITS: [(&str, &str); 2] = [
    (
        "wscaged-check.service",
        include_str!("../units/wscaged-check.service"),
    ),
    ("wscaged.service", include_str!("../units/wscaged.service")),
];
const SERVER: &str = "/usr/local/sbin/wscaged";
const CLIENT: &str = "/usr/local/bin/wscage";
const MAX_PROGRAM: u64 = 1 << 28;

struct File {
    to: PathBuf,
    data: Vec<u8>,
    mode: u32,
}

struct Systemctl(&'static str);

impl Systemctl {
    fn find() -> Res<Systemctl> {
        if !Path::new("/run/systemd/system").is_dir() {
            return Err(
                "systemd is not running; use 'wscaged setup' and 'wscaged serve' instead".into(),
            );
        }
        let found = ["/usr/bin/systemctl", "/bin/systemctl"]
            .into_iter()
            .find(|p| Path::new(p).exists());
        found
            .map(Systemctl)
            .ok_or_else(|| "systemctl was not found".into())
    }

    /// Success and output of one call.
    fn run(&self, args: &[&str]) -> Res<(bool, String)> {
        let out = Command::new(self.0)
            .args(["--no-pager"])
            .args(args)
            .env_clear()
            .output()
            .ctx("systemctl")?;
        let text = [out.stdout, out.stderr].concat();
        Ok((
            out.status.success(),
            String::from_utf8_lossy(&text).trim().to_string(),
        ))
    }

    fn must(&self, args: &[&str]) -> Res<()> {
        match self.run(args)? {
            (true, _) => Ok(()),
            (false, text) => Err(format!("systemctl {} failed: {text}", args.join(" "))),
        }
    }

    fn is(&self, what: &str, unit: &str) -> Res<String> {
        Ok(self
            .run(&[what, unit])?
            .1
            .lines()
            .next()
            .unwrap_or_default()
            .to_string())
    }
}

pub fn run(unattended: bool) -> Res<()> {
    if !rustix::process::geteuid().is_root() {
        return Err("install-systemd needs root".into());
    }
    let ctl = Systemctl::find()?;
    let files = bundle()?;
    preflight(&files)?;
    let current = files
        .iter()
        .map(is_current)
        .collect::<Res<Vec<_>>>()?
        .into_iter()
        .all(|c| c);
    let active = ctl.is("is-active", "wscaged.service")? == "active";
    if active && !current {
        return Err(
            "the service is running with other files; stop it with 'systemctl stop wscaged' first"
                .into(),
        );
    }
    if active {
        // Never prompt or restart on a rerun over a healthy service.
        crate::setup::validate(Path::new(DEFAULT_PATH))?;
    } else {
        crate::setup::run(Path::new(DEFAULT_PATH), unattended)?;
        publish(&files)?;
    }
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
    let started = start(&ctl);
    if let Err(e) = started {
        let state = |what, unit| ctl.is(what, unit).unwrap_or_else(|e| e);
        return Err(format!(
            "{e}\nThe files and settings are in place. wscaged.service is {} and {}; wscaged-check.service is {}.\n\
             See 'journalctl -u wscaged-check.service -u wscaged.service', correct the cause and repeat this command.",
            state("is-enabled", "wscaged.service"),
            state("is-active", "wscaged.service"),
            state("is-enabled", "wscaged-check.service"),
        ));
    }
    println!("wscaged.service is enabled and running.");
    Ok(())
}

/// The running program, its companion from the same release and the units.
fn bundle() -> Res<Vec<File>> {
    let own = std::env::current_exe().ctx("locate this program")?;
    let client = if own == Path::new(SERVER) {
        CLIENT.into()
    } else {
        own.with_file_name("wscage")
    };
    let read = |p: &Path| -> Res<Vec<u8>> {
        let f =
            std::fs::File::open(p).ctx(format_args!("{} from the same release", p.display()))?;
        trusted::read_all(f, p, MAX_PROGRAM).map(|d| d.to_vec())
    };
    let version = Command::new(&client)
        .arg("--version")
        .env_clear()
        .output()
        .ctx(client.display())?;
    let want = format!("wscage {}\n", env!("CARGO_PKG_VERSION"));
    if version.stdout != want.as_bytes() {
        return Err(format!(
            "{} does not belong to this release",
            client.display()
        ));
    }
    let mut out = vec![
        File {
            to: SERVER.into(),
            data: read(&own)?,
            mode: 0o755,
        },
        File {
            to: CLIENT.into(),
            data: read(&client)?,
            mode: 0o755,
        },
    ];
    for (name, text) in UNITS {
        out.push(File {
            to: Path::new(UNIT_DIR).join(name),
            data: text.into(),
            mode: 0o644,
        });
    }
    Ok(out)
}

fn is_current(f: &File) -> Res<bool> {
    let old = trusted::read(&f.to, MAX_PROGRAM, false)?;
    Ok(old.is_some_and(|o| **o == *f.data))
}

/// Refuses to shadow, replace or work around files that are not ours.
fn preflight(files: &[File]) -> Res<()> {
    for (unit, _) in UNITS {
        for dir in ["/etc/systemd/system", "/run/systemd/system"] {
            let p = Path::new(dir).join(unit);
            if std::fs::symlink_metadata(&p).is_ok() {
                return Err(format!(
                    "{} masks or overrides the unit; remove it first",
                    p.display()
                ));
            }
        }
        let packaged = Path::new("/usr/lib/systemd/system").join(unit);
        if packaged.exists() {
            return Err(format!(
                "{} belongs to a package; use the packaged service",
                packaged.display()
            ));
        }
    }
    for f in files {
        let dir = f.to.parent().expect("absolute paths");
        std::fs::create_dir_all(dir).ctx(dir.display())?;
        let Some(old) = trusted::read(&f.to, MAX_PROGRAM, false)? else {
            continue;
        };
        let ours = if f.mode == 0o755 {
            let name = f.to.file_name().expect("absolute paths").to_string_lossy();
            let version = Command::new(&f.to).arg("--version").env_clear().output();
            version.is_ok_and(|v| v.stdout.starts_with(format!("{name} ").as_bytes()))
        } else {
            old.windows(7).any(|w| w == b"wscaged")
        };
        if !ours {
            return Err(format!(
                "{} is an unrelated file; remove it first",
                f.to.display()
            ));
        }
    }
    Ok(())
}

/// Replaces the files one by one, and restores the earlier ones if that fails midway.
fn publish(files: &[File]) -> Res<()> {
    let old = files
        .iter()
        .map(|f| trusted::read(&f.to, MAX_PROGRAM, false))
        .collect::<Res<Vec<_>>>()?;
    for (i, f) in files.iter().enumerate() {
        if let Err(e) = trusted::write(&f.to, &f.data, f.mode, true) {
            for (f, old) in files[..i].iter().zip(old) {
                let _ = match old {
                    Some(d) => trusted::write(&f.to, &d, f.mode, true).map(|_| ()),
                    None => std::fs::remove_file(&f.to).map_err(|e| e.to_string()),
                };
            }
            return Err(e);
        }
    }
    let mode = std::fs::metadata(UNIT_DIR)
        .ctx(UNIT_DIR)?
        .permissions()
        .mode();
    if mode & 0o055 != 0o055 {
        return Err(format!("{UNIT_DIR} must be readable for everyone"));
    }
    Ok(())
}

fn start(ctl: &Systemctl) -> Res<()> {
    // Setup released this lock. If somebody else holds it, the service could not start.
    if ctl.is("is-active", "wscaged.service")? != "active" && site::manager_lock()?.is_none() {
        return Err("another instance of the server is running outside of systemd".into());
    }
    ctl.must(&["daemon-reload"])?;
    ctl.must(&["enable", "--now", "wscaged.service"])?;
    for (unit, _) in UNITS {
        let state = ctl.is("is-enabled", unit)?;
        if state != "enabled" {
            return Err(format!("{unit} is {state}, not enabled"));
        }
        let path = ctl
            .run(&["show", "--value", "--property=FragmentPath", unit])?
            .1;
        if Path::new(&path) != Path::new(UNIT_DIR).join(unit) {
            return Err(format!("systemd loaded {unit} from {path}"));
        }
    }
    match ctl.is("is-active", "wscaged.service")?.as_str() {
        "active" => Ok(()),
        s => Err(format!("wscaged.service is {s}")),
    }
}
