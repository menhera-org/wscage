//! Syscall policies. Each role gets a list of denied operations on top of its lost privileges.

// DECISION(2026-12-29): deny lists instead of allow lists. Why: an allow list has to track the
//   libc and Tokio versions of every build, and a miss is an outage. Rejected: per-role allow
//   lists (revisit once the integration tests cover every role on every architecture).

use crate::{Context as _, Res};
use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen::Dword, SeccompCmpOp, SeccompCondition,
    SeccompFilter, SeccompRule, TargetArch,
};
use std::collections::BTreeMap;

type Rules = BTreeMap<i64, Vec<SeccompRule>>;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// Accepts on inherited sockets and passes descriptors. Creates only socket pairs.
    Frontend,
    /// Holds secrets or relays bytes. Uses inherited descriptors only.
    Sealed,
    /// Connects or sends on inherited, unconnected sockets.
    Dialer,
    /// PID 1 of a cage after setup: reaps, signals and reports.
    Init,
    /// The user's programs.
    Payload,
}

/// Kernel interfaces that no process outside the manager needs.
const NEVER: &[i64] = &[
    libc::SYS_mount,
    libc::SYS_umount2,
    libc::SYS_pivot_root,
    libc::SYS_chroot,
    libc::SYS_open_tree,
    libc::SYS_move_mount,
    libc::SYS_fsopen,
    libc::SYS_fsconfig,
    libc::SYS_fsmount,
    libc::SYS_fspick,
    libc::SYS_mount_setattr,
    libc::SYS_unshare,
    libc::SYS_setns,
    libc::SYS_init_module,
    libc::SYS_finit_module,
    libc::SYS_delete_module,
    libc::SYS_kexec_load,
    libc::SYS_bpf,
    libc::SYS_perf_event_open,
    libc::SYS_ptrace,
    libc::SYS_process_vm_readv,
    libc::SYS_process_vm_writev,
    libc::SYS_process_madvise,
    libc::SYS_pidfd_getfd,
    libc::SYS_kcmp,
    libc::SYS_userfaultfd,
    libc::SYS_io_uring_setup,
    libc::SYS_io_uring_enter,
    libc::SYS_io_uring_register,
    libc::SYS_add_key,
    libc::SYS_request_key,
    libc::SYS_keyctl,
    libc::SYS_open_by_handle_at,
    libc::SYS_name_to_handle_at,
    libc::SYS_reboot,
    libc::SYS_swapon,
    libc::SYS_swapoff,
    libc::SYS_acct,
    libc::SYS_quotactl,
    libc::SYS_syslog,
    libc::SYS_sethostname,
    libc::SYS_setdomainname,
    libc::SYS_settimeofday,
    libc::SYS_clock_settime,
    libc::SYS_clock_adjtime,
    libc::SYS_adjtimex,
];

/// Additionally denied to every gateway process.
const ROLES: &[i64] = &[
    libc::SYS_execve,
    libc::SYS_execveat,
    libc::SYS_setuid,
    libc::SYS_setgid,
    libc::SYS_setreuid,
    libc::SYS_setregid,
    libc::SYS_setresuid,
    libc::SYS_setresgid,
    libc::SYS_setfsuid,
    libc::SYS_setfsgid,
    libc::SYS_setgroups,
    libc::SYS_capset,
    libc::SYS_openat,
    libc::SYS_openat2,
    libc::SYS_unlinkat,
    libc::SYS_mkdirat,
    libc::SYS_mknodat,
    libc::SYS_linkat,
    libc::SYS_symlinkat,
    libc::SYS_socket,
    libc::SYS_bind,
    libc::SYS_listen,
    libc::SYS_prlimit64,
];

/// Older entry points to the operations above, which exist only on some architectures.
#[cfg(target_arch = "x86_64")]
const LEGACY_NEVER: &[i64] = &[
    libc::SYS_iopl,
    libc::SYS_ioperm,
    libc::SYS_kexec_file_load,
    libc::SYS_modify_ldt,
];
#[cfg(target_arch = "x86_64")]
const LEGACY_ROLES: &[i64] = &[
    libc::SYS_open,
    libc::SYS_creat,
    libc::SYS_unlink,
    libc::SYS_mkdir,
    libc::SYS_rmdir,
    libc::SYS_mknod,
    libc::SYS_link,
    libc::SYS_symlink,
    libc::SYS_rename,
];
#[cfg(not(target_arch = "x86_64"))]
const LEGACY_NEVER: &[i64] = &[];
#[cfg(not(target_arch = "x86_64"))]
const LEGACY_ROLES: &[i64] = &[];

const SIGNALS: &[i64] = &[
    libc::SYS_kill,
    libc::SYS_tkill,
    libc::SYS_rt_sigqueueinfo,
    libc::SYS_rt_tgsigqueueinfo,
    libc::SYS_pidfd_send_signal,
    libc::SYS_pidfd_open,
];

fn arch() -> Res<TargetArch> {
    std::env::consts::ARCH
        .try_into()
        .ctx("this architecture has no syscall policy")
}

fn when(conditions: &[(u8, SeccompCmpOp, u64)]) -> Res<SeccompRule> {
    let c = conditions
        .iter()
        .map(|(arg, op, v)| SeccompCondition::new(*arg, Dword, op.clone(), *v));
    SeccompRule::new(c.collect::<Result<_, _>>().ctx("seccomp condition")?).ctx("seccomp rule")
}

fn rules(role: Role) -> Res<Rules> {
    use SeccompCmpOp::{Eq, MaskedEq, Ne};
    let mut r: Rules = NEVER
        .iter()
        .chain(LEGACY_NEVER)
        .map(|n| (*n, vec![]))
        .collect();
    // Threads and ordinary processes stay possible; namespaces do not.
    let ns = [
        libc::CLONE_NEWUSER,
        libc::CLONE_NEWNS,
        libc::CLONE_NEWPID,
        libc::CLONE_NEWNET,
        libc::CLONE_NEWIPC,
        libc::CLONE_NEWUTS,
        libc::CLONE_NEWCGROUP,
    ];
    let ns = ns.map(|f| when(&[(0, MaskedEq(f as u64), f as u64)]));
    r.insert(libc::SYS_clone, ns.into_iter().collect::<Res<_>>()?);
    if matches!(role, Role::Payload | Role::Init) {
        let domain = |d: i32| (0, Ne, d as u64);
        r.insert(
            libc::SYS_socket,
            vec![
                when(&[
                    domain(libc::AF_UNIX),
                    domain(libc::AF_INET),
                    domain(libc::AF_INET6),
                    domain(libc::AF_NETLINK),
                ])?,
                // getaddrinfo reads the routes of the cage. No other netlink family is needed.
                when(&[
                    (0, Eq, libc::AF_NETLINK as u64),
                    (2, Ne, libc::NETLINK_ROUTE as u64),
                ])?,
                when(&[
                    (0, Ne, libc::AF_NETLINK as u64),
                    (1, MaskedEq(0xf), libc::SOCK_RAW as u64),
                ])?,
                // SOCK_PACKET, the obsolete way to reach AF_PACKET.
                when(&[(1, MaskedEq(0xf), 10)])?,
            ],
        );
        // Typing into a terminal on someone's behalf.
        let ioctl = [libc::TIOCSTI, libc::TIOCLINUX].map(|op| when(&[(1, Eq, op as u64)]));
        r.insert(libc::SYS_ioctl, ioctl.into_iter().collect::<Res<_>>()?);
        return Ok(r);
    }
    r.extend(
        ROLES
            .iter()
            .chain(LEGACY_ROLES)
            .chain(SIGNALS)
            .map(|n| (*n, vec![])),
    );
    if role != Role::Dialer {
        r.insert(libc::SYS_connect, vec![]);
    }
    if role != Role::Frontend {
        r.insert(libc::SYS_accept4, vec![]);
        r.insert(libc::SYS_accept, vec![]);
    }
    Ok(r)
}

fn compile(rules: Rules, errno: i32) -> Res<BpfProgram> {
    let f = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(errno as u32),
        arch()?,
    );
    #[allow(unused_mut)]
    let mut prog: BpfProgram = f.ctx("seccomp filter")?.try_into().ctx("seccomp program")?;
    // x32 calls report the native architecture but use other numbers, which would pass a deny list.
    #[cfg(target_arch = "x86_64")]
    prog.splice(
        0..0,
        [
            seccompiler::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            }, // load seccomp_data.nr
            seccompiler::sock_filter {
                code: 0x35,
                jt: 0,
                jf: 1,
                k: 0x4000_0000,
            }, // if nr >= __X32_SYSCALL_BIT
            seccompiler::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: 0x0005_0000 | libc::ENOSYS as u32,
            },
        ],
    );
    Ok(prog)
}

/// Applies the role's policy to this thread and everything it starts. Also sets no_new_privs.
pub fn apply(role: Role) -> Res<()> {
    // The kernel cannot inspect clone3's arguments. ENOSYS makes libc fall back to clone.
    let clone3 = compile([(libc::SYS_clone3, vec![])].into(), libc::ENOSYS)?;
    let main = compile(rules(role)?, libc::EPERM)?;
    for p in [clone3, main] {
        seccompiler::apply_filter(&p).ctx("install seccomp filter")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn denies_and_permits() {
        // Filters apply per thread, so that this one does not affect the harness.
        std::thread::spawn(|| {
            apply(Role::Payload).unwrap();
            std::thread::spawn(|| ()).join().unwrap();
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            // SAFETY: each call takes plain values and is expected to fail.
            let errno = |r: i64| {
                if r == -1 {
                    std::io::Error::last_os_error().raw_os_error()
                } else {
                    None
                }
            };
            unsafe {
                assert_eq!(
                    errno(libc::unshare(libc::CLONE_NEWUSER).into()),
                    Some(libc::EPERM)
                );
                assert_eq!(
                    errno(libc::socket(libc::AF_PACKET, libc::SOCK_DGRAM, 0).into()),
                    Some(libc::EPERM)
                );
                assert_eq!(
                    errno(
                        libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_NETFILTER)
                            .into()
                    ),
                    Some(libc::EPERM)
                );
                assert_eq!(
                    errno(libc::syscall(libc::SYS_clone3, 0, 0)),
                    Some(libc::ENOSYS)
                );
                #[cfg(target_arch = "x86_64")]
                assert_eq!(
                    errno(libc::syscall(0x4000_0000 + libc::SYS_getpid)),
                    Some(libc::ENOSYS)
                );
                let nl = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE);
                assert!(nl >= 0);
                libc::close(nl);
            }
        })
        .join()
        .unwrap();
        std::thread::spawn(|| {
            apply(Role::Sealed).unwrap();
            assert!(std::fs::File::open("/dev/null").is_err());
            assert!(std::net::UdpSocket::bind("127.0.0.1:0").is_err());
            std::os::unix::net::UnixStream::pair().unwrap();
        })
        .join()
        .unwrap();
    }
}
