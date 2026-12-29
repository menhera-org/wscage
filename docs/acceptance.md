# Acceptance evidence for version 0.1.0

This report maps the acceptance groups in section 8 of the [design](../wscage-design.md) to tests that
ran on 29 December 2026. "Partly" means that some of the required cases have no test. It does not mean
that a test failed.

## Environments

| Name | Description |
|---|---|
| Unit | `cargo test --workspace --all-features --locked`, x86_64-unknown-linux-gnu |
| Container | `tests/e2e.rs`, x86_64-unknown-linux-musl, in a new unprivileged Ubuntu 26.04 system container on Linux 6.8 |
| Privileged | `crates/wscaged-linux/tests/privileged.rs` in the same kind of container |
| Package | Packages built offline from the Debian source package, then installed, upgraded, removed and purged in such a container |
| Fuzz | Each target in `fuzz/` for 90 to 180 seconds with AddressSanitizer. No crash |

Not tested in any form: bare metal, a virtual machine, an LXD host (the containers ran under Incus),
execution on any architecture other than x86-64, and a reboot of an installed system.

## Builds

| Target | Client | Server |
|---|---|---|
| x86_64-unknown-linux-musl | Built and run | Built and run |
| aarch64-unknown-linux-musl | Built | Built |
| riscv64gc-unknown-linux-musl | Built | Built |
| armv7-unknown-linux-musleabihf | Built | Not supported |

All of them are static.

## Results by group

| Group | Result | Evidence |
|---|---|---|
| Native Debian source | Partly | Package: hashes, extraction, offline build, Lintian without errors. Not done: sbuild, comparison of two builds, search for secrets |
| Debian packages | Passed | Package: new installation with and without site settings, blocked start, distinct identities, upgrade with a live session, stopped service, damaged identity, removal, reinstallation, purge, conflict with a local installation |
| Cargo feature | Passed | Unit and Package. The packaged server has no `install-systemd` |
| Systemd installation | Partly | Container: installation, enablement, repeated installation, reload, stop. Not done: reboot |
| Installer failures | Not tested | |
| Configuration precedence | Partly | Unit: merging. Container: drop-ins, rejected files |
| Setup modes | Partly | Unattended only. The questions of the wizard have only been tried by hand |
| Generated policy | Passed | Unit and Container |
| Principal directory provisioning | Partly | Container: default principal |
| Configuration names | Passed | Unit |
| Setup and CLI | Partly | Container: repeated setup changes nothing. Unit: command lines |
| Privilege separation | Partly | Privileged: dropped privileges and filters. Container: capabilities of the shell. No injected failures |
| Internal IPC | Partly | Fuzz. No tests with a compromised worker |
| Handoff and crash | Partly | Container: frontend, authenticator, worker and manager killed. Resolver, connector and relay were not |
| Admission | Partly | Container: unknown and revoked keys. No race for the last slot |
| Hybrid KEX and pins | Partly | Unit: RFC 10073 vectors, wrong UUID, altered messages. Container: conflicting pin. No second implementation for comparison |
| TOFU overrides | Partly | Container: `--tofu` does not replace a pin. The prompt has no test |
| Untrusted HTTPS | Partly | Unit: altered, replayed and reordered records. No test with a TLS intermediary |
| CLI key exchange, key text, principal key sources, discovery | Partly | Unit and Container |
| Host key configuration and lifecycle | Partly | Unit and Package |
| Binary CBOR | Passed | Unit and Fuzz |
| Explicit WS | Partly | Unit: ports and schemes. Container: `--no-tls` |
| Proxy environment, WSS fallback, HTTP proxy tunnel, SOCKS5 | Partly | Unit only. No test with a real proxy |
| Direct address, client files, named keys, client config, identity selection, first use, identity failure | Partly | Unit, and Container for the main paths |
| Profile UUID | Partly | Unit and Container |
| Native HTTP versions | Partly | Container: terminals and streams over HTTP/1.1, HTTP/2 and HTTP/3 |
| TLS rotation | Passed | Container: mismatched pair rejected, renewal with live streams over HTTP/2 and HTTP/3. HTTP/1.1 was checked for new connections only |
| Ingress and egress binding, independent namespaces | Not tested | Only the default endpoints and a second loopback listener were used |
| Listener, standalone routes, status JSON, Prometheus | Partly | Unit: routes. Package: status 503 and 404 |
| External URLs | Partly | Unit |
| Record lifecycle | Passed | Unit |
| Multiplexing | Partly | Container over HTTP/2: four streams at once, a rejected fifth, a terminal next to them |
| Shell semantics | Partly | Container: state between commands, exit status. No full-screen program |
| Simultaneous cages, filtered host view | Passed | Container |
| Map resolution, shared endpoints, profile grants | Partly | Unit, and `examples/30-profiles.toml` parsed in Package |
| Grant changes, profile boundaries, policy isolation, atomic reload | Partly | Container: tightened policy ends a live stream, invalid reload changes nothing, revocation ends only the affected connection |
| Profiles | Partly | Unit and Container |
| Direct TCP, gateway DNS and policy | Partly | Container: name, IPv4, IPv6, denied address, unknown name |
| OpenSSH configuration, TCP and SSH | Partly | Container: login, exit status, 3 MB through `ssh` and `scp`. No forward proxy |
| Limits and failures | Partly | Container: reconciliation after the manager is killed. The effect of the resource limits has no test |
| Host reporting | Not implemented | See below |
| LXD denial | Not tested | |

## Differences from the design

- **Login reporting.** The PAM and logind reporter does not exist. With `login_reporting = true`,
  sessions work and are listed as degraded.
- **Idle timeout.** Streams have no idle timeout. Connections that stop answering are closed.
- **HTTP/3.** The client uses HTTP/3 only with `http_version = "h3"`. It does not discover it.
- **Accounts.** The server reads the local account files and does not ask NSS.
- **System call filters** list what is forbidden instead of what is allowed.
- **Process memory.** The server's processes are forked from the manager without a new `exec`, so they
  hold a copy of its memory. The manager never holds private keys.
- **ID range.** Setup moves past the ranges in `/etc/subuid` and `/etc/subgid`.
- **Additions.** `wscage trust-gateway --rotate` and `ca_file` for named gateways. Since 0.1.1,
  `--system-roots`.

## Key material in memory

Buffers with key material are overwritten before they are freed. Tests with a checking allocator
confirm this for the handshake and for loading TLS keys. These copies are outside our control:
temporary values on the stack and in registers inside the cryptographic crates, the TLS keys that
`ring` holds, and the internal buffers of the TOML parser when a host key is written directly in the
configuration. The process that parses the configuration ends right afterwards.

## Pending

The protocol needs an independent review before production use.
