# wscage

Disposable Linux terminals and TCP forwarding over WebSockets that you do not have to trust.

`wscage` is the client and `wscaged` is the gateway. They authenticate each other with signing keys
and encrypt everything inside the WebSocket, so an HTTPS reverse proxy or a CDN between them can
neither read nor change the traffic. Each terminal is an unprivileged shell in fresh namespaces, with
its own network address, resource limits and files that disappear when it closes. Forwarded TCP
streams work as an OpenSSH `ProxyCommand`.

**The protocol is new and has had no independent review.** It combines published standards
(X25519MLKEM768, ML-DSA-44 with Ed25519, HKDF-SHA-384, ChaCha20-Poly1305), but nobody other than its
authors has examined the combination. The cages share the kernel of the host. Use a virtual machine
where you need protection from kernel vulnerabilities.

## Install

The crate `wscage` installs the client. With the feature `server` it also installs the gateway, which
runs on 64-bit Linux only.

```sh
cargo install wscage
cargo install --features server wscage
```

| Feature | Default | Effect |
|---|---|---|
| `server` | no | Builds `wscaged` as well |
| `install-systemd` | yes | Adds `wscaged install-systemd`. No effect without `server` |

`make deb-source` creates a Debian source package with two binary packages, `wscage` and `wscaged`.
See [debian/README.source](https://github.com/menhera-org/wscage/blob/main/debian/README.source).

## First connection

On the server, as root, with both programs from the same release in one directory:

```sh
wscaged install-systemd
```

The command creates the configuration and the host key and starts the service. Terminals get private
IPv4 addresses with NAT and reach other machines once `net.ipv4.ip_forward` is 1. The
[deployment guide](https://github.com/menhera-org/wscage/blob/main/docs/deployment.md) describes
routed addresses and how to restrict what users reach.

| Step | Where | Command |
|---|---|---|
| 1 | Client | `wscage keygen` prints one line |
| 2 | Server | `wscaged authorize-client` reads that line |
| 3 | Server | `wscaged server-uuid` and `wscaged public-key` print the profile's UUID and the host key |
| 4 | Client | `wscage trust-gateway <UUID>@edge.example.org` reads the host key |
| 5 | Client | `wscage <UUID>@edge.example.org` opens a terminal |

The client uses `wss://` on port 443. The gateway listens on `127.0.0.1:10987` without TLS, for a
reverse proxy on the same host. To connect directly:

```sh
wscage --no-tls <UUID>@127.0.0.1
```

The gateway serves `/.well-known/wscage/<UUID>/` and `/api/v1/wscage/<UUID>/` alike. The client asks
for the first, or for the second with `--use-api`.

Clients from 0.1.2 on need `wscaged` 0.1.2 or later. Upgrade gateways first; they still accept older
clients.

In `~/.ssh/config`:

```
Host build.example.org
    ProxyCommand wscage proxy <UUID>@edge.example.org '%h:%p'
```

## TLS certificates

For `wss://` and HTTPS proxies, the client trusts the public certificate authorities built into it.
With `--system-roots`, or `system_roots = true` at the top of `config.toml`, it trusts the system's
store instead. If `SSL_CERT_FILE`, `SSL_CERT_DIR` or `REQUESTS_CA_BUNDLE` is set, their certificates
take the place of the system's default store. Without the option, these variables have no effect. A
gateway's `ca_file` in `config.toml` adds authorities for that gateway in every case.

## Files of the client

Keys, pinned gateways and the optional `config.toml` are in `~/.wscage`. `WSCAGE_HOME` or `--home`
selects another directory, and `--home` wins if both are present. The client creates the directory
with mode 0700 when it first writes to it.

## Documentation

- [Deployment guide](https://github.com/menhera-org/wscage/blob/main/docs/deployment.md)
- [Design and protocol](https://github.com/menhera-org/wscage/blob/main/wscage-design.md)
- [What has been tested](https://github.com/menhera-org/wscage/blob/main/docs/acceptance.md)
- Manual pages `wscage(1)` and `wscaged(8)` in `man/`, and examples in `examples/`

## Crates

| Crate | Contents |
|---|---|
| `wscage` | Both programs |
| `wscage-protocol` | Handshake, records and streams. No I/O |
| `wscage-client` | The client command |
| `wscaged` | HTTP frontend, authenticator, connection workers and administration |
| `wscaged-runtime` | Privileged manager, configuration and cages |
| `wscaged-linux` | System calls, namespaces, netlink and nftables |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features --locked
```

`tests/e2e.rs` and `crates/wscaged-linux/tests/privileged.rs` change the system that they run on. They
do nothing unless `WSCAGE_PRIVILEGED_TESTS=1` is set. Set it only as root in a disposable container or
virtual machine. The fuzz targets in `fuzz/` need `cargo fuzz` and a nightly toolchain.

## License

Apache-2.0 OR MPL-2.0
