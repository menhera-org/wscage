# wscaged

The network-facing and administrative parts of the `wscaged` gateway: the HTTP frontend, the
authenticator, the connection workers, and the commands for setup, keys and sessions. The privileged
manager is in [`wscaged-runtime`](https://crates.io/crates/wscaged-runtime).

This crate is a library. To install the command, use the crate
[`wscage`](https://crates.io/crates/wscage):

```sh
cargo install --features server wscage
```

The feature `install-systemd` is on by default and adds `wscaged install-systemd`. The Debian package
is built without it.

| Process | Runs as | Has access to |
|---|---|---|
| Manager | root | Everything, but no public socket |
| Frontend, one per listener | `wscaged` | The listener and its TLS key |
| Authenticator | `wscaged-auth` | The host key and the enrolled client keys |
| Worker, one per connection | `wscaged-worker` | The record keys of its connection |

The crate is empty on systems other than Linux.

## License

Apache-2.0 OR MPL-2.0
