# wscaged-runtime

The privileged side of the [`wscage`](https://crates.io/crates/wscage) gateway: configuration, client
key directories, the session journal, control groups, cages, destination policy, DNS lookups and the
administration socket.

The manager is one thread that never reads from a public connection. It starts the other processes,
gives each the descriptors that it needs, and checks every request that they make. After a crash, the
next start removes what the journal says was left behind.

This crate is an internal part of `wscaged`. Its interface can change in any release. It is empty on
systems other than Linux.

## License

Apache-2.0 OR MPL-2.0
