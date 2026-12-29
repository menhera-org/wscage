# wscaged-linux

The Linux interfaces that the [`wscage`](https://crates.io/crates/wscage) gateway needs: `clone3` into
a control group, dropping privileges, seccomp filters, namespaces and mounts, packets with
descriptors, rtnetlink and nftables. It talks to the kernel directly and runs no external programs.

This crate contains the `unsafe` code of the server, apart from one function in `wscaged` that
registers a descriptor with Tokio. Each block states why it is sound.

It is an internal part of `wscaged`, and its interface can change in any release. It supports x86-64,
AArch64 and 64-bit RISC-V, which are the architectures of its seccomp library, and is empty on systems
other than Linux.

`tests/privileged.rs` creates namespaces, links and firewall rules. It does nothing unless
`WSCAGE_PRIVILEGED_TESTS=1` is set. Set it only as root in a disposable container or virtual machine.

## License

Apache-2.0 OR MPL-2.0
