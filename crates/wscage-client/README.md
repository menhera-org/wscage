# wscage-client

The `wscage` command as a library: addresses, identities, gateway pins, forward proxies, the
WebSocket transports (HTTP/1.1, HTTP/2, HTTP/3), terminals, TCP relays and the local connection
broker.

To install the command, use the crate [`wscage`](https://crates.io/crates/wscage):

```sh
cargo install wscage
```

The only supported function is `wscage_client::main()`, which reads the command line of the process.
Everything else can change in any release.

The client does not depend on systemd or on the server crates. It is built as a static program for
musl targets.

## License

Apache-2.0 OR MPL-2.0
