# wscage-protocol

The `wscage.v2` wire protocol, shared by the [`wscage`](https://crates.io/crates/wscage) client and
the `wscaged` gateway. The crate does no network or file I/O. Callers move opaque binary messages
between the peers.

The composition is new and has had no independent review.

## Suite 1

| Purpose | Algorithm |
|---|---|
| Key exchange | X25519MLKEM768 (RFC 10024, FIPS 203, RFC 7748) |
| Signatures of both sides | MLDSA44-Ed25519-SHA512 (RFC 10073) |
| Transcript and key derivation | SHA-384, HKDF-SHA-384 (RFC 5869) |
| Records | ChaCha20-Poly1305 (RFC 8439) |

## Compatibility

- The WebSocket subprotocol is `binary`, a generic name that does not identify wscage. Gateways also
  accept `wscage.v2`, which clients up to 0.1.1 offer.
- The domain-separation label of the transcript is `wscage.v2`, whichever subprotocol is selected.
- Every message has exactly one encoding, in deterministic CBOR (RFC 8949). Decoders reject all
  others, so a new field or opcode needs a new protocol version.
- There is no negotiation of algorithms. A change needs a new suite number, and a peer that does not
  know it refuses the connection.
- `testdata/handshake-fixture.txt` contains the messages of one handshake with fixed keys and
  randomness. A change of that file is a change of the wire format.
- [Section 2 of the design](https://github.com/menhera-org/wscage/blob/main/wscage-design.md)
  specifies all messages and the key schedule.

## Secrets in memory

`secret::Secret<N>` keeps fixed-size secrets on the heap and overwrites them before the memory is
freed. The keys of the cryptographic crates are boxed and use their `zeroize` support. A test with a
checking allocator looks for key bytes in all freed memory during a handshake. It cannot see copies
that the cryptographic crates leave on the stack or in registers.

## License

Apache-2.0 OR MPL-2.0
