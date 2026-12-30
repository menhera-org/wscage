# wscage and wscaged

**Disposable Linux terminals and TCP forwarding over untrusted WebSockets**  
Revision 24 · 30 December 2026 · Coding agent handoff and protocol proposal

The Rust client and server mutually authenticate a fresh hybrid key exchange. From the first identity proof onward, they exchange only AEAD-protected binary CBOR records, whether the transport is WSS or explicitly selected plain WS. Each terminal stream gets one unprivileged shell, a private PTY and disposable storage. Each TCP stream connects to a client-supplied hostname or IP address and TCP port. A profile can enable multiple independent streams on one authenticated connection.

**Terminal** · `wscage <UUID>@<http_host>[:port]` · **Default transport** · WSS on port 443

**Client default** · One local identity named `default` in `~/.wscage/`. The client works without `~/.wscage/config.toml`.

**Direct WS** · `wscage --no-tls <UUID>@127.0.0.1` · **Default port with `--no-tls`** · `10987`

**Daemon default** · `http://127.0.0.1:10987` · HTTP/1.1 only

**Public endpoint** · `wss://<authority>/.well-known/wscage/<SERVER_UUID>/ws` · **Subprotocol** · `binary`

**Security status.** This is a new application protocol. Independent review of its handshake and record layer remains necessary. For protection against an active HTTPS terminator on the first connection, provision the gateway pin over an independent channel. Unverified first-use trust cannot establish the initial peer's identity.

| Decision | v2 behavior |
|---|---|
| Client | Rust, static Linux musl targets, independent of the host init system |
| Server | Multi-process Rust daemon with native Linux containment. The listener, handshake, stream and TCP workers run without root privileges. |
| Authentication | Ephemeral X25519MLKEM768 with composite ML-DSA-44 and Ed25519 signatures on both sides. Require gateway pins by default. Allow interactive or automatic trust on first use (TOFU) by explicit request. Each enrolled client key identifies one principal, which can access multiple explicitly granted profiles. |
| Record protection | ChaCha20-Poly1305 for both PTY and TCP, including multiplexing, flow control, errors and close messages |
| Users | Trusted operators and automation, including AI agents that can run untrusted commands |
| Files | Selected tools from the system running the daemon, an unprivileged user, a fresh OverlayFS root and disposable workspaces |
| Routing | Each profile has a UUID and references one named ingress and one named egress. Profiles can share either or both endpoints. Destination rules stay with each profile. |
| Networking | The generated `default` profile allows all IPv4 and IPv6 egress, including reachable host and management addresses. TOML controls exceptions. |
| Installation | The standalone build includes `wscaged install-systemd` by default. Debian packages omit that feature and use postinst to set up and start the daemon. |
| Administration | A native session list is authoritative. Optional PAM/logind reporting keeps the PTY private. |
| Platforms | Ubuntu 26.04 bare metal, VMs and unprivileged LXD system containers that pass the deployment checks |
| Lifecycle | No detach, reattach, persistent home or automatic replay |

The names `wscage` and `wscaged` are working names. Configuration keys, limits and timeouts below are proposed v2 defaults. Compatibility on each target remains subject to integration tests.

Use `wscaged` for the daemon, its server-only Cargo packages, service accounts, units, runtime paths and configuration. Use `wscage` for the client and shared project name. Keep the protocol identifiers, `/.well-known/wscage/` routes, `.wscage.pub` and `.wscage.priv` suffixes, client directory `~/.wscage/` and combined Debian source package unchanged.

**Quick navigation** · [Handoff](#coding-agent-handoff) · [Commands](#command-reference) · [Process boundaries](#processes-and-ownership) · [Systemd installer](#systemd-installer) · [Debian packaging](#native-debian-source-package) · [Debian postinst](#debian-postinst-and-service-lifecycle) · [Configuration precedence](#server-configuration-precedence) · [Root setup](#root-setup) · [Setup defaults](#setup-defaults) · [Installation](#first-installation-and-key-exchange) · [Wire protocol](#2-native-protocol-over-untrusted-websockets) · [Client syntax](#connecting-by-address) · [Client files](#client-files-and-key-generation) · [Identity by UUID](#client-identity-by-profile-uuid) · [Missing keys](#missing-client-keys) · [Explicit WS](#explicit-ws-transport) · [Client proxies](#client-forward-proxies) · [Proxy destinations](#tcp-forwarding-and-openssh) · [SSH configuration](#openssh-proxycommand) · [Profile UUID](#profile-uuid-and-client-configuration) · [Listener](#default-listener-and-public-wss) · [Socket binding](#listener-and-outbound-socket-binding) · [Named namespaces](#named-network-namespaces-and-socket-ownership) · [Native TLS](#native-tls-and-http-versions) · [TLS reload](#reloading-tls-credentials) · [HTTP routes](#standalone-http-routing) · [Status JSON](#public-status-and-keys) · [Metrics](#prometheus-metrics) · [TOFU](#gateway-pins-and-tofu) · [Handshake](#signed-hybrid-handshake) · [Public-key CLI](#pasting-public-keys-in-either-direction) · [Key format](#public-key-line-format) · [Principal keys](#principal-public-keys) · [Key directory defaults](#principal-key-directory-defaults) · [Key discovery](#key-directory-discovery) · [Host keys](#native-host-keys) · [Streams](#encrypted-stream-messages) · [Containment](#3-creating-a-terminal-cage) · [Key names](#configuration-key-names) · [Configuration maps](#named-configuration-maps) · [Profile grants](#principal-access-to-multiple-profiles) · [Sharing examples](#sharing-ingress-and-egress) · [Egress rules](#a-more-selective-profile) · [Cleanup](#5-lifetime-cleanup-and-crash-recovery) · [Session reporting](#6-operator-visibility-and-optional-logind-reporting) · [LXD and deployment](#7-deployment-contract) · [Tests](#8-acceptance-tests)

## Coding agent handoff

Build a Rust workspace that produces `wscage` and `wscaged`. The first end-to-end milestone is an authorized user opening one disposable shell with `wscage <UUID>@<http_host>[:port]`. The second is transparent OpenSSH ProxyCommand traffic to a client-selected TCP destination. Both paths use the same authenticated record protocol. Preserve that common implementation when adding multiplexing.

Treat the command syntax, three HTTP paths per profile UUID, binary encodings, trust decisions, policy semantics and isolation boundaries below as the v2 contract. The proposed module names, crate choices, resource budgets and filesystem defaults may be adapted to the repository. Document changes to externally visible behavior. There is no requirement to implement a previous protocol, bearer authentication, SSH termination at the gateway or an alternate insecure transport.

### Command reference

Use clap subcommands. Put the action first, then its options, then its operands. Accept options after operands as well. Keep optional settings local to the command that uses them. `--config PATH` selects a local configuration file. Support `help <command>`, `--help` and `--version`. Never dispatch external programs found on PATH for unknown subcommands. Bare `wscaged` prints help without starting or provisioning anything.

| Server command | Contract |
|---|---|
| `wscaged install-systemd` | Root-only installer in the default standalone build. Omitted from Debian packages. Install both binaries and the system units, run setup and invoke `systemctl enable --now wscaged.service`. Forward `-n` or `--non-interactive` to setup. |
| `wscaged setup` | Run the root-only interactive setup wizard. Use `-n` or `--non-interactive` to generate a configuration with all defaults and no prompts. |
| `wscaged server-uuid [profile]` | Print the effective UUID of the named profile. Omitting the operand selects the literal key `default`. Fail on an unknown key. |
| `wscaged public-key [--base64] [--comment TEXT]` / `wscaged fingerprint` | Print the active host public key with a default `root@host` comment or print its fingerprint. The two display flags are mutually exclusive. |
| `wscaged authorize-client [principal]` | Read one public-key line from stdin. With no argument enroll it for the literal `default` principal. An inline-only principal is managed through TOML. |
| `wscaged revoke-client <fingerprint>` | Revoke a client key from either source, persist the decision and cancel its active connections across all profiles. |
| `wscaged check` | Validate the installation and probe enabled isolation features offline. |
| `wscaged serve` | Run in the foreground. Require completed setup. |
| `wscaged reload` | Reload policy and all native TLS credential pairs synchronously via the local socket. |
| `wscaged sessions [--json]` / `wscaged inspect [--json] <id>` | List or inspect native sessions. Use `--json` for machine-readable output. |
| `wscaged terminate <id>` | Cancel one session and start reclamation. |

| Client command | Contract |
|---|---|
| `wscage <UUID>@<http_host>[:port]` | Open a terminal using the [identity selected for that UUID](#client-identity-by-profile-uuid). |
| `wscage --no-tls <UUID>@<host>[:port]` | Select plain WS on port 10987 unless a port is given. Native authentication and encryption remain mandatory. |
| `wscage terminal <gateway>` | Open one terminal. |
| `wscage proxy [options] <gateway> <destination>` | Relay stdin and stdout to `FQDN:port`, `IPv4:port` or `[IPv6]:port`. Use directly as [OpenSSH ProxyCommand](#openssh-proxycommand). |
| `wscage mux <gateway>` | Run the optional local connection broker in the foreground. |
| `wscage keygen [--comment TEXT] [name]` | Create one pair in the client directory and print the public key to stdout. Default name is `default`. Never overwrite either file. |
| `wscage public-key [--base64] [name]` / `wscage fingerprint [name]` | Print the saved public line, Base64 field alone or fingerprint. With no name read `default.wscage.pub`. |
| `wscage trust-gateway <gateway>` | Read one gateway key from stdin and bind it to the expected UUID. |

A `<gateway>` operand is a direct address, a full WebSocket URL with the canonical UUID path or a local TOML alias. Only a syntactically valid direct address can omit the verb. A misspelled command must never initiate a connection. Connection commands accept `--no-tls`, a one-invocation `--identity NAME` override and the first-use options in section 2. All connection commands accept `--forward-proxy` and otherwise honor [proxy environment variables](#client-forward-proxies). The proxy command uses stdout exclusively for the byte stream. Send diagnostics to stderr. Display and import commands always operate locally. A missing identity never triggers automatic creation.

### Implementation order

| Step | Work and dependencies | Evidence before moving on |
|---|---|---|
| 1. Establish feasibility | Check the cryptographic providers on the musl targets and Linux isolation features on both server environments. Keep these investigations independent. | Reproduce published primitive vectors with the exact composite encoding and context. Record actual kernel and LXD probe results. Identify unsupported features explicitly. |
| 2. Build the shared protocol | Implement typed CBOR messages, bounded decoding, transcript, two handshake roles, sealed record I/O and an in-memory duplex test harness. | Match the record example byte for byte. Add deterministic end-to-end handshake fixtures with test-only keys and randomness. Check malformed inputs and state transitions. |
| 3. Establish identity and routing | Implement clap, address parsing, profile UUIDs, key enrollment, named endpoint maps and the separate frontends, authenticator and per-connection workers. Exercise the handoff with a local test manager. | Two separate processes authenticate through a TLS-terminating proxy. Changing a pin, UUID or proof aborts before any session is created. |
| 4. Build the runtime | Implement the manager, private IPC, resource journal, probes, network rules, native terminal launch, teardown and local administrative socket. | Demonstrate two isolated local test sessions, bounded memory, PTY job control, policy enforcement and crash recovery before exposing a shell over WebSockets. |
| 5. Connect both stream types | Integrate the PTY, authorized connector, relay, flow control, CLI terminal handling and stdio proxy. Start with one stream. | Complete a real shell session and an OpenSSH login through the proxy with independent host verification. Account for every descriptor, lease and route after disconnect. |
| 6. Exercise concurrency and deployment | Enable the configured multi-stream limit, mixed streams, metrics, policy reload and optional local integrations. Package the default installer and the build without it. Test standalone and systemd-managed installations in both deployment models. | Run the matrix in section 8. Attach results by environment and architecture with failures and skipped prerequisites clearly labeled. |

Keep the optional local mux and login reporter independently removable. A missing provider or host feature must produce a specific diagnostic. Continue work on independent components. Never fill a gap with a weaker algorithm, host shell, a dialer that bypasses egress policy, shared host filesystem or privileged LXD instance.

### Workspace and deliverables

| Suggested component | Owns |
|---|---|
| `wscage-protocol` | Wire types, suite adapters, handshake, record keys, counters, stream states and test vectors. No filesystem, shell or supervisor access. |
| `wscage` | The installable crate with both programs. `wscaged` requires the feature `server`. |
| `wscage-client` | The `wscage` command, authority parsing, HTTP, HTTPS and SOCKS5 proxy selection, per-profile identity selection and pins, terminal mode, proxy mode and optional broker |
| `wscaged` | The `wscaged` command, HTTP/1.1, native TLS with HTTP/2 and HTTP/3, web routes, authentication, policy snapshots, stream scheduling and local commands |
| `wscaged-runtime` | Single-threaded manager, launch and lifecycle state, cgroups, networking, connector and reconciliation |
| `wscaged-linux` | Reviewed syscall and ancillary-data wrappers. Use owned descriptors and document safety invariants at every unsafe boundary. |

Commit the workspace and lockfile, reproducible build instructions, example TOML, a least-privilege deployment guide, test fixtures, schema and wire compatibility notes, and CI jobs. Separate unprivileged protocol tests from opt-in privileged integration tests on disposable hosts. Include `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked` and release builds for the required musl targets. Add fuzz targets for the CBOR decoder, state transitions, address and key parsers and local IPC. Keep test keys and deterministic randomness out of production binaries.

The coding agent's completion report should map each acceptance group to evidence, including exact target triples and runtime environments. Flag untested combinations and the pending review of the custom protocol. Passing the example vectors alone establishes no production security guarantee.

## 1. Trust and process boundaries

The authorized key holder is trusted to request a session. A program in that session may be malicious, including a build dependency or command suggested to an AI agent. Protect host files, credentials, sibling sessions, management networks as configured, and the availability of the gateway. Linux namespaces share a kernel. Workloads requiring isolation from a kernel compromise need a separate VM boundary.

The filtered filesystem limits what commands can read. Anything intentionally made readable can leave over the Internet or through terminal output. The terminal is also a potential source of hostile escape sequences and misleading output. Operators should use a terminal with remote clipboard writes and unsafe escape features disabled. Agents must treat command output as data and keep private keys outside the cage.

### Example with multiplexing enabled

A Build operator opens two independent terminals and a TCP stream to an SSH server. All three use the same protected wscage connection. The operator can reuse the same client identity for another granted profile by opening a separate connection to its UUID. Each terminal starts its own shell. Closing the first terminal reclaims its resources while the second shell and proxy continue.

```mermaid
flowchart TD
    C["wscage"] -->|Sealed records| W["Untrusted HTTPS proxy"]
    W -->|Sealed records| G["wscaged"]
    G -->|Granted profile UUID| P["Build operator profile"]
    P -->|Session A| A["Cage A and PTY"]
    P -->|Session B| B["Cage B and PTY"]
    P -->|Proxy C| R["Isolated relay"]
    R --> H["Requested SSH server"]
```

### Processes and ownership

**Privilege separation is mandatory in both standalone and systemd deployments.** One invocation of `wscaged serve` supervises multiple OS processes. Separate Rust modules, Tokio tasks or threads cannot substitute for the boundaries below. Throughout the protocol, “gateway” means the server as a whole. Each active ingress has its own unprivileged HTTP frontend. Profiles sharing that ingress use the same frontend and sockets. The diagram shows one ingress and one connection.

```mermaid
flowchart TD
    M["Privileged manager"] -->|Listener| F["Unprivileged HTTP frontend"]
    M -->|Policy snapshot| A["Unprivileged authenticator"]
    M -->|One verified connection| W["Unprivileged connection worker"]
    A -->|Binding after CONFIRM| M
    F <-->|Handshake messages| A
    F <-->|Sealed application records| W
    M -->|Launch| I["Cage init"]
    I --> S["Unprivileged shell"]
    M -->|One target| D["Unprivileged connector"]
    D -->|Connected socket| R["Isolated TCP relay"]
    W <-->|PTY master| S
    W <-->|Local byte stream| R
```

| Process | Lifetime and work | Privilege boundary |
|---|---|---|
| Manager | One single-threaded supervisor. Supervises socket setup, spawns and reaps children, owns local administration, policy, cgroups, namespaces, firewall, leases, journal and session registry. | Retains only required setup authority. Never accepts public connections, parses network requests, signs exchanges, dials targets or pumps session bytes. |
| HTTP frontend | One unprivileged Tokio process per active ingress. Accepts connections, handles HTTP/1.1, optional TLS, HTTP/2, QUIC, HTTP/3, public status, profile-scoped metrics and WebSocket framing. | Holds only its ingress sockets, public snapshots for its routes and bounded IPC. It receives outer TLS credentials only in direct HTTPS mode. Cannot authorize a user, obtain native traffic keys, request a launch, open outbound connections or receive PTY descriptors. |
| Authenticator | One separate unprivileged process with bounded handshake concurrency. Runs the signed hybrid handshake through CONFIRM. Owns the native signing identity and read-only client verification data. | No IP sockets, TLS keys, PTY, launch API or control over policy. Only the fixed server proof operation may use the signing key. Never expose a general signing method. |
| Connection worker | One unprivileged process per authenticated WebSocket connection. Owns its AEAD traffic state, encrypted controls, stream scheduler and local stream descriptors. | No long-lived private key, listener, outbound socket creation, setup privileges or other connection's descriptors. All multiplexed streams in one connection share this trust boundary. |
| Cage init and shell | One trusted PID 1 per terminal sets up its private environment, drops setup privileges, reaps children and reports exit. The shell runs with its own mapped UID and GID. | Only the shell and its descendants use the profile's general egress. They cannot reach internal IPC, host credentials, the PTY master or sibling sessions. |
| DNS resolver | An unprivileged gateway process resolves client-supplied FQDNs on authorized TCP opens. | Only the local resolver path, a bounded lookup protocol and no dial, signing or launch authority. |
| TCP connector | One short-lived unprivileged process per granted TCP open. Receives one numeric endpoint selected by the manager. | Drops setup authority before connecting. Its permitted egress is restricted to the granted endpoint. No protocol parsing, terminal access or reusable dial service. |
| TCP relay | One unprivileged worker per live TCP stream, isolated from the connector. | Copies bytes on an established socket and a local data channel. Cannot create a connection, change its destination or request a new target. |

Use a dedicated non-login account and private group per long-lived role. The default frontend account is `wscaged`. Use separate `wscaged-auth`, `wscaged-worker`, `wscaged-resolver` and `wscaged-connect` accounts for authentication, connection workers, resolution and connectors. Keep the identities disjoint from the UID/GID lease pools. Isolate workers sharing a role UID with separate PID and mount namespaces, no shared writable state, non-dumpable processes, restricted signal and process-inspection syscalls, and no access to host procfs. Give the optional PAM reporter only its narrowly defined accounting job.

### Dropping privileges before network I/O

1. Start the single-threaded manager before any async runtime. Use the socket setup process to bind each active ingress once, create private IPC pairs and spawn each role through a dedicated bootstrap path. Use a small Linux-specific Rust module for syscall wrappers and owned descriptors. Never fork a multi-threaded network runtime to create a cage.
2. Prepare the role's cgroup and namespaces before dropping the privileges needed for that setup. Keep the manager out of worker namespaces. Pass the minimum descriptor set. Each frontend receives a prebound TCP listener and, in native TLS mode, a prebound QUIC UDP socket. Permit datagram I/O on that socket only. Keep outbound TCP dialing separate. It needs no capability to bind a privileged port. The manager closes its duplicate after handoff. Keep the listener out of every other child.
3. In each unprivileged child, close all descriptors outside its explicit allowlist, sanitize the environment and working directory, clear supplementary groups while allowed, disable retained capabilities, clear ambient capabilities and drop the capability bounding set while authorized. Set real, effective and saved GIDs, then UIDs, to the role's nonzero IDs. Clear all remaining effective, permitted and inheritable capabilities. Set `no_new_privs`. After any final exec, set non-dumpable mode again and install the role-specific seccomp filter before enabling the role.
4. Verify all IDs including filesystem IDs, supplementary groups, capability sets, namespace placement, descriptor set and syscall policy. Fail closed on any error. Only then acknowledge readiness and begin accepting, parsing or initiating network traffic. Apply the filter before creating worker threads or synchronize it across them. A failed privilege drop never falls back to running as root.
5. For each TLS ingress pass its frontend only the corresponding protected credential descriptors. Do not give frontends general access to the directory or other ingress keys. Give the authenticator exclusive service access to the native signing identity. Keep both private keys out of the persistent manager’s address space. Use the [host key loading procedure](#native-host-keys) even when the secret is inside a TOML fragment. Do not inherit agent sockets, notification sockets, secret-bearing environment variables, admin descriptors or an unrestricted directory handle. Deny new mounts, namespace changes, tracing, privilege changes and unwanted socket operations in network roles. The manager performs privileged routing setup, never `connect` on behalf of a caller.

### Authentication and stream handoff

Use bounded Unix `SOCK_SEQPACKET` socketpairs with role-specific message schemas and separate channels for authentication, manager requests and data. Internal process roles use private inherited endpoints and validated startup state. Do not expose a public subcommand that can select a privileged internal role.

1. The frontend forwards the matched UUID and complete binary handshake messages to the authenticator. Derive the ingress from the manager-assigned IPC channel. Resolve the UUID again on that ingress under the active generation. Do not accept an ingress or profile name asserted by the peer. The authenticator treats the messages as untrusted, enforces its own limits and allocates a fresh internal handshake handle. Pending handshakes do not allocate a session, worker, namespace, UID lease or target socket.
2. Only after verifying CONFIRM does the authenticator send the manager a single-use binding over its private channel. Include the ingress key, profile UUID, handshake handle, verified client public-key fingerprint, transcript identifier, negotiated stream limit and policy generation. The manager independently checks the current route, resolves the verified key to its current principal, checks membership of the matched profile in that principal’s grants, rechecks quotas, assigns a connection ID and binds it immutably to a fresh worker endpoint. No assertion from the frontend selects the principal.
3. The manager creates the worker and private handoff endpoints. After the worker drops privileges, the authenticator transfers T2, application secrets and the exact counters to that worker over a one-use private socket. The first application message in **each** direction has already consumed sequence 0. Resume at epoch 0, sequence 1 in both directions. Do not transfer the signing key, KEM secret, PRK or handshake keys. The authenticator relinquishes record ownership and erases its copy. A failed or ambiguous transfer terminates that connection. Never restart a worker with restored traffic keys.
4. Switch the frontend's per-connection message channel to the worker. Preserve complete binary messages in order across the transition. Bound the queue for a pipelined first OPEN and stop reading when full. The frontend sees sealed records throughout the application phase. Its public status and metrics handlers use immutable public snapshots. They cannot forward arbitrary administrative requests.
5. The worker requests a PTY or a TCP stream using its dedicated manager endpoint. The manager derives the principal and bound profile from that endpoint, rechecks the live generation, authorization and quotas, and assigns the session ID. It selects the configured shell for PTY opens. For TCP, accept only the typed destination fields and recheck candidate addresses against the profile. Reject caller-selected UIDs, host paths, executable paths, routing domains, raw socket structures and attempts to act for another connection. Never forward raw WebSocket messages to the manager.

Use `SCM_RIGHTS` only where the message schema explicitly permits descriptors. Set close-on-exec on receipt, reject ancillary truncation, validate descriptor type and count, and close unexpected or duplicate handles immediately. The connection worker receives one PTY master or a local relay channel per accepted stream. It has a distinct lifetime endpoint for each session. No guest inherits a privileged lifetime channel. Keep byte transport separate from control so slow consumers cannot block revocation or teardown.

The manager and authenticator are trusted for host policy and identity verification respectively. A compromised authenticator can subvert authentication. A compromised worker can observe and act within its own authorized connection. The manager still enforces the profile and resource boundary. A compromised frontend can interrupt transport and expose HTTP metadata and, in direct HTTPS mode, the outer TLS credentials. It has no trusted path to manufacture a native authenticated session.

## 2. Native protocol over untrusted WebSockets

**The cryptographic endpoints are the Rust client and the Rust gateway.** They run a mutually signed, ephemeral hybrid key exchange and use native wscage AEAD records for the rest of the connection. This rule covers PTY and TCP streams equally. There is no gateway SSH negotiation, bearer credential, inner TLS connection, clear control channel or unencrypted application mode.

| Boundary | What it can observe or do |
|---|---|
| Network observer on WS, HTTPS terminator, CDN or reverse proxy | Sees HTTP metadata, public exchange messages, traffic lengths, timing and connection closure. Can delay, relay, drop and replace bytes. Its headers, status codes, certificate and WebSocket control frames carry no wscage authority. |
| `wscage` ↔ `wscaged` | Both peers check the signed exchange. They protect all identities, authorization results, stream metadata and payloads after the public exchange. A trusted gateway pin is required to authenticate first contact against an active proxy. |
| `wscaged` ↔ PTY | The connection worker sees terminal plaintext and forwards it to the private PTY. No gateway keys enter the cage. |
| `wscaged` ↔ TCP target | Protection by wscage ends at the gateway. Plain TCP remains plain on this leg. For SSH, OpenSSH independently protects the whole downstream SSH session to the destination sshd and verifies its host key. |

### Connecting by address

**`wscage <UUID>@<http_host>[:port]` opens a PTY.** No subcommand, scheme, URL path or named gateway entry is required. With no client configuration, use the `default` key pair in `~/.wscage/`. The optional `identity_by_uuid` table can select a named pair for this UUID. An explicit `--identity NAME` takes priority. The server must authorize its public key for the profile selected by the UUID. The usual pin policy still applies.

```sh
wscage 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org
wscage 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443
wscage '6d725cab-d0e2-4a53-81f7-2985417b6140@[2001:db8::20]:8443'
```

The first command connects to HTTPS port 443. The second connects to 8443 and produces this WebSocket URL.

```text
wss://edge.example.org:8443/.well-known/wscage/6d725cab-d0e2-4a53-81f7-2985417b6140/ws
```

Split the address at its single literal `@` before parsing the authority. The UUID identifies the intended profile at that server. It never becomes URL userinfo, an HTTP credential or a remote username. Accept a DNS hostname, IPv4 address or bracketed IPv6 literal with an optional decimal port from 1 through 65535. For WSS apply ordinary certificate and hostname validation. Reject missing fields, unbracketed IPv6, extra `@`, empty or out-of-range ports, schemes, paths, queries, fragments, whitespace and control characters in this shorthand. Reject an omitted or malformed UUID before network access, including with `--tofu`.

The same positional address works with `wscage terminal`, `wscage proxy`, `wscage mux` and `wscage trust-gateway`. The gateway port selects the WebSocket endpoint. The TCP destination is always selected independently by the final host and port operand. Changing the port or hostname preserves the UUID’s identity mapping and gateway pin.

### Explicit WS transport

Use **`--no-tls`** to select `ws://` with a default gateway port of **10987**. It skips TLS to the gateway and uses HTTP/1.1 Upgrade over TCP. A separately configured HTTPS forward proxy still requires TLS to the proxy. The default daemon is directly reachable from a client in its network namespace. These two invocations open the same terminal endpoint.

```sh
wscage --no-tls 6d725cab-d0e2-4a53-81f7-2985417b6140@127.0.0.1
wscage ws://127.0.0.1:10987/.well-known/wscage/6d725cab-d0e2-4a53-81f7-2985417b6140/ws
```

The flag also works on `terminal`, `proxy` and `mux`. The last argument of `proxy` selects the TCP destination directly.

```sh
wscage proxy --no-tls 6d725cab-d0e2-4a53-81f7-2985417b6140@127.0.0.1 build.example.org:22
wscage mux --no-tls 6d725cab-d0e2-4a53-81f7-2985417b6140@127.0.0.1
```

| Client input | Scheme | Port if omitted |
|---|---|---:|
| `UUID@host` or a named `authority` | `wss://` | 443 |
| Same input with `--no-tls` | `ws://` | 10987 |
| Explicit `ws://` URL without `--no-tls` | `ws://` | 80 |
| Explicit `ws://` URL with `--no-tls` | `ws://` | 10987 |
| Explicit `wss://` URL | `wss://`, reject conflicting `--no-tls` | 443 |

An explicit port always wins, including `:80` with `--no-tls`. Decide whether a port was present in the original authority before URL normalization. Resolve the effective port once for dialing, the HTTP Host field and mux matching. The gateway port is independent of the forwarded target's port. Never infer the scheme from the hostname, loopback status or port. Accept a full positional WebSocket URL with the canonical UUID path as a direct address. Its UUID is supplied locally by the operator. A custom path requires a named entry with an independent `server_uuid`. Reject URL userinfo. Keep any sensitive routing parameters out of command lines.

A named client entry can opt into WS once for all connection commands. For example, `wscage terminal local` selects this endpoint.

```toml
[gateways.local]
url = "ws://127.0.0.1:10987/.well-known/wscage/6d725cab-d0e2-4a53-81f7-2985417b6140/ws"
server_uuid = "6d725cab-d0e2-4a53-81f7-2985417b6140"
identity = "default"
```

- Resolve the transport before dialing. On WS, `http_version = "auto"` and `"http1"` both select HTTP/1.1. Reject `"h2"` and `"h3"` locally. Skip gateway TLS, QUIC, Alt-Svc and HTTP version discovery. A failed WSS attempt never retries with WS. A TLS certificate error is fatal on WSS.
- Verify gateway and HTTPS proxy certificates against the public roots built into the client. With `--system-roots`, or the top-level setting `system_roots = true`, use the system's trust store instead. If `SSL_CERT_FILE`, `SSL_CERT_DIR` or `REQUESTS_CA_BUNDLE` is set and not empty, the certificates of all of them together take the place of that store. Ignore these variables without the option. Fail if the selected source has no usable certificate, and never fall back to the built-in roots. A `ca_file` of a named gateway adds roots for that gateway only. A mux attachment must match the broker's choice.
- Preserve the same UUID binding, pin database, mutual proof verification, AEAD records and client authorization on both schemes. The flag grants no first-use permission. An unknown UUID still requires an independently installed pin, `--ask-tofu` or `--tofu`. A changed key always fails unless independently approved. A mux attachment must match the broker's effective scheme.
- On WS, anyone on the path can observe or modify HTTP headers, the UUID path, query, WebSocket framing, public hello messages, traffic sizes and timing. They can disrupt the connection. Never put credentials or commands in the URL. With a verified peer, terminal bytes, forwarded TCP data and stream metadata remain inside the native encrypted channel. An active intermediary can impersonate a gateway on an unverified first use.

### Profile UUID and client configuration

**Clients must know the intended profile UUID before connecting**, including with TOFU. A single daemon can serve several UUIDs at the same authority. In client configuration, status JSON and the v2 transcript, the existing field `server_uuid` means `profile.<name>.uuid`. The placeholder `<SERVER_UUID>` has that same meaning. There is no separate installation UUID or discovery route.

All profiles on this daemon use one native gateway signing identity. Each profile has its own UUID binding and trust record. A client can present the same key for several profile UUIDs. Each connection requires a grant for its requested profile, even when the profiles share a signing key, listener or TLS certificate. The operator shares the authority serving the profile and its UUID. Profile and endpoint names remain local.

On first installation `wscaged setup` and `wscaged setup -n` generate a random UUIDv4 for the initial profile and persist it in TOML. For each additional profile, generate an independent UUIDv4 using OS randomness and set `uuid` explicitly. Reject missing, noncanonical or duplicate values across the entire merged configuration, even on distinct ingresses. Never generate IDs while parsing, starting or reloading. Preserve them across restarts, host moves and signing-key rotations. Back up the configuration and signing identity together. An independent clone needs fresh profile UUIDs and a fresh signing identity.

| At the server console | What to give the client operator |
|---|---|
| `wscaged server-uuid [profile]` | One lowercase UUID and LF from the merged configuration. Use `wscaged server-uuid` for `default` or `wscaged server-uuid "Build operator"` for a named profile. Never pick the first map entry. |
| `wscaged public-key` | The full gateway key for `wscage trust-gateway <UUID>@<host>[:port]`. |
| `wscaged fingerprint` | The fingerprint for independent verification. |

These read-only commands work offline. Share the authority and UUID before use. Provision the key through a trusted channel or choose a first-use policy. A UUID identifies the intended service. It grants no access and provides no proof of identity. The HTTP intermediary can see it.

Use the same lowercase hyphenated UUIDv4 spelling in configuration, URLs, CLI output and JSON. In the transcript and local pin index use its 16 raw octets in RFC 9562 network byte order. For example, `6d725cab-d0e2-4a53-81f7-2985417b6140` encodes as `6d725cabd0e24a5381f72985417b6140` in hex.

For a reusable alias, the client can store the same address and the local `default` identity authorized for `profile.default` in TOML. Use `wscage terminal operations` to select this example. The `identity` field is optional. Omit it to share the same selection as a direct address. Use one gateway operand per command.

```toml
[gateways.operations]
authority = "edge.example.org:8443"
server_uuid = "6d725cab-d0e2-4a53-81f7-2985417b6140"
identity = "default"
```

Validate the required UUID locally before any network operation. Refuse nil, malformed or noncanonical values. Never guess it from a hostname, a status reply or a redirect. Supply each new UUID explicitly in the address or a local alias and establish its pin separately. Different URLs for the same UUID preserve its pin. Separate pins and mux connections by UUID even when two profiles share an authority and signer.

### Client files and key generation

**A client configuration file is optional.** Run `wscage keygen` and paste its stdout into `wscaged authorize-client` on the server. Establish gateway trust, then connect with `wscage <UUID>@<host>`. This works with a single identity and no TOML file. Installation creates no client credentials, aliases, sample mappings or per-user configuration.

| File under the invoking user's home | Purpose |
|---|---|
| `~/.wscage/default.wscage.priv` | Default client signing private key |
| `~/.wscage/default.wscage.pub` | Matching client public key |
| `~/.wscage/<name>.wscage.priv` | Additional private key created explicitly with `wscage keygen <name>` |
| `~/.wscage/<name>.wscage.pub` | Matching named public key |
| `~/.wscage/config.toml` | Optional client settings, including aliases and UUID-to-identity mappings |
| `~/.wscage/known_gateways` | Persistent gateway pins and revocations, independent of the client identities and optional configuration |

**Client directory.** `~/.wscage/` in this document stands for the client directory. `--home DIR` selects another one for a single invocation. Without it, a nonempty `WSCAGE_HOME` applies, then `~/.wscage/`. The selected directory contains the keys, the pins and the default settings file. Create it with mode 0700, together with missing parents, when a command first writes to it. A command that only reads creates nothing. The checks for ownership, permissions and symlinks are the same for every location.

- `wscage keygen` and `wscage keygen default` refer to the same two files. `wscage keygen laptop` creates only `laptop.wscage.priv` and `laptop.wscage.pub` in the same directory. It works even when the default pair is absent. Key generation never edits TOML, changes the selected default or enrolls a key remotely.
- Use one validated [name](#configuration-key-names) as the literal filename stem. Append each suffix once. Reject paths and pre-suffixed names. Open only the pair selected for this invocation. Never enumerate key files to guess an identity. A named identity works with `--identity laptop` even without a config file.
- Use the suite provider’s 64-byte composite private serialization described in [Native host keys](#native-host-keys), with fresh client-only key material. Write the [public-key line](#public-key-line-format) with its comment and one LF to the public file. After both files are committed, write those exact bytes to stdout. A later `wscage public-key <name>` returns the same line, including the saved comment. It can be copied directly to the server’s authorized key directory. Public display and fingerprint commands need only the public file. Signing requires both files and a match between the stored public key and the one derived from the private key.
- Without an override, resolve `~` locally to the invoking user’s home. Never fall back to the working directory. Create `~/.wscage/` with mode 0700 when a write requires it. Use mode 0600 for newly created files. Reject symlinks, unsafe ownership and insecure private file permissions. Under a per-identity lock, refuse an existing destination, stage both files privately and publish each without replacement. Sync the files and directory. If interrupted, reject an incomplete or mismatched pair without silently replacing either file.
- Load `~/.wscage/config.toml` if present. An absent default file and an empty file both mean no aliases or UUID mappings. A missing file explicitly requested with `--config PATH` is an error. Report malformed or unreadable files. The override changes only the settings file. Keys and pins stay in the client directory. Never create a config file merely to connect, display a key or store a pin.

**Generation output.** Successful `wscage keygen` writes exactly one unwrapped public-key line. Never include an introduction, path, fingerprint, color codes, prompt or private material on stdout, even on a terminal. Send diagnostics to stderr. On generation or publication failure return nonzero without printing a key. If stdout fails after file publication, retain the pair, return nonzero and tell the operator how to recover the line with `wscage public-key [name]`. Never generate a replacement on retry.

### Client identity by profile UUID

For optional per-profile selection, add the top-level `[identity_by_uuid]` table to `~/.wscage/config.toml`. Load it for direct addresses even if the file contains no `[gateways]` entries. The default setup has no mappings.

For the [shared endpoint example](#sharing-ingress-and-egress), suppose the user explicitly ran `wscage keygen operator` and `wscage keygen agent` and enrolled the two public keys. Both profiles use the same host. Select `operator` for `ops` and `agent` for `automation`.

```toml
[identity_by_uuid]
"1305738d-2ad1-4e22-b8b4-69bbacd7ff48" = "operator"
"9ceb59b4-15e3-4f2d-99d0-4091f1b87060" = "agent"
```

After enrollment and pinning, the following commands open the two terminals with their respective identities.

```sh
wscage 1305738d-2ad1-4e22-b8b4-69bbacd7ff48@edge.example.org
wscage 9ceb59b4-15e3-4f2d-99d0-4091f1b87060@edge.example.org
```

Resolve the expected profile UUID from the local operand before selecting a key. Use the supplied UUID for shorthand, the canonical path UUID for a direct URL and `server_uuid` for a named gateway, including custom routes. Apply the first applicable row.

| Priority | Identity source | Scope |
|---|---|---|
| 1 | `--identity NAME` | This invocation only |
| 2 | `gateways.<alias>.identity` | Only when that alias is the operand |
| 3 | `identity_by_uuid."<uuid>"` | All connections to the expected UUID, across authorities, ports, WSS and explicit WS |
| 4 | `default` | Use `~/.wscage/default.wscage.priv` and its matching public file, including when no configuration exists. |

Use one resolver for the implicit terminal, `terminal`, `proxy` (including SSH ProxyCommand), `mux` and `--mux` attachment. Never search other aliases by hostname or try keys in directory order. The TCP destination, request query, status JSON and other remote data cannot influence identity selection. Gateway trust and the server’s principal grants remain independent checks. A UUID mapping neither installs a pin nor grants access.

Deserialize the table as `HashMap<String, String>` and validate each key as a canonical lowercase UUIDv4 before compiling it to `HashMap<Uuid, IdentityName>`. Each value is one nonempty, validated local identity name. Reject paths, duplicate keys and malformed entries. Several UUIDs may select the same identity. An absent table is empty.

Resolve exactly one identity before dialing. If its pair is missing, invalid, mismatched or inaccessible, fail locally with a diagnostic naming the selection source. Do not generate a key, fall back to another identity or retry with another key after authentication failure. A changed mapping affects new invocations only. `keygen`, `public-key` and `fingerprint` keep their existing name operands and defaults. `trust-gateway` manages the gateway pin without requiring a client identity.

### Missing client keys

When the resolver falls back to `default` and both expected files are absent, print the following to stderr and return a nonzero exit status. This includes a clean home without `~/.wscage/` or `config.toml`. A missing optional configuration file is normal.

```console
wscage: No default client key found in ~/.wscage/
Run 'wscage keygen' to create a key pair and print the public key.
Give the printed line to your administrator for 'wscaged authorize-client'.
If you already have a named key, use '--identity NAME'.
```

Check the selected local pair before DNS, connecting, asking for TOFU or changing terminal mode. Use the same diagnostics for shorthand, terminal, proxy and mux. Leave stdout empty, including when invoked as an SSH ProxyCommand. Never prompt to create keys, automatically select a different key or infer that no other identities exist from the absence of the default pair.

| Condition | Diagnostic and recovery |
|---|---|
| A named identity is selected and both files are missing | Name the identity and selection source, such as `--identity`, the alias or the profile UUID mapping. Suggest correcting that selection or creating the intended identity with `wscage keygen NAME` and enrolling its public key. Never suggest generating the default pair here. |
| Only one file exists or the pair does not match | Identify the missing or inconsistent file. Recommend restoring the matching pair or selecting another identity. Leave the existing files intact. |
| Access denied, unsafe permissions, symlink or invalid data | Name the affected local path and precise problem. Suppress the first-use instructions. Never display private bytes. |
| The named configuration file is explicitly requested but absent, or the configuration is invalid | Report the configuration problem before selecting a key. An absent implicit `~/.wscage/config.toml` never triggers this diagnostic. |

The first-use message applies only to connection attempts. Local key generation, public-key inspection and gateway pin management retain their command-specific behavior.

### The default route and explicit URLs

The standard path for this project is `/.well-known/wscage/<SERVER_UUID>/ws`. The `wscage` suffix has no IANA registration in the registry checked for this revision. Opening a session requires no status or metrics request.

The gateway serves the same routes under `/api/v1/wscage/<SERVER_UUID>/`, for sites that cannot publish `/.well-known/`. The global client option `--use-api` selects that prefix for an address or named gateway with a standard path, and keeps the query. It is an error for a custom path. The client never tries the other prefix on its own. The prefix has no effect on pins or identities. A mux attachment must match the broker's path.

The WebSocket request carries `Accept: */*` and the gateway authority, as the Host header in HTTP/1.1 and as `:authority` in HTTP/2 and HTTP/3. The client sends no User-Agent header by default. `--ua TEXT` adds one to the WebSocket request, in every HTTP version. The CONNECT request to an HTTP or HTTPS proxy carries the same Accept and User-Agent headers, and a Host header with the gateway's host and port. Reject empty values, surrounding spaces, control characters and non-ASCII text locally. The option conflicts with `--mux`, which sends no request. The header has no authority at the gateway.

Select exactly one of `authority` and `url` per named client gateway. With `authority`, construct the default path and choose WSS unless `--no-tls` is present. With `url`, preserve the supplied scheme, explicit port, path and query. Apply the client port table when a port is omitted. Both forms require a separate `server_uuid`. If an explicit URL uses the reserved `/.well-known/wscage/` or `/api/v1/wscage/` namespace, require the exact expected UUID and `ws` suffix. Reject conflicting paths locally. Always require the WebSocket subprotocol `binary`.

A custom external route is possible behind a reverse proxy. For example, replacing the `authority` line in `[gateways.operations]` with `url = "wss://edge.example.org:8443/a//b%2Fc?x=1&x=2&empty=&q=a+b%23"` sends the exact request target `/a//b%2Fc?x=1&x=2&empty=&q=a+b%23`. The proxy must rewrite it to the specific server's canonical WebSocket path. The standalone daemon has no custom-path or wildcard handler.

Use `wscage terminal operations` or `wscage proxy operations build.example.org:22` with an appropriately authorized identity. Configure the external URL in the named entry to keep routing parameters out of process arguments. Custom URLs change routing only. The gateway and client each use their locally provisioned UUID in the signed transcript. Neither path nor query selects a profile, key, principal, target or stream type.

- Preserve the original escaped path and raw query bytes. Keep case, repeated slashes, dot segments, percent-escape spelling, duplicate names, ordering, bare keys, empty values, literal plus signs, embedded question marks and an explicitly empty query delimiter. Use `/` for an absent path. Validate the authority separately, including bracketed IPv6 literals and explicit ports. Avoid URL libraries that normalize the request target before sending.
- HTTP routing metadata is visible to the intermediary. Never send private keys, session identities, TCP destinations or commands there. For routing URLs with sensitive query parameters, prefer a protected file. Redact the entire request target from logs, traces, CLI errors and metrics. The operator must separately configure any upstream access logging.
- Reject invalid URI characters, literal fragments, CR/LF injection, authority userinfo and schemes other than `ws` and `wss`. Encode a literal hash as `%23`. Disable automatic redirects, early data and compression. For WSS, enforce ordinary TLS hostname and certificate checks on the outer hop. A successful WebSocket opening response only establishes the transport. Use only the locally configured UUID for transcript binding. HTTP headers, cookies, the request target and TLS exporter bytes supply no authentication or authorization evidence.

### Client forward proxies

By default the Rust client reads proxy settings from the process environment when opening a connection. This covers `wscage <UUID>@<host>`, `terminal`, `proxy` (including OpenSSH ProxyCommand) and `mux`, with or without a client config. The forward proxy carries the client’s WebSocket connection to the gateway. It has no role in the server’s outbound DNS or TCP forwarding, and no environment settings are passed to the cage. Local key and pin commands make no proxy connection.

```sh
export https_proxy=http://proxy.example.org:3128
export http_proxy=https://proxy.example.org:8443
export no_proxy=localhost,127.0.0.1,::1,.internal.example.org
```

With these settings, `wscage <UUID>@edge.example.org` uses a tunnel through port 3128 to reach `edge.example.org:443`. Adding `--no-tls` selects a TLS-protected proxy on port 8443 and a WS connection to `edge.example.org:10987` inside the tunnel. A direct address with `127.0.0.1` bypasses the proxy in this example.

For SOCKS5, choose where to resolve the gateway name. These examples assume an empty bypass list and an authorized identity.

```sh
wss_proxy=socks5://127.0.0.1:1080 wscage 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org
wss_proxy=socks5h://127.0.0.1:1080 wscage 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org
```

The first command resolves `edge.example.org` locally and sends an IP address to the proxy. The second sends the hostname to the proxy for resolution. Both establish WSS to the same gateway on port 443. To use remote resolution for both WS and WSS, set `all_proxy=socks5h://127.0.0.1:1080` and leave higher-priority variables unset.

#### Selection and bypass

Determine the gateway scheme, host, effective port, UUID and identity from local inputs before any DNS lookup.

- An explicit `--forward-proxy URL` selects that proxy for this invocation. Require one of the four explicit schemes below. Keep credentials out of command arguments and process listings. Reject URL userinfo on the CLI. The special value `--forward-proxy direct` requests a direct connection.
- Either explicit selection overrides all proxy environment variables, including `no_proxy`. Reject repeated or invalid options before network access. Apply this rule to shorthand, `terminal`, `proxy`, `mux` and broker matching.
- With the option omitted, snapshot the environment once per invocation. Check the bypass list first, then choose the first nonempty variable in the applicable row. Within each pair, lowercase takes precedence over uppercase. Every proxy variable accepts all four schemes below. If no eligible variable has a value, connect directly.

| Input | Lookup order |
|---|---|
| Bypass list | `no_proxy`, `NO_PROXY` |
| WSS gateway | `wss_proxy`, `WSS_PROXY`, `https_proxy`, `HTTPS_PROXY`, `http_proxy`, `HTTP_PROXY`, `all_proxy`, `ALL_PROXY` |
| WS gateway | `ws_proxy`, `WS_PROXY`, `http_proxy`, `HTTP_PROXY`, `all_proxy`, `ALL_PROXY` |

For WSS, when the WSS and HTTPS variables are all unset or empty, try `http_proxy` and then eligible `HTTP_PROXY` before `all_proxy` or `ALL_PROXY`. With only `http_proxy=http://proxy.example.org:3128` set, the client sends `CONNECT edge.example.org:443` to that proxy and verifies TLS for `edge.example.org` inside the tunnel. Fallback ends at selection. An invalid value or failed connection ends the attempt.

Ignore uppercase `HTTP_PROXY` in a CGI environment identified by `REQUEST_METHOD` or `GATEWAY_INTERFACE`, where an HTTP request header could supply it. Continue to honor lowercase `http_proxy` in this case. Match the gateway’s original authority before DNS, without the profile UUID, path, query or any forwarded TCP destination. Never resolve a gateway hostname locally just to evaluate an IP bypass rule.

- Split the bypass list at commas, trim surrounding ASCII whitespace and skip empty items. A standalone `*` bypasses every gateway. Support case-insensitive DNS names with optional leading dot, exact IPv4 or IPv6 literals and numeric CIDRs. A DNS token matches the name itself or a subdomain at a label boundary. Strip the final DNS root dot and compare normalized ASCII names. IP and CIDR tokens apply only to literal gateway addresses.
- Allow a port qualifier on host and literal entries, including `example.org:443` and `[::1]:10987`. A bare IPv6 address carries no port. Compare the effective gateway port. Reject malformed nonempty entries with a local diagnostic. Do not implicitly bypass loopback.

#### Proxy URLs and DNS

Accept `scheme://[user:password@]host[:port]` with an empty path or a single `/`. A bare `host:port` means HTTP. Require brackets around IPv6 literals in URLs, a nonempty host and explicit ports in 1–65535 when present. Reject other schemes, paths, queries and fragments. The proxy scheme controls the first hop and gateway DNS. It never changes the requested WS or WSS scheme.

| Proxy scheme | Default proxy port | Who resolves a gateway hostname | Request to the proxy |
|---|---|---|---|
| `http://` | 80 | Proxy | HTTP/1.1 CONNECT with gateway authority |
| `https://` | 443 | Proxy | HTTP/1.1 CONNECT over TLS with gateway authority |
| `socks5://` | 1080 | Client | SOCKS5 CONNECT with numeric IPv4 or IPv6 |
| `socks5h://` | 1080 | Proxy | SOCKS5 CONNECT with the gateway hostname |

Resolve the proxy server’s own hostname locally if needed. A literal gateway IP needs no DNS. With remote resolution, never issue local gateway lookups, including speculative address or HTTPS records, bypass checks and retries. A proxy-side DNS failure ends the attempt without local resolution. A bypass match selects a direct route with normal local DNS. The only destination sent to a forward proxy is the gateway and its effective port.

Decode proxy URL credentials once, after splitting userinfo. Reject malformed percent escapes and decoded controls. Keep credentials out of logs, errors, command examples, mux metadata, status and gateway requests. Apply one bounded deadline to DNS, proxy connection, authentication and tunnel setup. Never switch proxies, connect directly or weaken the transport after selection. In every error of a proxied connection attempt, including a timeout, name the proxy without its credentials and the stage that failed.

#### HTTP and HTTPS tunnels

1. Open TCP to the selected HTTP or HTTPS proxy. For an HTTPS proxy first negotiate TLS with HTTP/1.1 ALPN and validate the proxy certificate against the proxy hostname. Do this independently of gateway TLS, `--no-tls`, UUID pins and TOFU.
2. For WS and WSS send HTTP/1.1 CONNECT to the proxy as specified in RFC 9110 §9.3.6. Use the gateway host and explicit effective port in the request target and Host header. Bracket IPv6 literals. Never include the UUID, query, WebSocket headers or OPEN_TCP destination in CONNECT. For the WSS example, send the following header lines with CRLF and a final empty line.

```http
CONNECT edge.example.org:443 HTTP/1.1
Host: edge.example.org:443
```

3. For optional HTTP Basic credentials, reject a colon in the decoded username. Send `Proxy-Authorization` only to that proxy on CONNECT. Plain HTTP exposes Basic credentials on that hop, even for a WSS gateway. Prefer an HTTPS proxy for credentials. Keep gateway URL userinfo forbidden.
4. Bound response header bytes and time, handle interim responses and start the byte tunnel only after a final 2xx. Preserve any already-read tunnel bytes. Fail on malformed responses, redirects, 407, other failures or timeout. Report a sanitized stage and status on stderr.

#### SOCKS5 tunnels

Both schemes use SOCKS version 5 and the TCP CONNECT command from RFC 1928. The `h` selects proxy-side hostname resolution.

1. For `socks5://`, resolve a gateway hostname locally once per dial, keeping an ordered list of distinct IPv4 and IPv6 results. Fail on an empty result. For `socks5h://`, pass a gateway hostname as its validated ASCII DNS name to the SOCKS connector. Avoid APIs that implicitly resolve names to socket addresses. Keep the original gateway identity separately from the dial address.
2. Open TCP to the proxy. Without credentials offer only method `0x00`. With credentials offer only `0x02` and require RFC 1929 username/password authentication. Each decoded field must be 1–255 octets. Validate the selected method, protocol versions and authentication status. Reject an unoffered method or failed authentication without anonymous retry. SOCKS5 sends these credentials in cleartext before gateway TLS. Use a trusted local or separately secured proxy link for credentials.
3. Send `VER=05 CMD=01 RSV=00`, the address type and address, then the effective gateway port as a big-endian u16. For numeric addresses under either scheme use `ATYP=01` with four IPv4 octets or `ATYP=04` with sixteen IPv6 octets. For a hostname under `socks5h://` use `ATYP=03`, one byte of length and 1–255 ASCII octets without a trailing NUL. Reject overlong names. Never send HTTP CONNECT, the UUID, the gateway path or an OPEN_TCP target in the SOCKS exchange.
4. Require a complete version 5 reply with zero reserved byte, success code (`REP=00`) and valid bound address and port. Consume the variable-length address without resolving or dialing it. Preserve buffered bytes after the reply. Fail on truncation, unknown address type, timeout or refusal. Report only the stage and reply code on stderr. For a locally resolved name, a network or host unreachable reply (`0x03` or `0x04`) may advance to the next distinct IP through a fresh connection to the same proxy within the original deadline. Never change DNS mode.

#### WebSocket transport after either tunnel

1. Inside the tunnel use HTTP/1.1 Upgrade for WS. For a WSS gateway named by DNS, use the original name for TLS SNI and certificate verification even if SOCKS received a numeric address. For a WSS gateway specified by IP, verify the IP identity and omit SNI. Support HTTP/1.1 and HTTP/2 Extended CONNECT to the gateway as usual. Preserve the original authority, raw path and query, subprotocol, UUID, pin and native handshake. WS exposes gateway HTTP metadata to the proxy.
2. All four proxy schemes provide TCP tunnels only. Disable QUIC, HTTP/3 discovery and UDP ASSOCIATE on proxied routes. In `auto` ignore cached and new HTTP/3 advertisements. Reject strict `h3` before network access. Any allowed protocol retry must stay on the same proxy with the same DNS mode. Direct and bypassed routes retain normal HTTP/3 behavior.
3. Scope pooled transports and mux reuse to the resolved route, including direct versus proxied, proxy scheme, host, port and authentication context. Treat `socks5` and `socks5h` as distinct even at the same proxy address. Compare sensitive settings privately without persistent credential identifiers. Reject conflicting attachments. Reusing a matching local broker opens no second tunnel. Proxy selection leaves stream framing, egress grants and application target resolution unchanged.

### Default listener and public WSS

**A fresh daemon binds only `127.0.0.1:10987` and speaks cleartext HTTP/1.1.** It accepts an RFC 6455 WebSocket Upgrade on the exact UUID-scoped `ws` path. It opens no IPv6, wildcard, public HTTPS or separate metrics listener by default. No server TLS certificate is required in this configuration.

| Hop | Default transport | Example |
|---|---|---|
| Client to public reverse proxy | WSS, TLS hostname verification and HTTP/1.1 Upgrade | `wss://edge.example.org/.well-known/wscage/<SERVER_UUID>/ws` |
| Reverse proxy to daemon | Loopback HTTP/1.1 upgraded to WS | `ws://127.0.0.1:10987/.well-known/wscage/<SERVER_UUID>/ws` |
| Local probes to daemon | Plain HTTP/1.1 GET or HEAD | `http://127.0.0.1:10987/.well-known/wscage/<SERVER_UUID>/status` |

Run the reverse proxy in the same network namespace as the listener, including inside an LXD guest. Route the upgrade to the exact upstream path, preserve the WebSocket subprotocol and handshake fields, and forward binary messages without transformation. Configure the proxy to use HTTP/1.1 upstream and handle the hop-by-hop Upgrade and Connection headers. Publishing the status and metrics paths externally is optional. The frontend treats loopback clients and forwarded headers as untrusted.

The public WSS endpoint defaults to port 443. An explicitly selected WS client can also connect directly to the daemon. Both terminal and TCP sessions retain the native mutually authenticated handshake and AEAD through the proxy. The local hop exposes HTTP metadata, public status and metrics and the two public hello messages. It never carries unsealed session traffic.

On the default cleartext listener, use HTTP/1.1 exclusively. Reject HTTP/1.0, HTTP/2 prior knowledge, h2c, HTTP/3 and extended CONNECT. Do not attempt TLS detection, protocol negotiation or redirects on the default socket. HTTP version checks precede path dispatch. After a successful 101 the connection carries WebSocket frames. The three-path routing and 404 contract for each profile applies to valid HTTP/1.1 requests.

### Listener and outbound socket binding

The ingress and egress maps are independent. `[ingress.<name>]` defines one listener and its optional TLS credentials. `[egress.<name>]` defines the local socket settings for TCP forwarding and gateway DNS. A profile references each by key. Each endpoint can select its own named Linux network namespace, interface and local IP. An omitted namespace means the daemon's original network namespace. No fields are inherited from another entry, even one called `default`.

For example, this optional `/etc/wscaged.toml.d/20-endpoints.toml` updates the two `default` entries. It listens on `en-front` in the existing namespace `edge` and originates proxy connections on `en-wan` in `transit`.

```toml
[ingress.default]
netns = "edge"
bind_interface = "en-front"

[egress.default]
netns = "transit"
bind_interface = "en-wan"
bind_address = "::"
```

The listener in this example is `[::]:10987` with IPv4 and IPv6 enabled **on en-front only**. The WebSocket, status and metrics routes all follow the same binding. Interface selection can expose all three routes beyond loopback. It does not enable TLS or change the port. Review firewall reachability for both families.

| Setting | Ingress | Egress |
|---|---|---|
| `netns` | Optional iproute2 namespace name for the TCP listener and QUIC socket | Optional independent namespace name for proxy sockets and destination DNS |
| `bind_interface` | Optional device name in the ingress namespace | Optional device name in the egress namespace |
| `bind_address` | Optional numeric local IP. Defaults to `127.0.0.1` without an interface and `::` with an interface | Optional numeric local source IP. Defaults to `::` with or without an interface |
| `port` | TCP port and, in native TLS mode, the same UDP port. Default 10987 | Use ephemeral source port 0. The destination port comes from OPEN_TCP. |
| `ipv6_only` | Optional boolean for `::`, default false | Optional boolean for `::`, default false |

**Namespace and interface selection are independent and composable.** Any row below is valid for either endpoint, including using the same device name in two different namespaces. Ingress and egress may also select the same namespace with different devices. Apply an optional explicit `bind_address` in every combination.

| `netns` | `bind_interface` | Device lookup and socket scope | Ingress address if omitted | Egress address if omitted |
|---|---|---|---|---|
| Omitted | Omitted | Original namespace, normal routing | `127.0.0.1` | `::` |
| `edge` | Omitted | Namespace `edge`, normal routing there | `127.0.0.1` | `::` |
| Omitted | `eth0` | Only `eth0` in the original namespace | `::` | `::` |
| `edge` | `eth0` | Only `eth0` looked up inside `edge` | `::` | `::` |

**Resolve defaults per entry after merging all drop-ins.** A generated base file omits the ingress address. Setting only `netns` leaves it on loopback in the selected namespace. Adding `bind_interface` selects the dual-stack wildcard unless any merged layer supplied an explicit numeric address. An explicit address always takes precedence, and the device restriction still applies. Write addresses without brackets or ports. Accept `port` only for ingress. Validate it as 1–65535.

| Effective local address | Socket behavior |
|---|---|
| `::`, default | One `AF_INET6` socket per required transport with `IPV6_V6ONLY=0`, set and verified before bind. Support native IPv6 and IPv4-mapped IPv6 addresses. |
| `::` with `ipv6_only = true` | Use `AF_INET6` and `IPV6_V6ONLY=1`. No IPv4 candidates. |
| `0.0.0.0` or a specific IPv4 address | Explicit IPv4-only mode using `AF_INET`. |
| Specific native IPv6 address | Bind that IPv6 address and use native IPv6 only. A link-local address requires `bind_interface` for its scope ID. |

**Default outbound IPv4 uses an IPv4-mapped IPv6 socket address.** For `192.0.2.10:22`, OPEN_TCP carries kind 4, four IPv4 bytes and port 22. The gateway checks `192.0.2.10` against the IPv4 rules. In dual-stack mode it then creates an `AF_INET6` socket, clears `IPV6_V6ONLY`, applies any device binding, binds `[::]:0` and connects to `[::ffff:192.0.2.10]:22`. The network traffic is IPv4. Use the same conversion for A records. An AAAA destination uses its native IPv6 address. Allocate a fresh bound socket for each attempt. Let the kernel select a compatible source within the specified namespace and device when the source is a wildcard.

Normalize mapped input, DNS results and kernel-reported peers to their underlying IPv4 address before policy, connection accounting, rate limits and peer comparison. A mapped destination must never match an IPv6-only allow rule. Use the mapped representation only at the dual-stack socket boundary. Filter incompatible destinations before dialing. A non-wildcard source address may limit the usable address family. Never retry a failed explicit binding on another interface or with an unrestricted source.

### Named network namespaces and socket ownership

1. For each endpoint with `netns`, accept a single iproute2 namespace name, as in `ip netns list`. Open its existing handle relative to a trusted `/run/netns` directory, conventionally `/var/run/netns/NAME`. Reject paths, traversal, symlink entries and non-network namespaces. Verify `NS_GET_NSTYPE == CLONE_NEWNET`. Allow the expected namespace bind mount. Hold the validated descriptor for the active configuration. Never create, move or delete administrator-owned namespaces or links.
2. Use a short-lived, single-threaded socket setup process with the permissions required to enter the network namespace. Verify the required `CAP_SYS_ADMIN` access in the caller’s user namespace and the user namespace owning the target network namespace. Before creating any sockets for a named endpoint, call `setns(fd, CLONE_NEWNET)` there. The manager and async runtime remain in their original namespaces. Resolve the interface name to an index inside the selected namespace. Key device state by namespace identity and interface index together. Never reuse an interface lookup from a different namespace, even for an identical name or numeric index. Validate an explicit local IP there. Apply `SO_BINDTODEVICE` before `bind` and verify the result. Fail on a missing device, local-address mismatch, namespace entry error or unsupported requested family.
3. Pass each ingress’s prebound listener descriptors only to its assigned frontend. For native TLS bind TCP and UDP to the same namespace, device, address, family policy and port. On wildcard QUIC sockets preserve local destination address and incoming interface metadata for replies, including IPv4 peers. Keep the address and device restriction through QUIC path changes. A partially bound listener set is a startup error.
4. For outbound sockets, the setup process prepares the device-bound source socket in the egress namespace. Pass the unconnected socket to the connector. Only the unprivileged connector calls `connect` for the destination. Bind the gateway resolver's UDP and TCP sockets the same way. Prefer the site's `/etc/netns/NAME/resolv.conf` when present, otherwise use the configured system resolver addresses from within the selected egress namespace. Never leak failed lookups through a resolver in a different namespace. A namespace switch alone does not select a different resolver file.
5. Pass only the required socket descriptors via private IPC and close temporary namespace handles in children. Keep namespace and interface selection out of requests. The local administrative socket, systemd notification and per-terminal private networks retain their existing placement. PTY programs keep their individual veth and routing policy. Binding gateway sockets never joins a shell to a shared named namespace.

Report each endpoint key, referencing profiles, effective addresses, families, device names, namespace names and namespace identities in local diagnostics. Compare the configured name and pinned namespace identity before new binds. A replaced namespace, removed device or failure to enforce the requested binding makes the affected endpoint unavailable to all its consumers. Never switch to another entry. Keep unrelated endpoints running. Require an explicit restart for a new namespace, device or bind policy. Never silently revert to the original namespace. Under LXD, the named handles and interfaces must be visible and usable inside the unprivileged guest. Report missing access in `wscaged check`.

### Native TLS and HTTP versions

Set `tls = true` on an ingress to terminate TLS in the daemon and serve HTTP/1.1, HTTP/2 and HTTP/3 directly. Interactive setup offers this choice for the initial ingress. Every profile referencing an ingress uses that ingress’s TLS mode and credential pair. Different ingresses may use different modes and keys concurrently. The default remains cleartext HTTP/1.1 on loopback. For example, the following optional `/etc/wscaged.toml.d/60-tls.toml` selects an IPv4 listener on port 443. Supply real certificate files before activation.

```toml
[ingress.default]
bind_address = "0.0.0.0"
port = 443
tls = true
tls_cert_chain = "/etc/wscaged/tls/fullchain.pem"
tls_private_key = "/etc/wscaged/tls/key.pem"
```

For each TLS ingress the manager uses the ingress socket setup process to bind both TCP and UDP on the same address and port and hand the descriptors to the unprivileged frontend. Require both binds for native TLS mode. Make both protocols reachable through the deployment firewall. No UDP listener is created in the default cleartext mode. Keep HTTP/1.1 and HTTP/2 on one TCP listener using TLS ALPN. HTTP/3 runs over QUIC with TLS 1.3 and ALPN `h3`. Offer no h2c, QUIC early data or TLS early data. Fail closed if either native TLS endpoint cannot initialize.

| Transport | WebSocket opening on the UUID path | Successful response |
|---|---|---|
| HTTP/1.1 over TCP, ALPN `http/1.1` when TLS is enabled | RFC 6455 GET with Upgrade, Connection, key and version 13 | 101 with the required upgrade and accept fields |
| HTTP/2 over TLS, ALPN `h2` | RFC 8441 Extended CONNECT, after the server advertises support | 200 on that stream |
| HTTP/3 over QUIC, ALPN `h3` | RFC 9220 Extended CONNECT, after the server advertises support | 200 on that bidirectional request stream |

For HTTP/2 and HTTP/3, advertise `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` in each protocol's own settings. The client waits for this before sending `:method = CONNECT`, `:protocol = websocket`, `:scheme = https`, the intended `:authority` and the exact request target in `:path`. Require WebSocket version 13. Omit Connection, Upgrade, Sec-WebSocket-Key and Sec-WebSocket-Accept on these transports. Require the offered and selected subprotocol `binary` in all three modes. This generic name keeps HTTP metadata from identifying wscage, so the client offers no other. The gateway also accepts and selects `wscage.v2`, the name that clients up to 0.1.1 offer. The transcript label stays `wscage.v2` in both cases. Reject ordinary CONNECT tunnels. A WebSocket handshake cannot name a TCP destination.

Carry RFC 6455 frames in the ordered stream after establishment. HTTP DATA boundaries and QUIC packets are independent of WebSocket frames and CBOR messages. Keep client masking, size limits and binary-only rules. All three transports implement the same raw-path matching, status, metrics, signed handshake and AEAD protocol. Apply the existing 404 rule to any valid request for another path before considering a WebSocket open.

One accepted WebSocket is one wscage connection, even if multiple WebSockets share an HTTP/2 or HTTP/3 transport. Resolve the route for each Extended CONNECT separately. Different WebSockets on the same outer connection may select different profiles. Each has its own handshake, worker, policy binding and sequence space. PTY and TCP multiplexing stays inside that WebSocket. Count limits per WebSocket as well as per outer connection. A stream reset cancels only its WebSocket. Losing the outer transport cancels every attached WebSocket. GOAWAY stops new work on that transport. Never transparently replay an OPEN or a session.

The Rust client supports `http_version = "auto"` in a gateway entry, with explicit `"http1"`, `"h2"` and `"h3"` options for testing or strict selection. For direct or bypassed WSS in auto mode use HTTP/3 when a validated same-origin advertisement is available, otherwise negotiate HTTP/2 or HTTP/1.1 over TLS. If QUIC is unreachable or Extended CONNECT support is absent, auto mode may reconnect using a supported protocol before submitting a WebSocket open. Force HTTP/1.1 ALPN on a compatibility retry. No fallback on certificate failure, a rejected open, failed native authentication or after application data. Explicit selections fail if unavailable. Never switch from WSS to WS on negotiation failure. Plain WS requires explicit local selection.

Advertise the actual reachable HTTP/3 port via Alt-Svc on authorized-origin HTTPS responses only when QUIC is live. Treat this as an optimization. Keep the expected origin, UUID, certificate verification and native pin unchanged. A reverse proxy may translate the public protocol to an HTTP/1.1 WebSocket on the default backend if it supports that translation.

### Standalone HTTP routing

Expose exactly three routes per profile, `ws`, `status` and `metrics`, only on its referenced ingress. Serve each under two prefixes, `/.well-known/wscage/<SERVER_UUID>/` and `/api/v1/wscage/<SERVER_UUID>/`, with identical behavior. The table below lists the first prefix only. Build a lookup from `(ingress key, raw path)` to `(profile UUID, handler)` for the active generation. Expand `<SERVER_UUID>` using that profile's configured UUID. The receiving listener determines the ingress. Host, SNI, forwarded headers and query parameters cannot select a different ingress. A valid UUID on the wrong ingress gets the same generic 404 as an unknown UUID, including for status and metrics.

Compare the raw, case-sensitive path bytes before the first literal `?`. The query never changes route selection. Dispatch paths before checking methods, upgrade headers or authentication. Match without percent-decoding, slash folding, trailing-slash removal, dot-segment cleanup or redirects. A syntactically invalid HTTP request may fail at the HTTP parser before routing.

| Exact path | Request | Result |
|---|---|---|
| `/.well-known/wscage/<SERVER_UUID>/ws` | Valid HTTP/1.1 WebSocket GET offering `binary` | 101 and the native binary handshake, subject to admission limits |
| `/.well-known/wscage/<SERVER_UUID>/ws` | Valid HTTP/2 or HTTP/3 WebSocket Extended CONNECT | 200 on that stream, then the same native binary handshake |
| `/.well-known/wscage/<SERVER_UUID>/ws` | Ordinary GET | HTTP/1.1 returns 426 with `Upgrade: websocket` and `Connection: Upgrade`. HTTP/2 and HTTP/3 return 405 with `Allow: CONNECT`. Reject malformed WebSocket opens or incompatible subprotocols with 400. |
| `/.well-known/wscage/<SERVER_UUID>/status` | GET | A JSON snapshot with the selected profile’s status and the gateway signing public keys |
| `/.well-known/wscage/<SERVER_UUID>/status` | HEAD | Same response headers as GET, without a body |
| `/.well-known/wscage/<SERVER_UUID>/metrics` | GET or HEAD | Prometheus text exposition. HEAD omits the body. |
| Any known path | Unsupported method | 405 with the applicable Allow header |
| **Every other path** | **Any method, including an attempted WebSocket upgrade** | **404**, no redirect, discovery response or alternate application route |

Return the same generic 404 for a missing, malformed or wrong UUID, for the UUID-less ws, status and metrics endpoints, and for `/`, `/metrics`, the bare UUID prefix, trailing slashes, alternate case, encoded equivalents and administrative URLs. Never disclose the expected UUID, keys or route hints in a 404 response. Keep the server catch-all route unconditionally closed. Deployments needing arbitrary public routes can rewrite those upstream to the exact standalone path.

### Public status and keys

`GET http://127.0.0.1:10987/.well-known/wscage/6d725cab-d0e2-4a53-81f7-2985417b6140/status` is anonymous and read-only. Return `Content-Type: application/json`, `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Return only the matched UUID in `server_uuid`. Compute health from that profile’s enabled modes, referenced endpoints and shared dependencies. A fault confined to a sibling profile must not change this response. The example abbreviates the long key and fingerprint for readability.

```json
{
  "status": "ready",
  "server_uuid": "6d725cab-d0e2-4a53-81f7-2985417b6140",
  "protocol": "wscage.v2",
  "pubkeys": [
    {
      "state": "active",
      "algorithm": "MLDSA44-Ed25519-SHA512",
      "fingerprint": "<64 lowercase hex digits>",
      "key": "wscage-mldsa44-ed25519 <BASE64>"
    }
  ]
}
```

| Status | HTTP | Meaning |
|---|---:|---|
| `ready` | 200 | All enabled modes pass their required checks and new handshakes are admitted. |
| `degraded` | 200 | At least one mode remains available with an impaired dependency or mode. |
| `draining` | 503 | New admissions have stopped while existing sessions finish. |
| `unavailable` | 503 | No usable mode or active gateway signer. |

Every response above retains the same JSON shape. Publish the single active signing key first, then public keys from `server.next_host_public_keys` sorted by fingerprint with state `next`. A missing active key requires `unavailable`. An empty array is valid when no key is available for publication. Never return revoked or retired keys. The `key` value contains the algorithm token and the complete standard Base64 field from the public-key line, separated by one space. Omit the comment and newline for both active and staged keys. The public endpoint must never expose a local username, hostname or custom key label. The fingerprint uses the full raw key. A staged key remains untrusted until installed through the operator's independent trust path.

Publish only the gateway's long-lived public signing keys. Omit client keys, ephemeral exchange values, secrets, addresses, usernames, sessions, profile names, other UUIDs, endpoint names, targets, counters and diagnostic details. Rate-limit status requests separately and avoid performing key generation, signing, containment probes or resource allocation per GET.

**The status document is advisory.** An HTTPS intermediary can substitute or replay it. The client never uses this response to establish identity, accept a rotation, replace a stored pin, change the server UUID or authorize an action. Compare the key or fingerprint with the server console or another independently authenticated source. JSON is confined to this public HTTP response and local administrative output. The metrics response uses Prometheus text. All wscage WebSocket messages remain binary CBOR.

### Prometheus metrics

`GET /.well-known/wscage/<SERVER_UUID>/metrics` is a read-only scrape endpoint on every enabled HTTP version. Return **200** with `Content-Type: text/plain; version=0.0.4; charset=utf-8`, `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`. Use Prometheus text exposition, one HELP and TYPE line before each family's samples, LF line endings, a final LF and no explicit timestamps. HEAD returns the same headers without a body. A scrape requires neither a WebSocket nor a wscage identity.

Scope each snapshot to the matched profile UUID. Count a handshake on the matched route even if client authorization later fails. Unknown paths never enter those counters. Compute admission from shared capacity and that profile’s readiness and limits. Attribute a session to one profile throughout cleanup. Keep per-profile counters across policy and certificate reloads for retained UUIDs. Configure separate scrape jobs or target labels when multiple UUIDs share an authority.

| Metric | Type | Meaning and fixed labels |
|---|---|---|
| `wscaged_accepting_connections` | Gauge | 1 when this profile admits new handshakes in ready or degraded state, otherwise 0 |
| `wscaged_connections` | Gauge | Current mutually authenticated connections, counted once regardless of multiplexing |
| `wscaged_streams` | Gauge | Live streams from OPEN_OK to terminal closure or abort, by `kind` of `pty` or `tcp` |
| `wscaged_handshakes_total` | Counter | One final outcome per started native handshake, by `result` of `accepted` or `failed`. Acceptance requires valid CONFIRM. |
| `wscaged_cleanup_failures_total` | Counter | One increment per session entering cleanup quarantine |

Expose every label combination, including zero values, and reset counters on process restart. A draining or unavailable service still exports metrics with HTTP 200 if it can render a complete snapshot. A failed scrape returns 503 without a partial exposition. This lets Prometheus distinguish scrape reachability from session readiness.

A sample response follows.

```text
# HELP wscaged_accepting_connections Whether the gateway admits new handshakes.
# TYPE wscaged_accepting_connections gauge
wscaged_accepting_connections 1
# HELP wscaged_connections Current authenticated connections.
# TYPE wscaged_connections gauge
wscaged_connections 2
# HELP wscaged_streams Current live streams by kind.
# TYPE wscaged_streams gauge
wscaged_streams{kind="pty"} 2
wscaged_streams{kind="tcp"} 1
# HELP wscaged_handshakes_total Completed native handshakes by outcome.
# TYPE wscaged_handshakes_total counter
wscaged_handshakes_total{result="accepted"} 12
wscaged_handshakes_total{result="failed"} 1
# HELP wscaged_cleanup_failures_total Sessions quarantined during cleanup.
# TYPE wscaged_cleanup_failures_total counter
wscaged_cleanup_failures_total 0
```

For Prometheus running in the same network namespace, use the local listener and set the scrape path explicitly. A request for `/metrics` returns 404.

```yaml
scrape_configs:
  - job_name: wscaged
    scheme: http
    metrics_path: /.well-known/wscage/6d725cab-d0e2-4a53-81f7-2985417b6140/metrics
    static_configs:
      - targets: ["127.0.0.1:10987"]
```

Serve a bounded in-memory snapshot with a separate request budget. Avoid per-scrape session walks, health probes or privileged calls. Include only the fixed series above. Exclude keys, fingerprints, users, profile names and UUIDs, IP addresses, URLs, commands, TCP destinations, session IDs and free-form errors. Anonymous metrics reveal activity for the selected profile. Restrict this path at an upstream proxy if that information is sensitive. An untrusted intermediary can alter monitoring responses. Security decisions remain local.

### Binary transport and CBOR

Apply global and per-peer admission limits to WebSocket opens and pending handshakes. An untrusted intermediary can misreport a client address. Treat only the immediate peer as observed. Do not derive the principal or a privileged rate-limit exemption from forwarded headers.

Each **binary WebSocket message** carries exactly one deterministic CBOR item. A message may span several WebSocket frames. Reassemble it under the size limit. Never treat individual fragments as records or concatenate records in one message. Reject text data messages, JSON, Base64 wrappers and trailing bytes. WebSocket Ping, Pong and Close remain transport mechanics. Only encrypted protocol messages can confirm peer liveness, finish a stream or report success.

Use RFC 8949 §4.2.1 with a restricted data model. Only definite-length arrays of fixed schema, unsigned integers and byte strings are valid. Require shortest encodings. Reject maps, tags, indefinite lengths, CBOR text strings, floats, simple values, unknown fields and noncanonical representations. Limit wire messages to 65,536 bytes, handshake messages to 8,192 bytes and decoding to the specified schema and lengths before allocation. Reject WebSocket extensions that transform data. TOML remains local configuration.

Throughout this section, `E(x)` is that exact CBOR encoding. `B(name)` denotes the ASCII bytes of the displayed label, without quotes or terminator. Byte arrays, digests, keys, encoded submessages and labels are CBOR byte strings when embedded in another array. On-wire opcodes are integers. Names in the tables are for readers.

### Suite 1 and trust bootstrap

The first design fixes one suite. Any unknown version or suite fails. A future change of algorithm or wire encoding requires a new suite or protocol version, with an explicit rollout policy.

| Purpose | Selection |
|---|---|
| Ephemeral hybrid KEX | `X25519MLKEM768`, the hybrid of ML-KEM-768 and X25519 standardized in RFC 10024. The client share is the 1,184-byte ML-KEM encapsulation key followed by the 32-byte X25519 public key. The server share is the 1,088-byte ML-KEM ciphertext followed by the server's 32-byte X25519 public key. Perform the FIPS 203 input checks and reject an all-zero X25519 result. |
| Authentication in both directions | RFC 10073 `MLDSA44-Ed25519-SHA512` composite signature. Raw composite public key 1,344 bytes, signature 2,484 bytes. Require successful verification of both components. Use dedicated wscage keys. The public text identifier for this signature suite is `wscage-mldsa44-ed25519`. |
| Transcript and derivation | SHA-384 and HKDF-SHA-384. The hybrid shared secret is the 32-byte ML-KEM shared secret followed by the 32-byte X25519 shared secret, 64 bytes in total. The transcript in the salt binds both complete shares. |
| Record AEAD | IETF ChaCha20-Poly1305, 32-byte key, 12-byte nonce, full 16-byte tag |
| Endpoint binding | Both peers independently insert the expected profile UUID as a 16-byte CBOR byte string into T0. The signatures bind it along with the protocol, version, suite and both hellos. A proxy rewrite to another UUID fails before the client proof. |

Suite 1 uses only published standards, so its encodings do not change with a draft. The composition itself is a proposal. The cited primitives and their vectors do not validate the combined handshake. Require independent protocol review, provider review and interoperability testing before a production deployment.

### Gateway pins and TOFU

In `~/.wscage/known_gateways`, index gateway pins by `(wscage.v2, server_uuid)`. The effective URL, query, TLS certificate and downstream SSH known_hosts are independent of this binding. Use the full raw gateway signing public key or its complete SHA-256 fingerprint in lowercase hexadecimal. Prefer an independently provisioned pin. Never populate another UUID’s pin merely because it presents the same key.

**The default requires a pin.** For all gateway address forms, the client offers two mutually exclusive clap flags when it establishes a connection. They affect only first contact with a service that has no local trust record.

| Invocation | Unknown gateway with valid signed proof | Matching valid pin | Different key |
|---|---|---|---|
| Default | Refuse before sending the client proof | Continue | Refuse |
| `--ask-tofu` | Ask on the controlling terminal, then pin only on explicit confirmation | Continue | Refuse |
| `--tofu` | Pin automatically, including in unattended use | Continue | Refuse |

```sh
wscage --tofu 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443
wscage proxy --tofu 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443 build.example.org:22
wscage mux --tofu 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443
```

The three examples are alternatives. The proxy example uses the same client authentication and egress policy as the terminal. A mux performs enrollment once for the entire connection. Reject enrollment flags on a stream attaching to an existing mux. No gateway or HTTP response can enable either flag. Omit the override on later invocations. For automation, keep the pin store on persistent storage across runs.

1. Open the sealed server proof and verify both signature components against the fresh transcript and configured server UUID. Only the key proven in this exchange is eligible. Never enroll from the status JSON, TLS certificate or a redirect.
2. For `--ask-tofu`, show the server UUID, authority without path or query, suite and full fingerprint on the controlling terminal. Fail on refusal, timeout or missing terminal. For `--tofu`, issue a first-use warning and the fingerprint on stderr. Keep proxy stdin and stdout exclusively for forwarded bytes.
3. Before sending any client proof, lock the pin store and check again. A concurrent identical enrollment succeeds. A conflicting record, corrupt or unreadable store, failed durable write, expired binding or revocation fails closed. Create the first binding atomically with owner-only permissions. Keep the accepted pin even if client authorization later fails.
4. Require the recorded key on every subsequent connection. Rotate through an explicit administrative operation with independently verified replacement pins and bounded overlap. Retain revocation records. Neither flag can replace a pin, revive a retired key or bypass WSS certificate validation, signature checks or server authorization.

**First-contact risk.** An active intermediary can present its own valid proof under its own key on an unverified first connection. TOFU can then pin that intermediary and disclose the client identity and session data to it. Provision the pin independently when this risk is unacceptable. Losing the store removes continuity, so an always-on override with ephemeral storage repeats the risk on every run.

**Client authorization.** Match the verified complete public key to exactly one configured principal. Check the [profile grants](#principal-access-to-multiple-profiles) for the UUID in this handshake. Reject an unauthorized selection before ACCEPT without disclosing the list of permitted profiles. An optional bounded pending queue may retain fingerprints of previously unknown keys that proved possession. A first-seen key grants no session. Approve through a separate administrative channel and require a fresh handshake. Keep all signing keys outside the cage and apart from TLS and downstream SSH keys. Recheck the bound key and the principal’s grant for that specific profile on every OPEN. Expiry or revocation cancels every connection using that key.

### Pasting public keys in either direction

**Copy the single public line printed by `wscage keygen` into `wscaged authorize-client`.** The server command defaults to the existing `default` principal. For another principal supply its exact name. A principal is never inferred from the comment. If the selected principal is missing, fail without creating it or choosing another.

The `public-key` commands run locally without a listener, handshake or cage. Use them to redisplay a saved client key or derive the active host public key. With `--base64`, print just the standard Base64 field and LF for configuration. Use `fingerprint` for a separate fingerprint comparison. Never create or replace an identity during display.

| Direction | Display at the source | Paste at the destination |
|---|---|---|
| Gateway → client | `wscaged public-key` | `wscage trust-gateway <UUID>@<host>[:port]` |
| New client → gateway | `wscage keygen` | `wscaged authorize-client` |
| New named identity → gateway | `wscage keygen workstation` | `wscaged authorize-client operator` |
| Existing identity → gateway | `wscage public-key dot-workstation` | `wscaged authorize-client dot-workstation` |

On the destination run the import command, paste exactly one line and press Enter. A pipe or redirected file works too. Commands use stdout for requested output and stderr for diagnostics. Compare fingerprints across an independent channel. The same exchange works before first use, including for agents that cannot answer prompts. These administrative commands never consume a live proxy stream.

### Public key line format

Use the same SSH-style text layout for client and host signing public keys. The following examples abbreviate the Base64 field. Actual output contains the complete field on one line.

```text
wscage-mldsa44-ed25519 <BASE64> alice@laptop
wscage-mldsa44-ed25519 <BASE64> root@gateway
```

| Field | Contract |
|---|---|
| Algorithm | Exact case-sensitive ASCII token `wscage-mldsa44-ed25519`. This identifies the suite 1 composite signature key. |
| Base64 | RFC 4648 standard alphabet, encoding the 1,344 raw RFC 10073 composite public bytes directly. Exactly 1,792 characters with no padding or wrapping. This is the same field returned by `--base64`. No SSH binary length prefixes, wrapper, role field or checksum. |
| Comment | Optional human-readable UTF-8 label occupying the rest of the line. Spaces inside it are allowed. Limit it to 512 UTF-8 bytes. Reject control characters, line separators and leading or trailing whitespace. An empty comment omits the entire third field and its separator. |

**Defaults and overrides.** At key generation, form `user@host` from the local account name for the invoking user’s UID and the local system hostname. Save it in the client public file. A later display preserves the saved value even on another machine. For `wscaged public-key` use the literal user `root` and the server’s local hostname, independent of the service account or administrator. Derive that default at display time. Never use a peer-supplied hostname or perform a DNS lookup for comments.

Use `wscage keygen --comment TEXT` to set the saved label and `wscaged public-key --comment TEXT` to change the label for one display. For either command `--comment ""` suppresses the comment. If the username cannot be resolved use the decimal UID. If a usable hostname is unavailable use `localhost`. A custom comment never changes private material.

**Writing and reading.** Emit one ASCII space between fields and a single LF after the line. Accept a single record ending at EOF, LF or CRLF, bounded to 4 KiB including its terminator. Split the algorithm and Base64 at ASCII space or tab boundaries, consume the separating whitespace and treat the remaining text as a single comment. Never interpret the comment as options, a command or another field. Reject unknown algorithms, malformed or noncanonical Base64, invalid public keys, embedded line breaks and additional records in batch input. Validate before writing. Do not echo rejected input.

The importing command supplies the intended role. `wscaged authorize-client` enrolls client keys and `wscage trust-gateway` pins gateway keys. The line itself cannot prove a role or ownership. Keep host and client key pairs separate. Reject the gateway’s own active and staged public keys as client grants. Never infer trust from a label such as `root@host`.

Compute fingerprints over the decoded key bytes only. Ignore comments in matching, deduplication, revocation, authorization, gateway pins and the handshake. A repeated key for the same principal or pin is idempotent even with a different comment. Fail on a conflicting owner or pin. Keep comments out of logs, anonymous status, metrics and CBOR. Independent fingerprint verification remains available through the existing commands.

The client stores a pin under the server UUID from the positional address or local alias. Importing a pin requires no network request. One client enrollment on the server covers all profiles granted to its principal. Imported key text cannot select a principal or change those grants. Neither public-key command changes stored material.

### Principal public keys

Each principal accepts **`public_keys` in TOML, `key_dir` on disk, or both**. Omitting `key_dir` selects a directory derived from the principal name. Use `key_dir = false` for inline keys only. The effective set is the union of the decoded public keys from both sources, minus persistent revocations. A principal with no effective keys cannot authenticate.

The example uses both sources. Replace the placeholder with the complete single line from `wscage keygen dot-workstation` or `wscage public-key dot-workstation` before loading. Escape any TOML quotes or backslashes in the comment. The explicit path here is also the default for this name.

```toml
[principal.dot-workstation]
profiles = ["ChatGPT dot"]
key_dir = "/etc/wscaged/keys/dot-workstation"
public_keys = ["<paste the full client public key here>"]
max_sessions = 2
```

This optional principal references the `ChatGPT dot` example in section 4. After explicitly creating `dot-workstation` with `wscage keygen dot-workstation`, use `wscaged server-uuid "ChatGPT dot"` and select the matching client identity. Map that UUID to `dot-workstation` in `[identity_by_uuid]` or set `identity` on a named gateway. To grant access to the generated profile as well, set `profiles = ["ChatGPT dot", "default"]`. The same client key then works with either UUID. Provision the gateway pin for each UUID independently. Permit additional principals to share a profile, but never let one key select between principals.

| Principal field | Configuration contract |
|---|---|
| `public_keys` | Optional array of strings, default `[]`. Accept the complete `wscage-mldsa44-ed25519` public line, with or without its comment, or the raw standard Base64 from `wscage public-key --base64 NAME`. Omit line terminators. Validate every key and compare decoded bytes. |
| `key_dir` | If omitted, use `/etc/wscaged/keys/<principal>`. An absolute path overrides that location. The boolean `false` disables directory lookup and file enrollment for this principal. Reject `true`, empty strings and relative paths. |
| `profiles` | The same grants apply to both key sources. An empty grant list suspends access even if keys remain enrolled. |

Build the authorization index from a single candidate generation. Check the complete decoded key, regardless of source or spelling. Deduplicate identical keys within one principal. Reject a key assigned to different principals across any combination of sources. Never accept a fingerprint alone as a key. Reject a malformed entry or an unsafe file as a configuration error. A failed reload retains the old generation.

### Principal key directory defaults

Generate `principal.default` on every fresh default installation. Its directory is **`/etc/wscaged/keys/default`**. The same rule applies to every principal. For each entry in the effective `principal` map, resolve `key_dir` after merging all configuration layers. The exact principal map key supplies one directory component, independent of its client key filenames, profile grants and UUIDs.

| Principal | Effective setting | Directory to create and scan |
|---|---|---|
| `default` | Generated explicit path or omitted | `/etc/wscaged/keys/default` |
| `operator` | Omitted | `/etc/wscaged/keys/operator` |
| `Build team` | Omitted | `/etc/wscaged/keys/Build team` |
| `agent` | `key_dir = "/etc/wscaged/site/agent"` | `/etc/wscaged/site/agent` |
| `inline` | `key_dir = false` | None. Use only `public_keys`. |

1. Validate every [configuration key](#configuration-key-names) and reference before deriving paths or creating directories. Append the validated principal name as a single literal component. Preserve its exact UTF-8 bytes. Do not trim, normalize, expand variables, interpret escape sequences a second time or substitute a profile name.
2. During `wscaged setup`, `install-systemd` and Debian installation, provision the directory of **every** directory-enabled principal, including entries from drop-ins. Do this before the first authorization scan, even for principals with `profiles = []` or existing inline keys. A newly created directory is empty. Never copy keys from another principal.
3. Use the same idempotent operation on startup, during preparation of a reload and before local enrollment. This covers newly added principals without another setup run. Create missing directories using trusted parent descriptors, root ownership and mode 0700 for new key directories. Check existing components without following symlinks. Preserve safe existing directories, their permissions and all key files. Reject unsafe ownership, untrusted writers, path collisions with non-directories, symlinks and read or creation failures. Never truncate a name or fall back to another directory.
4. `wscaged check` reports planned creation of missing directories after validating their existing ancestors. Leave key storage untouched during this check. Actual activation requires successful provisioning and scanning. A failed reload keeps the previous grants. Removing a principal, disabling directory lookup or changing its path withdraws old directory grants on commit without deleting files. Reusing a principal name can reactivate stored keys. Review the directory before reusing it.

### Key directory discovery

At startup, reload and local enrollment, enumerate only the direct entries of each enabled principal’s resolved `key_dir`. Apply the following checks to the basename as Linux filename bytes, in order. The same rules apply in `wscaged check`. Never recurse or use a lossy UTF-8 conversion.

1. Skip any basename beginning with the byte `.`. This includes hidden keys, temporary files and the two special directory entries.
2. Classify an exact, case-sensitive final suffix of `.wscage.pub` as public and `.wscage.priv` as private. Ignore every other suffix. Do not trim whitespace, strip backup extensions, or consult the contents of ignored entries.
3. Only public candidates can authorize a principal. Skip private candidates without opening them. The scanner recognizes the private suffix so consumers can distinguish the two kinds. The native host signer uses only its explicit configuration and never searches a principal’s directory.
4. For each public candidate, check its type without following links. Require a protected regular file. Open relative to the pinned directory descriptor with symlink traversal disabled and recheck the descriptor before reading. Reject matching symlinks, directories, special files, unsafe permissions, unreadable files and malformed public keys. Never block on a FIFO. Failed validation rejects the new generation.

| Direct entry | Classification | Action for a principal |
|---|---|---|
| `alice.wscage.pub`, `laptop.2.wscage.pub` | Public | Validate and load the public key |
| `alice.wscage.priv` | Private | Skip without reading |
| `.alice.wscage.pub`, `.alice.wscage.priv`, `.wscage.pub` | Hidden | Ignore before suffix matching |
| `alice.pub`, `alice.wscage.PUB`, `alice.wscage.pub.bak`, `README` | Other | Ignore |

Accept a public file containing either exactly 1,344 raw public bytes or one complete client public-key line in either form accepted by `public_keys`. Permit a single trailing LF or CRLF on the text form only. Bound the input to 4 KiB. Reject extra text and records. The public file from `wscage keygen NAME` can be copied directly into this directory. A line beginning with the algorithm token must pass the text parser even if the input is truncated to a binary key’s length. Derive the full SHA-256 fingerprint from decoded bytes. A filename is never proof of key identity or ownership.

### Enrollment and withdrawal

1. `wscaged authorize-client [principal]` reads the [public-key line](#public-key-line-format). Omitting the operand selects `default`. Under the administration lock, a duplicate for the same principal succeeds without a write. Reject revoked keys and conflicting owners. For a new key with `key_dir = false`, explain how to add `public_keys` and leave the configuration unchanged. Otherwise provision the resolved directory and write the canonical public line with its optional comment and LF to a hidden temporary file in that directory. Sync it and publish atomically as `<64 lowercase hex fingerprint>.wscage.pub` without following symlinks or replacing another file. Sync the directory. Concurrent scans must ignore the staging file. Do not edit TOML.
2. Reread both sources on startup and reload. Removing a key from one source leaves it authorized while another source on that principal still supplies it. Removing the last copy withdraws access on commit. Clearing `public_keys` never empties `key_dir`. To suspend the whole principal, set `profiles = []`.
3. `wscaged revoke-client <fingerprint>` records the fingerprint in the root-owned file `/var/lib/wscaged/revoked-client-keys`. This denial applies across all principals and sources, even if the key remains in TOML or reappears on disk. Keep one lowercase SHA-256 hex digest per line. Create the empty file at initialization. Write under lock with atomic replacement and sync. Protect it as policy state and reject corrupt or missing committed state. Never edit an operator’s drop-ins during revocation.
4. Activate changes on a running daemon via the privileged local control socket. Cancel pending handoffs and all live connections of a withdrawn or revoked key across all profiles before acknowledging success. Keep independent keys active. Offline updates take effect at next start. Report an activation failure separately from a durable write. Reapplying a persisted revocation must retry enforcement.

### Native host keys

The daemon uses one composite signing identity across all profiles. The normal configuration names the private key file explicitly. Setup generates both components together and stores them in that one file. The authenticator derives the matching public key for the handshake, `wscaged public-key` and status JSON. There is no host key directory option, directory scan, inferred basename or filename search.

```toml
[server]
host_key = { file = "/var/lib/wscaged/host.wscage.priv" }
next_host_public_keys = []
```

For a provisioned secret, replace the complete `host_key` value with `{ base64 = "<raw private key in standard Base64>" }`. The angle-bracket text illustrates the field and is invalid key material. Setup never emits private bytes into TOML. Treat any file containing an inline private key as a secret, including overridden fragments, backups and editor copies.

| Selector | Material | File content or input to Base64 |
|---|---|---|
| `server.host_key` | Active native signing private key | 64 bytes in RFC 10073 §4.2 format for the selected suite. The 32-byte ML-DSA-44 seed precedes the 32-byte Ed25519 private value. |
| `server.next_host_public_keys` | Optional array of public keys for staged rotation, default `[]` | Each entry specifies the 1,344 raw bytes of a composite gateway public key per RFC 10073 §4.1. A staged key cannot sign or enroll a client. |

Each host key source is a strict single-field TOML table with either `file` or `base64`. Require exactly one nonempty field. Reject directories, relative paths, globs, symlinks, unknown fields and mixed selectors. For example, `next_host_public_keys = [{ file = "/var/lib/wscaged/next.wscage.pub" }]` stages one public key. Require distinct public keys and exclude the current signer from the staged list. Neither the TLS credential paths on an ingress nor an SSH destination’s host keys participate here.

**Encoding.** Use the standard RFC 4648 §4 alphabet (`+` and `/`) for raw Base64 throughout TOML. Accept canonical unpadded text or its correctly padded equivalent. Re-encode to check canonical bits. Reject whitespace, embedded line breaks, headers, stray padding and trailing bytes. Emit unpadded text with `--base64`. A public key occupies 1,792 characters. A host private key occupies 86 characters without padding or 88 with `==`. The host private file contains the binary representation without a newline. Staged public files accept raw public bytes or the same public-key line used by `wscaged public-key`. Discard staged comments before publishing status. Filename discovery rules apply only to `key_dir`. An explicitly selected file requires no suffix inference. No change to CBOR, fingerprints, UUID pins or the authenticated handshake is needed.

**Loading and isolation.** Open a bounded regular file by trusted path components. Require root ownership, protected parents and no group or other access for the host secret file and each TOML document containing a private value. Use mode 0600 for generated secret files. Validate the source even on reruns. Never print the value, raw parser excerpts, private key fragments or unsanitized configuration in errors, traces, status or diagnostics.

Use a short-lived privileged configuration reader before starting network workers and on reload. It passes only sanitized settings to the manager and transfers the private file descriptor or decoded inline bytes over a private one-use channel to the designated signer. Never forward a secret-bearing document to another service role. Clear temporary buffers and exit. For local setup, checks and offline public-key display, confine private operations to the equivalent isolated local helper. Use the suite provider to import both components, derive the public key and verify a signed round trip. Refuse invalid input without generating a replacement.

Changes to `next_host_public_keys` are reloadable. Changing the active host key source or private material requires a planned restart and explicit trust provisioning for affected UUIDs. On reload have the signer validate the candidate and compare its derived public key to the active one, even if the filename is unchanged. Never activate a native key rotation as a side effect of renewing TLS.

### Signed hybrid handshake

```mermaid
sequenceDiagram
    participant C as wscage
    participant G as wscaged
    C->>G: ClientHello with fresh X25519MLKEM768 share
    G->>C: ServerHello with fresh encapsulation
    G->>C: Sealed server proof
    Note over C: Verify signature and enforce pin policy
    C->>G: Sealed client proof
    Note over G: Verify signature and authorization
    G->>C: Sealed ACCEPT under application key
    C->>G: Sealed CONFIRM under application key
    Note over C,G: Authenticated PTY and TCP opens allowed
```

An observer on WS or a TLS terminator on WSS sees the HTTP request target, including the UUID on the default route. Only the two hello messages are public within the WebSocket data stream. They contain no signing key, requested TCP target, profile or command. The first possible protected message is the server proof. Each signature binds both public messages, role and server UUID. Until verification completes, treat the exchange as untrusted and bound its resource use.

1. **ClientHello.** The client generates a one-use X25519MLKEM768 key pair and a fresh 32-byte random value. Send `C = E([0, 2, 1, client_random, encapsulation_key])`. The encapsulation key is exactly 1,216 bytes.
2. **ServerHello.** Validate C, perform fresh encapsulation and generate an independent 32-byte random value. Send `S = E([1, 2, 1, server_random, kem_ciphertext])`. The KEM ciphertext is exactly 1,120 bytes. The client decapsulates with its disposable secret key. Both sides obtain Z. Use the client’s expected UUID and the server’s independently resolved profile UUID for `server_uuid`. Compute `T0 = H(E([B(wscage.v2), 2, 1, server_uuid, C, S]))` and `PRK = HKDF-Extract(salt=T0, IKM=Z)`. H denotes SHA-384. Use the exact received canonical C and S bytes. Generate randomness with the OS CSPRNG.
3. **Server proof.** Sign `E([2, T0, server_pk])` with the composite signature API using application context `B(wscage.v2/server)`. Seal `P = E([2, server_pk, server_sig])` with the server handshake key at sequence 0. The client opens the record, verifies the signature and applies the gateway pin or first-use policy before disclosing its identity. Compute `T1 = H(E([T0, P]))`.
4. **Client proof.** Sign `E([3, T1, client_pk])` using context `B(wscage.v2/client)`. Seal `Q = E([3, client_pk, client_sig])` with the client handshake key at sequence 0. Before ACCEPT the server verifies the signature, resolves the key to one principal and checks that the profile selected by the signed UUID belongs to that principal’s allowed set. Reject a mismatch without switching routes, even on a shared listener. Compute `T2 = H(E([T1, Q]))`. P and Q in these hashes are the exact canonical proof plaintexts. The client signature thus commits to the server identity and proof as well as both shares.
5. **Mutual confirmation.** The server sends `[4, channel_limit]` under its first application key only after accepting Q. The client verifies it and sends `[5]` under its first application key. Both records use sequence 0 in their respective application directions. The channel limit is an integer from 1 through 65,535. The client may then send an OPEN in order. The server processes no OPEN before it verifies CONFIRM. Both sides now expect application sequence 1 in each direction.

Accept only the next message for the current state and direction. No session resumption, cached exchange secret, early application data or second handshake on a live connection. Destroy ephemeral private material and Z after derivation. Destroy PRK and handshake secrets once both application secrets are derived. Overwrite every memory region that held key material before freeing it, including buffers used for reading, decoding and moving keys between processes. Keep secrets in types that do this on drop. Never expose partial proof results or decryption diagnostics to the network. Rate-limit handshakes independently from authenticated sessions. A failed or abandoned handshake creates no runtime lease, reporting helper, shell or outbound TCP connection.

### Key schedule and record protection

Let direction `d=0` mean client to gateway and `d=1` the reverse. Phase `p=0` is handshake and `p=1` is application. The transcript context T is T0 for both handshake proofs and T2 for all application records. Define `D(K,label,context,n)` as HKDF-Expand using SHA-384, input PRK K, info `E([B(wscage.v2), B(label), context, n])` and output length n bytes. The following assignments specify all inputs.

| Value | Definition |
|---|---|
| Initial directional secret | `secret = D(PRK, traffic, [p, d, T], 48)` |
| Epoch encryption key | `key = D(secret, key, [p, d, epoch, T], 32)` |
| Epoch base IV | `iv = D(secret, iv, [p, d, epoch, T], 12)` |
| Per-record nonce | `iv XOR (concat(0x00000000, uint64_be(seq)))` |
| Additional authenticated data | `E([B(wscage.v2), 2, 1, p, d, epoch, seq, T])` |
| Binary WebSocket message | `E(concat(ciphertext, tag))` with the concatenation encoded as one CBOR byte string |
| Next directional secret | `D(secret, update, [1, d, epoch + 1, T2], 48)` |

The literal labels are `traffic`, `key`, `iv` and `update`. All counters are unsigned and start at zero separately per phase, direction and epoch. The plaintext is exactly one canonical encoded array. Seal once under the current key using the nonce and additional authenticated data above. The public envelope carries no channel ID, opcode, target or explicit nonce. The recipient derives the expected context from local state, verifies the tag before decoding the plaintext, then advances only on success. A byte string containing an unauthenticated record must never reach a PTY, socket, stream dispatcher or log.

**One writer per direction owns encryption and ordering for all streams.** Select a complete queued message first, then assign the next sequence and seal it. A channel open, close or reset never resets the connection sequence. Once a sequence has been used for sealing, send those exact bytes in order or discard the entire connection. Never retry with a newly encrypted record at the same position. Truncation, replay, insertion and reordering cannot be repaired by skipping sequence numbers. An AEAD authentication error ends the entire connection with a generic transport close and cleanup of every child.

**Key update.** An application sender emits encrypted `[6]` as the last record of the old epoch, derives the next directional secret, increments its epoch, derives its new key and IV, resets that direction's sequence to zero and erases old material. The receiver advances only on a valid update in order. The reverse direction proceeds independently. No acknowledgement or overlap window exists. Update before exceeding 2²⁴ records or 16 GiB of sealed plaintext per direction per epoch, reserving space for the update itself. Enforce the limits on receive. Never wrap a 32-bit epoch or 64-bit sequence. Close and perform a fresh handshake if a limit cannot be met. These symmetric updates do not add fresh KEM entropy. Use a fresh connection when fresh hybrid key agreement is required.

**Transport loss.** Only authenticated protocol messages convey exit, EOF or graceful completion. An outer Close or connection loss can force cancellation, but cannot supply an exit code. Detect truncation by the absence of required authenticated terminal records. A proxy can always disrupt availability. Disable key logging, redact plaintext from diagnostics and clear all key material at teardown.

### Encrypted stream messages

Every row below is a plaintext CBOR **array inside an AEAD record**, including connection controls. No raw data follows a CBOR header. Each row consumes exactly one record. With the exception of the two public hello messages, every WebSocket data message consists of exactly one CBOR byte string containing the sealed bytes and tag.

Let `i` be a client-assigned odd integer from 1 through 4,294,967,295. Start at 1, increase by two and never reuse a number on the connection. A denied OPEN consumes its ID. Open a new connection before exhaustion. Client and server know the same ID. The native session registry also assigns an independent nonreused session ID.

| Plaintext array | Sender | Semantics |
|---|---|---|
| `[4, limit]`, `[5]` | Server, then client | ACCEPT and CONFIRM once per handshake. |
| `[6]` | Either | Directional KEY_UPDATE. |
| `[7, challenge]`, `[8, challenge]` | Either, then peer | PING and PONG with the same 16 random bytes. One outstanding challenge per direction. |
| `[9]` | Either | DRAIN. Stop opening streams, complete existing ones and exchange DRAIN before a normal WebSocket close. |
| `[16, i, term, cols, rows]` | Client | OPEN_PTY. Terminal name is 1–64 allowlisted ASCII bytes. Dimensions are integers from 1 to 4096. |
| `[17, i, kind, host, port]` | Client | OPEN_TCP. Kind 0 carries an absolute DNS hostname as an ASCII byte string. Kinds 4 and 6 carry exactly 4 or 16 packed address bytes. Port is an unsigned integer from 1 through 65535. |
| `[18, i]` | Server | OPEN_OK after successful shell exec or successful TCP connection and relay setup. |
| `[19, i, bytes]` | Either | DATA. A nonempty byte string of at most 32,768 bytes. NUL and unpaired UTF-8 bytes have no special meaning. |
| `[20, i, delta]` | Either | CREDIT. Increase the peer's sending credit by the unsigned positive number of consumed bytes. |
| `[21, i, cols, rows]` | Client | RESIZE for an open PTY. Same dimension bounds as OPEN_PTY. |
| `[22, i]` | Either | FIN for TCP only. All prior DATA in that direction must be written first. |
| `[23, i, kind, value]` | Server | EXIT for PTY only. Kind 0 carries exit status 0–255. Kind 1 carries a Linux signal number 1–64. No PTY output follows. |
| `[24, i, reason]` | Either | RESET. Abort a stream or reject an OPEN. Reasons 1–6 mean denied, capacity, setup failure, cancelled, timeout or stream protocol error. |
| `[25, i]` | Either | CLOSED. Acknowledge the peer's RESET, acknowledge EXIT as client, or confirm a fully drained TCP stream after both FINs. |

**Stream state.** OPEN reserves a bounded pending slot. The gateway verifies the current principal, profile, mode, quotas and request shape before DNS or allocation, then checks the numeric destination before each dial. It replies OPEN_OK or RESET. Queue an initial prompt or server banner behind OPEN_OK. The sole permitted client cancellation while pending is RESET. Never deliver buffered data before acceptance.

In the open state, new DATA is legal only in a direction still open for writing. After a PTY EXIT the client flushes output and sends CLOSED. For TCP, each side sends CLOSED after both FINs and completion of local writes. For RESET the recipient cancels immediately and responds CLOSED. Crossed RESETs each require a CLOSED response. While closing, discard already in-flight stream data under existing limits. Retain bounded closing state until the expected acknowledgment or timeout. Cleanup never depends indefinitely on a peer acknowledgment. A denied or cancelled stream leaves siblings intact.

Reject malformed CBOR, unknown opcodes, invalid connection transitions, duplicate IDs and impossible channel references as connection errors. A valid record containing a channel-specific misuse, such as RESIZE on TCP, resets that channel. Rate-limit opens and small control messages. Enforce terminal and proxy timeouts independently. A connection authentication failure takes precedence over all stream handling.

### PTY behavior

Every accepted terminal stream owns one disposable cage, one controlling PTY and one long-lived interactive shell. The client saves termios, enters raw mode, forwards window changes and restores local settings on exit or catchable termination. Apply RESIZE via `TIOCSWINSZ`. PTY input and output are opaque DATA bytes. The slave combines stdout and stderr. Ctrl+C, Ctrl+Z and Ctrl+D pass through the remote line discipline. Ctrl+D is never a transport FIN.

The shell interprets successive commands and maintains its working directory, variables, jobs and terminal state. There is no prompt matching, per-command RPC or command replay. Drain available output before EXIT. Report a transport failure if the authenticated result is missing. Never infer successful execution from a disconnected socket.

### TCP forwarding and OpenSSH

**`wscage proxy [options] <gateway> <destination>`** connects stdin and stdout to the requested TCP endpoint. The client supplies the destination directly on every open. No destination registration, target table or separate forwarding grant is required on the server. The same authenticated profile and egress policy apply to shell traffic and forwarded destinations. The generated `default` profile allows both address families.

```sh
wscage proxy --no-tls 6d725cab-d0e2-4a53-81f7-2985417b6140@127.0.0.1 build.example.org:22
wscage proxy --no-tls 6d725cab-d0e2-4a53-81f7-2985417b6140@127.0.0.1 192.0.2.10:2222
wscage proxy --no-tls 6d725cab-d0e2-4a53-81f7-2985417b6140@127.0.0.1 '[2001:db8::10]:22'
```

All three connect to the gateway at `127.0.0.1:10987`. The final operand independently selects the remote host and port. The destination port is mandatory even for SSH. Use a decimal integer from 1 through 65535. Quoting the IPv6 operand prevents shell globbing. With WSS the same destination syntax applies.

| Client destination | OPEN_TCP kind | Host byte string |
|---|---:|---|
| `build.example.org:22` | 0 | ASCII bytes of `build.example.org`. The server resolves the FQDN. |
| `192.0.2.10:2222` | 4 | Four network-order address bytes, hex `c000020a` |
| `[2001:db8::10]:22` | 6 | Sixteen network-order address bytes, hex `20010db8000000000000000000000010` |

Parse the entire operand locally before connecting. Accept a fully qualified DNS hostname with an optional final root dot. Convert internationalized names to validated ASCII A-labels, lowercase them and omit the final dot in the record. Require at least two nonempty labels, each at most 63 bytes, with a total of at most 253 bytes. Use strict dotted-decimal IPv4 parsing and bracketed IPv6 literals. Keep brackets, the separating colon and the port out of the host byte string. Carry the port as a separate CBOR unsigned integer. Reject bare aliases, malformed numeric addresses, unbracketed IPv6, zone IDs, schemes, userinfo, paths, whitespace and missing or invalid ports. Validate the typed fields again at the gateway.

Send the forwarding destination only in the encrypted OPEN_TCP record. Omit it from the gateway HTTP path, query, headers and subprotocol. The [client proxy scheme](#client-forward-proxies) determines who resolves the gateway name on a proxied connection. Only `wscaged` resolves the forwarded hostname and opens the outbound connection. Relay bytes unchanged without a PTY or terminal handling. Send diagnostics to stderr only.

#### OpenSSH ProxyCommand

**Only `wscaged` resolves the SSH destination.** Set `HostName` to a fully qualified name. It can be private to the selected profile’s egress namespace. OpenSSH substitutes the name into `%h`. The Rust client validates it locally and sends it as a hostname in encrypted OPEN_TCP (kind 0), without an address lookup. After authentication and authorization, the gateway resolves it in that namespace, checks each candidate against the profile’s egress policy and connects to an allowed address. If resolution fails, reject the stream. Never retry destination DNS on the client or the forward proxy. Literal IPs skip destination DNS.

Place these entries before any catch-all `Host *` defaults in `~/.ssh/config`. Keep each `ProxyCommand` on one line. Then run `ssh lab-build`, `scp file lab-build:/tmp/` or `sftp lab-build`. OpenSSH starts the relay itself. The basic example needs no wrapper, local listener, running mux, exported variables or `~/.wscage/config.toml`. The client still needs an authorized wscage key pair and a trusted gateway pin for unattended use.

```sshconfig
Host lab-build lab-via-socks lab-v6
    CanonicalizeHostname no
    VerifyHostKeyDNS no
    ProxyUseFdpass no

Host lab-build
    HostName build.example.org
    Port 22
    ProxyCommand wscage proxy 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443 '%h:%p'

Host lab-via-socks
    HostName build.example.org
    Port 22
    ProxyCommand wscage proxy --identity operator --forward-proxy socks5h://127.0.0.1:1080 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443 '%h:%p'

Host lab-v6
    HostName 2001:db8::10
    Port 2222
    ProxyCommand wscage proxy 6d725cab-d0e2-4a53-81f7-2985417b6140@edge.example.org:8443 '[%h]:%p'
```

- `CanonicalizeHostname no` keeps OpenSSH from rewriting the destination via DNS. `VerifyHostKeyDNS no` disables separate SSHFP queries. Keep normal SSH host key checks against the destination name. Avoid inherited options or external helpers that perform additional lookups. A gateway pin authenticates a different peer from the SSH host key.
- `lab-build` uses normal identity selection and proxy environment handling. `wscage` must be on the SSH process’s PATH. An absolute path such as `/usr/local/bin/wscage` or the packaged `/usr/bin/wscage` works too.
- `lab-via-socks` selects the wscage identity `operator` and uses a SOCKS5 proxy to resolve and connect to `edge.example.org:8443`. The gateway resolves `build.example.org` and connects on port 22. Changing the proxy URL to `socks5://` moves only the lookup of `edge.example.org` to the client. OpenSSH’s `User` and `IdentityFile` select the downstream SSH account and credentials independently.
- OpenSSH expands `%h` and `%p` to the effective destination host and port. Use `'%h:%p'` for DNS or IPv4 and `'[%h]:%p'` for an unbracketed IPv6 `HostName`. Keep the gateway operand fixed. Only interpolate trusted, shell-safe values because the user’s shell executes this command. Write literal percent signs as `%%` in SSH configuration arguments.
- Keep `ProxyUseFdpass no` (the default). Run the relay in the foreground over stdin and stdout for the lifetime of the connection. Never allocate a cage PTY, change terminal settings, read prompts from stdin or write banners, success messages or diagnostics to stdout. Send errors to stderr and exit nonzero on connection or relay failure. Cancel the stream if SSH terminates the helper. OpenSSH verifies the destination host key and owns the SSH session.

A local stdin EOF sends FIN after preceding data. The gateway drains writes, then applies `shutdown(SHUT_WR)` to the target connection. Target EOF produces a reverse FIN and the client flushes and closes stdout. Preserve the other direction. Unexpected loss of the WebSocket aborts the relay. For non-SSH applications that require confidentiality from the gateway or beyond it, use an independently authenticated end-to-end protocol in the forwarded stream.

### Multiplexing and backpressure

The default `max_channels_per_connection = 1` admits one stream for the connection's lifetime. A value above one permits that many pending plus live streams at once, including mixed PTY and TCP streams if authorized. Count each stream against the principal across all its keys and profiles, the selected profile across all its principals, and the deployment cap. Finish cleanup before returning runtime capacity. All OPENs on a WebSocket use its authenticated profile. A stream is never reassigned to a different key or profile. Close affected connections if a key changes principal. The gateway rechecks current grants on every OPEN.

Each direction of each stream starts with 262,144 bytes of DATA credit at OPEN_OK. Debit the byte-string length before scheduling DATA. Restore credit only when bytes reach the local sink or an explicitly budgeted downstream queue that releases corresponding capacity. Never allow an increase past the initial window, a zero delta or integer overflow. Control records consume no DATA credit. Bound their queues separately. Keep receive, per-stream sinks and the single sealing writer independent. Use fair scheduling with priority for bounded interactive and control traffic. A blocked TCP sink must not stop processing other streams or the reverse direction. HTTP/1.1 and HTTP/2 share TCP ordering. Within a single WebSocket all wscage streams share ordered delivery, including on HTTP/3.

A single Rust client handle can open multiple streams. An optional foreground `wscage mux <UUID>@<host>[:port]` exposes that handle to separate invocations using `--mux`. Use a mode 0600 Unix socket in a 0700 runtime directory with same-UID peer checks. Scope the broker to the local gateway configuration, effective scheme, authority, route, forward proxy selection, expected server UUID, pinned key and resolved client identity. Match both the local identity name and its public-key fingerprint on attachment. If the UUID mapping changes or the key rotates, reject an attachment whose identity differs from the live broker. Do not switch identities on an established connection. Never share it with untrusted jobs or export a signing service. An explicitly requested missing broker returns an error. The broker must stop accepting streams when its pin expires or is revoked. Closing a local client cancels only its stream. Neither client mode requires systemd.

Start with 10 seconds for upgrading, 15 seconds for automatic authentication, 15 seconds for launch or dialing and a bounded interactive enrollment interval. Use an encrypted PING after 30 seconds of inactivity and require its encrypted PONG within 15 seconds. Outer WebSocket pongs never reset this deadline. Allow a multiplexed connection to idle with no streams for 30 seconds, then drain it. Enforce separate deadlines for stuck writes, close acknowledgment and stream idleness. After both DRAINs and complete stream closure, use WebSocket Close 1000. Keep all outer failures generic.

### Reproducible record example

This example covers the application record layer only. Use synthetic PRK bytes `00` through `2f` inclusive and synthetic T2 bytes `30` through `5f` inclusive, in ascending hexadecimal order. Never use these as live secrets. Derive client application keys with phase 1 and direction 0. Each rightmost cell is one complete WebSocket binary **payload**, in hex for documentation, without WebSocket framing or masking.

| Epoch | Sequence | Encoded plaintext | Encoded sealed message |
|---:|---:|---|---|
| 0 | 0 | `8105` | `52711a7e144b8c7e1bfdb4fa776021374395d1` |
| 0 | 1 | `85100145787465726d18501818` | `581d2bdbd52525dbaf82c928350df8bffd730b9cf6f0384409a594af835377` |
| 0 | 2 | `85110300516275696c642e6578616d706c652e6f726716` | `5827cd6bf53077a2ba0327be7ec367c4ed57289f5b3eb58613df97c684bc0add050897d1e3917f9781` |
| 0 | 3 | `831301436c730d` | `57e391fe4beb8ba078c989a34bebaf212cef954b8b01c7a8` |
| 0 | 4 | `8313034300ff80` | `579e8979cb5623bfe5844a93dc4ba89128ceca9859ca0fd0` |
| 0 | 5 | `8106` | `5235104eae350e26884b4f619c78b45d743915` |
| 1 | 0 | `8415011884182d` | `573e5378e1babf3f29b52e6dfec908abe499007f0bb1fbec` |


The client confirms the connection, opens PTY 1 and TCP stream 3 to `build.example.org:22`, sends bytes on each, updates its sending key and resizes the PTY. Server replies are omitted. The TCP payload contains `00 ff 80`. The resize is the first record in epoch 1. This example does not exercise KEM, signature or trust verification.

## 3. Creating a terminal cage

### Identity and cgroup allocation

Lease IDs in the namespace in which the manager runs. For the unprivileged v2 profile, reserve **two UIDs and two GIDs per active terminal**. Map internal ID 0 to a unique setup identity and 1000 to a second identity for the shell. The same numeric layout is used independently for UIDs and GIDs. Neither maps to outer root. A relay can use the same allocation format. No persistent passwd entries are created for the leases.

For example, with an administrator-reserved consecutive range beginning at 100000, slot 7 maps internal 0 to 100014 and internal 1000 to 100015. In LXD these are guest IDs and must themselves have valid mappings to the outer host. Check both mapping files, system and service accounts, subordinate ranges assigned elsewhere, and exclusive ownership of the pool. The authoritative reservation comes from the administrator. A vacant NSS lookup alone cannot establish that an ID is free.

Use one exclusively assigned cgroup v2 subtree. Keep its top level and all organizational nodes empty. Use independent leaves for the manager, each HTTP frontend and the authenticator. Reserve a bounded process and memory budget for each role. Enable `cpu`, `memory` and `pids` in each necessary ancestor. After successful native authentication, create an empty per-connection parent under `connections/` with an aggregate budget and a separate `worker/` leaf for the connection worker. Never put tasks on the parent. Bound idle authenticated workers with `max_connections`. Each terminal or proxy gets its own child leaf such as `connections/<transport-id>/term-<session-id>` or `connections/<transport-id>/proxy-<session-id>`. Keep the connection parent until the last child is reclaimed and the transport ends. Reserve capacity for the manager, all frontends and the authenticator under aggregate limits.

| Proposed limit | Terminal | TCP relay |
|---|---:|---:|
| `memory.high` | 768 MiB | 32 MiB |
| `memory.max` | 1 GiB | 64 MiB |
| `memory.swap.max` | 0 | 0 |
| `memory.oom.group` | 1 | 1 |
| `pids.max` | 128 | 8 |
| `cpu.max` | `100000 100000` | `50000 100000` |

The session limits cover guest processes and charged tmpfs memory. Separately bound gateway memory, pending handshakes, descriptors, proxy queues, total sessions, aggregate bandwidth and connection tracking. The gateway's optional TLS, WebSocket, KEX and AEAD work is outside the per-session leaves.

### Launch sequence

1. Reserve a random session ID and a free slot. Journal the lease under a manager-only directory. Create the cgroup and apply limits before spawning. Open the cgroup directory and trusted source paths by descriptor.
2. Clear inherited supplementary groups in the launch path. Use `clone3` with `CLONE_PIDFD`, `CLONE_INTO_CGROUP`, and fresh user, mount, PID, UTS, IPC and network namespaces. The child blocks behind a setup barrier. Create its cgroup namespace after placement so that the session leaf is its visible root. Do not expose a cgroup filesystem.
3. While the child is blocked, the manager writes the UID map, denies further `setgroups` and writes the GID map. Check all results and read back the maps. The trusted init adopts the mapped setup identity before using its namespace capabilities. If any step fails, cancel the whole session.
4. Set recursive private mount propagation. Build the root below, prepare the network policy and establish the private PTY. Keep the launch barrier in force for the untrusted payload until both filesystem and network checks pass.
5. Fork the shell child. Establish a new session, acquire the slave as controlling terminal, set its foreground process group and attach it to descriptors 0, 1 and 2. Ensure slave ownership and permissions permit the mapped shell user to reopen its terminal. Close all other descriptors except the close-on-exec launch error pipe.
6. Apply resource limits, drop the capability bounding set while authorized, switch real, effective and saved groups and users to 1000, clear remaining capabilities, set `no_new_privs`, install the payload seccomp policy and execute the configured interactive shell. Verify the intended postconditions. Start from a small explicit environment and working directory `/work`.
7. The manager forwards the single PTY master to the bound connection worker and closes extra copies. Send encrypted OPEN_OK for a PTY only after successful exec, using the launch error pipe and child status. PID 1 sheds setup authority, remains nondumpable, reaps orphans, handles shutdown and reports the original shell's status. Its status channel is inaccessible to the shell.

Use an architecture-aware syscall policy tested against actual tools. Permit ordinary processes, threads, signals, job control and Internet sockets. Deny further namespace creation or joining, mounts and root changes, raw and packet sockets, kernel module operations, BPF, perf, process tracing and access to host-only socket families. Account for legacy and new syscall variants. For example, classic seccomp cannot inspect the structure behind a `clone3` pointer. If denying that syscall, test the libc fallback for ordinary thread creation. Apply setup and payload filters at different stages.

### Filtered view of the host

Here **host** means the OS in which `wscaged` runs. In an LXD deployment this is the LXD guest. The physical machine's filesystem is never exported into the guest for this purpose.

Build a small layout containing fixed mount points, approved compatibility symlinks and generated configuration. Seal it read-only as the lower layer. A separate private tmpfs holds a unique upper directory and empty work directory on the same filesystem. Mount OverlayFS on the merged root with `nosuid,nodev`. Use the Linux mount API and FD-based layer selection. Set `userxattr` as appropriate for mounting in a user namespace. A private layout generated inside the session avoids the need to remap ownership of a complete operating system image.

| Guest path | Source and rules |
|---|---|
| `/usr/bin`, `/usr/lib`, approved library and data trees | Read-only, nonrecursive mounts from administrator-approved host subtrees. Review each exported tree, including plugins, interpreters, bundled keys and private data. Use a curated export directory if only selected files are safe. |
| `/bin`, `/lib`, `/lib64` where needed | Recreate the trusted host's loader and merged-usr layout within the guest. Check the interpreter and shared-library closure at preflight. |
| `/etc` | Generate passwd, group, NSS, hosts, resolver and terminal configuration. Copy only approved public CA data, locale and time settings. Exclude host credentials, private keys, machine identity and ambient proxy settings. |
| `/home/user`, `/work` | Empty, mode 0700, owned by 1000. Create in the private overlay so files share its quota. Set `HOME=/home/user`. Permit building and running programs in the workspace. |
| `/tmp`, `/var/tmp`, `/run`, `/dev/shm` | Empty bounded tmpfs mounts. Use sticky shared temporary directories and a private user runtime directory. Never bind host sockets. |
| `/dev` | Minimal tmpfs with approved devices such as null, zero, random, urandom and tty. Private devpts with `ptmxmode=0666`, a mapped group and `max=1`. Link `/dev/ptmx` to its own `pts/ptmx`. |
| `/proc` | Fresh procfs for the session PID namespace. Mask sensitive entries and kernel controls. Verify PID visibility and mount restrictions. |
| `/sys`, `/root`, host homes, `/usr/local`, host state and runtime trees | Omit or mask. No host agent, container manager, metadata or D-Bus sockets. |

Use trusted directory descriptors, `openat2` resolution restrictions, nonrecursive `open_tree` clones and read-only mount attributes. Check source type and reject unintended submounts, device nodes, sockets and escaped links. A read-only mount protects integrity but still permits reading and connecting to reachable sockets. Filter for confidentiality. Host tool files may show overflow ownership if their host IDs are unmapped. Avoid rewriting host ownership. For programs that require particular ownership, provide a reviewed, correctly owned copy in the generated layout.

Mount the merged filesystem, attach the approved exports and private mounts, call `pivot_root`, change to the new root and detach the old tree. Close all old-root, namespace, mount and management descriptors. Inspect the resulting mount tree before exec. This arrangement leaves tools read-only while changes to workspaces remain private. Host package upgrades can affect running sessions through the live exports. Drain sessions before incompatible upgrades or use versioned exports.

Start with a 512 MiB upper tmpfs and 65,536 inodes, plus separately bounded temporary mounts. Use `noswap` for session tmpfs mounts where required and verify the effective policy. A single PTY per session also means tools that allocate nested PTYs, such as tmux, cannot allocate another one with this setting.

## 4. Profiles and egress

### Configuration key names

**Reject any individual configuration key containing a character matched by `[.\0/\\]`.** The forbidden characters are period (U+002E), NUL (U+0000), forward slash (U+002F) and backslash (U+005C). Keys must also be nonempty, case-sensitive UTF-8 strings without control characters. Quoted names containing spaces remain valid.

Apply one validator to every decoded key component in every application TOML document, including server and client files, drop-ins, aliases, inline tables, nested tables, tables inside arrays and the export manifest. Validate each document independently before merging, including keys that a later layer would override. Check generated names and CLI operands naming entries by the same rule. Reject invalid input with the file and field location before side effects. Never repair or silently skip an invalid name.

| Example | Result |
|---|---|
| `[profile.default]` | Valid. The period separates two keys. |
| `[profile."ChatGPT dot"]` | Valid. The quoted component contains a space. |
| `[profile."build.prod"]`, `[profile."build\u002Eprod"]` | Invalid. Both decode to a component containing a period. |
| `[principal."a/b"]`, `[principal.'a\b']`, `[principal."a\u0000b"]` | Invalid. Quoting and TOML escapes cannot hide forbidden characters. |
| `key_dir = "/etc/wscaged/keys/operator"` | Valid. The path is a value. |

Validate after TOML parsing and string unescaping. Never test the entire dotted expression or split already-decoded keys on periods. Apply the same name restrictions to references into named maps. Ordinary values such as hostnames, IP addresses, CIDRs, filenames, URLs, interface names and Base64 key material retain their own validation. The rule does not apply to the punctuation in cryptographic key filenames.

### Named configuration maps

The server configuration uses four independent Rust `HashMap<String, T>` fields. The parsed TOML key is the name. The same spelling can occur in different maps. The name `default` has no inheritance behavior. The only path derived from a principal name is its documented default key directory. Keep configuration names out of unit names, shell strings and firewall object names.

| Root field | Rust type | Entry owns |
|---|---|---|
| `ingress` | `HashMap<String, Ingress>` | Listener address, port, device, namespace, family mode and optional outer TLS settings |
| `egress` | `HashMap<String, Egress>` | Outbound source address, device, namespace and family mode for gateway sockets |
| `profile` | `HashMap<String, Profile>` | UUID, exactly one ingress reference, exactly one egress reference, destination policy and session settings |
| `principal` | `HashMap<String, Principal>` | A `profiles` list of allowed profile keys, optional `public_keys` and `key_dir` and an optional aggregate session quota |

Use distinct reference types. `Profile.ingress` contains `endpoint: String`. `Profile.egress` contains `endpoint: String`, `allow`, `deny` and `deny_host`. Both endpoint fields are required. A socket definition cannot contain ACLs. A profile reference cannot set socket or TLS fields. Keep `server`, `runtime` and `network` as singleton settings. The separate export manifest keeps its ordered export list.

Resolve the configuration in this order.

1. Merge all files as described in [Server configuration precedence](#server-configuration-precedence). Apply defaults once. Validate all entries, including unused ones. Require at least one profile. Resolve each endpoint reference only in the corresponding map, then each entry of every principal’s `profiles` list in the `profile` map. Fail on a missing name or duplicate UUID. Never fall back to `default` or iterate the map to choose a match.
2. Compile an immutable generation with an index by UUID, the per-ingress path table and resolved references to endpoint descriptors. Sort keys by UTF-8 bytes for diagnostics and generated output. Map iteration order cannot affect dispatch, grants or precedence.
3. Activate only referenced endpoints. Bind once per distinct active ingress, regardless of profile count. Compare proposed socket bindings within their actual network namespaces, including device scope, wildcard overlap, IPv4-mapped coverage and TCP or UDP transport. Reject conflicts and any required bind failure before serving. Never use `SO_REUSEPORT` to split requests between different ingress keys. Identical addresses in distinct namespaces are valid.
4. Share immutable egress settings. Treat in-flight work as belonging to a particular profile UUID and generation. Create a fresh socket per connection attempt. Scope DNS cache entries to the resolved egress and resolver configuration. Recheck every numeric result under the requesting profile. Never cache an authorization decision on a shared endpoint, pool live TCP streams between profiles or union their allow or deny sets.

### Principal access to multiple profiles

**The client key identifies the principal. The UUID selects one profile for the connection.** A principal can use the same key on several profiles, and a profile can admit several principals. The server checks the pair on each handshake.

| Input | Resolution |
|---|---|
| Receiving ingress and UUID path | Resolve one profile on that ingress. An unknown route returns 404. Bind the resolved UUID into the existing handshake transcript. |
| Verified client key | Look up exactly one principal. Reject enrollment of the same key under a different principal, even if their grants are disjoint. |
| `principal.<name>.profiles` | Permit the connection only if the resolved profile is in this principal’s allowed set. Apply only the selected profile’s settings and egress rules. |

Require `profiles` as a TOML array of exact, case-sensitive profile map keys. An explicit `[]` disables access while preserving enrolled keys. Reject a missing field, duplicate entries, unknown names and non-string elements. No wildcard expansion, implicit `default` grant or order-based selection. Parse as `Vec<String>`, reject duplicates and compile to a `HashSet<Uuid>` using the same generation’s profile map. Every enrolled key of the principal has the same grants. Use separate principals with distinct keys when permissions must differ.

Keep one immutable principal, key and profile UUID per authenticated WebSocket. A different profile requires another handshake. PTY, TCP and mux OPENs cannot select or switch profiles. Do not merge permissions between connections. The existing transcript already authenticates the UUID, so the wire format needs no extra selector. Public status and metrics remain available independently of client grants.

### Generated default profile

These tables show the default endpoints and profile with the loopback address written explicitly. The [generated base file](#first-installation-and-key-exchange) leaves `bind_address` unset on ingress for automatic address selection. The UUIDs throughout this document are examples. Generate fresh values for deployment.

```toml
[ingress.default]
bind_address = "127.0.0.1"
port = 10987

[egress.default]
bind_address = "::"

[profile.default]
uuid = "6d725cab-d0e2-4a53-81f7-2985417b6140"
ingress = { endpoint = "default" }
egress = { endpoint = "default", allow = ["0.0.0.0/0", "::/0"] }
```

Setup writes both allow entries and no denials. They cover **internal, host, metadata and globally routed management addresses** wherever routes and external controls permit. This applies to PTY traffic and direct TCP forwarding. A hand-written profile with an omitted or empty `allow` grants no external access. Defining an endpoint never grants a destination or installs a route.

### Sharing ingress and egress

For example, add the following as `/etc/wscaged.toml.d/30-profiles.toml` over the generated base. Use this example independently of `20-endpoints.toml`. Applying both unchanged would bind two ingress keys to the same address, device and port in `edge`. The existing loopback ingress and default egress remain active. The additional ingress uses the existing `edge` namespace and the additional egress uses `transit`. Both new profiles share them. Supply the namespaces and interfaces before activation. The daemon provisions both principal directories automatically. The new listener uses cleartext HTTP/1.1. Use `--no-tls` for direct access or place a TLS terminator upstream.

```toml
[ingress.public]
netns = "edge"
bind_interface = "en-front"
port = 10987

[egress.wan]
netns = "transit"
bind_interface = "en-wan"
bind_address = "::"

[profile.ops]
uuid = "1305738d-2ad1-4e22-b8b4-69bbacd7ff48"
ingress = { endpoint = "public" }
egress = { endpoint = "wan", allow = ["0.0.0.0/0", "::/0"] }

[profile.automation]
uuid = "9ceb59b4-15e3-4f2d-99d0-4091f1b87060"
ingress = { endpoint = "public" }
egress = { endpoint = "wan", allow = ["0.0.0.0/0", "::/0"], deny = ["10.0.0.0/8"] }

[principal.operator]
profiles = ["ops", "automation"]

[principal.agent]
profiles = ["automation"]
```

| Profile | Ingress | Egress | Destination `10.1.2.3` | Allowed address ranges |
|---|---|---|---|---|
| `default` | `default` | `default` | Allowed | All IPv4 and IPv6 |
| `ops` | `public` | `wan` | Allowed | All IPv4 and IPv6 |
| `automation` | `public` | `wan` | Denied | All IPv6 and IPv4 outside `10.0.0.0/8` |

The result has two TCP listeners, three UUIDs and nine HTTP paths across the two listeners. The denial is illustrative and applies only to `automation`. Use `wscaged server-uuid ops` and `wscaged server-uuid automation` to obtain the two UUIDs at the same authority. Enroll the operator’s public key once with `wscaged authorize-client operator`. Enroll the agent’s distinct key with `wscaged authorize-client agent`. Both principals omit `key_dir`, so their directories are `/etc/wscaged/keys/operator` and `/etc/wscaged/keys/agent`. For inline-only management set `key_dir = false` and supply `public_keys`.

| Client key | `ops` UUID | `automation` UUID | `default` UUID |
|---|---|---|---|
| Operator | Granted | Granted | Denied |
| Agent | Denied | Granted | Denied |

With a TLS proxy at `edge.example.org` serving both routes, the operator may explicitly select `operator` for both connections. The second command overrides the [automatic selection](#client-identity-by-profile-uuid) of `agent` for this invocation. Provision a gateway pin for each UUID. The first command selects `ops` and the second selects `automation`.

```sh
wscage terminal --identity operator 1305738d-2ad1-4e22-b8b4-69bbacd7ff48@edge.example.org
wscage terminal --identity operator 9ceb59b4-15e3-4f2d-99d0-4091f1b87060@edge.example.org
```

The operator can keep both sessions active. The `automation` connection still denies requests to `10.1.2.3` even while the `ops` connection permits them. The agent’s key has no access to `ops`. Give an untrusted job only the key whose complete set of grants it may use.

For `ops` and `automation` to share only the ingress, set `profile.automation.egress.endpoint` to `"default"` in a later file. To share only the egress instead, leave `wan` selected and set `profile.automation.ingress.endpoint` to `"default"`. Neither change alters that profile’s denial or the other profiles’ settings. Apply binding changes with a restart as specified in section 7.

### Minimal dual-stack profile

```toml
[profile."ChatGPT dot"]
uuid = "9acd4590-dacf-447b-82ce-a0d12ac926d1"
ingress = { endpoint = "default" }
egress = { endpoint = "default", allow = ["0.0.0.0/0", "::/0"] }
```

This optional profile uses the two endpoints from the generated base. It grants an unprivileged terminal and unrestricted destination access to principals assigned to it, such as `dot-workstation` in section 2.

### A more selective profile

```toml
[profile."Build operator"]
uuid = "a80a7fdb-bc66-4078-955e-b514d6edc917"
ingress = { endpoint = "default" }
terminal = true
max_sessions = 12
max_channels_per_connection = 4

[profile."Build operator".egress]
endpoint = "default"
allow = ["0.0.0.0/0", "::/0"]
deny_host = true
deny = [
  "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
  "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "fe80::/10",
  "192.0.2.0/24", "2001:db8:1234::/48"
]
```

The last two prefixes are documentation examples. Substitute the actual management and service prefixes. These denials apply to terminal egress and TCP forwarding alike. A proxy-only profile sets `terminal = false` and uses the same egress rules. To enable multiple terminals for ChatGPT dot, add `max_channels_per_connection = 4` inside `[profile."ChatGPT dot"]`. The example dot-workstation principal still has a separate two-session limit.

| Key | Contract |
|---|---|
| `profile.<name>.uuid` | Required canonical UUIDv4, unique among all profiles. |
| `profile.<name>.ingress.endpoint` | Required exact key in `ingress`. Determines which listener serves this profile’s paths. |
| `profile.<name>.egress.endpoint` | Required exact key in `egress`. Selects the source settings for the gateway’s TCP and DNS sockets. |
| `profile.<name>.terminal` | Defaults to true for a valid assigned profile. The selected unprivileged terminal runtime is fixed by the operator. |
| `profile.<name>.max_sessions` | Optional positive bound across both modes for this profile, in addition to per-principal and global caps. |
| `profile.<name>.max_channels_per_connection` | Positive integer. Defaults to 1. A value above 1 permits multiplexing within the profile and principal quotas. |
| `profile.<name>.egress.allow` | Array of IP prefixes. An absent `allow` or an empty array grants no external terminal egress or forwarded TCP access. Each family must be explicitly enabled. |
| `profile.<name>.egress.deny` | Optional array of IP prefixes. Defaults to `[]`. Any matching denial wins, independent of order and prefix length. |
| `profile.<name>.egress.deny_host` | Defaults to false. When true, reject destinations local to the daemon’s original namespace and, for forwarding, the selected egress namespace. In LXD this covers the guest. Protect the physical host with explicit prefixes or upstream policy. |

Validate CIDR lengths and network addresses strictly. Reject host bits, invalid family forms, duplicate names within one file, unknown keys and implicit type conversions. Resolve references after merging all files. Require explicit prefixes for individual addresses. Normalize IPv4-mapped destinations to the actual IPv4 flow. Treat IPv4 and IPv6 as separate address families. Deny takes precedence even over a narrower allow. To carve an exception out of a denial, replace that denial with a disjoint set of prefixes.

Destination rules govern both traffic leaving the terminal namespace and proxy connections from the gateway. Private terminal loopback stays local. Permit only necessary link maintenance traffic independently. Returning traffic must belong to an allowed flow or be essential related control traffic. The default service publishes no cage ports. Drop new inbound connections on the forwarding path unless a future profile explicitly supports them. The rules do not prevent a reachable third-party proxy from forwarding traffic elsewhere.

### Network implementation

The named egress controls gateway-created sockets. PTY packets use the site’s routed veth path and the same profile destination ACL. A named egress does not move a shell into that namespace or bind sockets created by commands. Give every terminal a private network namespace and a routed veth pair with per-session addresses. Keep the interface down until routes, anti-spoofing and policy are installed. Use route netlink for links and routes and the kernel nftables netlink API for policy batches. Keep daemon-owned objects separate from the site's rules. No external `ip` or `nft` command is required.

Enforce policy outside the cage on traffic to the host and on forwarded traffic. Bind rules to the session interface and source addresses. Check destinations after translation as well as before it where local translation exists. A deny must still apply to established flows after a policy change. Retain IPv6 neighbor discovery on the link and ICMP errors needed for path MTU discovery. Avoid bridging arbitrary sessions onto a management LAN. Use a dedicated egress routing domain when provided. Respect existing site firewall decisions.

Supply reachable DNS servers in the generated resolver configuration, subject to the same IP rules. Without configured resolvers, use those of the host that a cage can reach, read when the terminal starts. The host's loopback stub is not reachable from the private network. Destination filtering applies to packets regardless of how an address was obtained. NAT64 or another external translator requires corresponding policy on its translated side or explicit denial of the translator prefix. If the site configures no pool, use 10.213.0.0/19 and translate it with a daemon-owned nftables table. Otherwise provision a routed IPv6 prefix and a routable or translated IPv4 pool. Check both families independently before advertising dual-stack support.

Validate a reload in full. Stage replacement rules atomically. Apply tightened policy to live sessions, closing affected sessions if a safe update cannot be made. Never silently leave a broader active policy after a reported successful reload. On failure retain the last valid generation and report the error. Never attach a session to an unfiltered host network on setup failure.

### TCP destinations and egress

A client may select a different destination on each TCP stream without editing or reloading the server. Use the existing profile's `egress` rules for all destination addresses. The referenced `[egress.<name>]` settings select how the gateway sources outbound sockets. They cannot override an egress denial. There is no additional server-side list of names, addresses or ports. With the default allow-all profile, any principal granted that profile can request any reachable TCP endpoint, including internal services reachable from the connector's network. Include this consequence in the setup summary.

1. After mutual authentication, validate the request and enforce connection, stream and dial quotas. Verify the profile and policy generation from the worker's dedicated manager channel. Do not perform destination DNS for an unauthenticated or malformed request.
2. Pass IP literals directly to address validation. For an FQDN use a bounded, unprivileged resolver on the gateway. Query A and AAAA as an absolute name without local search suffixes. Resolve within the referenced egress namespace using the selected outbound interface and source-address policy. The peer cannot specify a DNS server, routing domain or resolver options. The privileged manager never parses DNS packets or executes a resolver command.
3. Limit resolution, candidate count and connection attempts under the existing open deadline. Normalize IPv4-mapped addresses. Check every numeric candidate against the current egress policy, including host restrictions and deny precedence. Discard denied candidates. An empty answer is a setup failure. If all candidates are forbidden, return a denied RESET. Never dial a forbidden address or pass the hostname for a second lookup.
4. For each permitted attempt the manager prepares a short-lived connector with externally enforced access to that numeric address and the requested port. Prepare the source socket using the profile’s resolved egress. Enforce the destination restriction in that routing domain, accounting for mapped IPv4 traffic as IPv4. The worker cannot supply a raw socket structure, routing table, interface or firewall rule. Revalidate after local translation where applicable. Cancel pending work on a stream reset, disconnection or revocation. On policy changes recheck pending and connected peers and close those no longer allowed.
5. After dropping privileges the connector dials the selected numeric socket address. Check the connected peer and socket type, hand off exactly one successful socket to the isolated relay, close any losing sockets and release unused restrictions. Send OPEN_OK only after the relay is ready. Keep the relay's data channel private to the connection worker. Deny new connects in the relay. Retain the active socket's routing and filtering resources until teardown.

The agent should exercise this with a controlled resolver and echo servers. A later DNS change affects a subsequent OPEN, never the peer of an established socket. Destination names are visible to the gateway resolver and the chosen destination IP is visible on the outbound network. Forwarded protocols such as SSH provide their own protection beyond the gateway.

## 5. Lifetime, cleanup and crash recovery

One channel is one native wscage stream. The manager tracks each channel's reservation through **reserved → starting → running → draining → reclaimed**. Failure in any phase enters the same idempotent cleanup path. A failed reclamation enters **quarantined** and remains visible. Hold the admission slot until the resources have been reclaimed or explicitly quarantined against capacity.

1. Stop accepting input. On normal shell exit, drain already produced PTY output for a bounded interval and report the shell status with encrypted EXIT. If draining fails, report an interrupted stream with RESET. A disconnected gateway needs no final data. Keep a shared WebSocket open for surviving channels. Close the PTY master and all proxy descriptor copies. Disable external connectivity before releasing addresses.
2. Request graceful termination through the init channel. Signal by pidfd where necessary. After a short grace period, write 1 to `cgroup.kill` on the specific domain leaf. Killing only the foreground job would leave detached descendants.
3. Observe `cgroup.events` until `populated 0`, reap the tracked child and close namespace, mount and control references. Remove the veth, routes, per-session policy and stale flow state before address reuse. Remove the empty cgroup. Release identities and quota last. A blocked kernel task or failed cleanup keeps its slot quarantined for inspection.
4. The manager treats lifetime EOF as cancellation. A failed connection worker reclaims all streams of just that connection. A failed frontend ends the transports it carries. Authenticator failure stops new handshakes, invalidates pending grants and discards incomplete transfers. Established workers can drain under the manager's live policy. Never restore traffic state from a crashed worker. All children watch manager lifetime endpoints and exit on manager loss. A watchdog enforces hard runtime bounds independently of terminal traffic.
5. On restart acquire an exclusive manager lock and reconcile the journal with the owned cgroup subtree, links and policy before admitting work. Terminate sessions from the prior manager instance. Never delete an unrelated resource based on a reused PID or interface name. Keep ambiguous leases unavailable and expose the reason to operators.

The journal contains session ID, slot, boot ID, resource identifiers and lifecycle phase. Persist a reservation before creating its resources. Use atomic replacement and a protected runtime directory. Keep private keys, traffic secrets, raw URLs, terminal bytes and TCP payloads out of this journal.

## 6. Operator visibility and optional logind reporting

### The native session table

The manager owns the authoritative table. Provide `wscaged sessions`, `wscaged inspect <id>` and `wscaged terminate <id>` through a separate local control socket with filesystem permissions and verified peer credentials. A read-only operator group can list and inspect sessions. Termination requires a separately authorized role. Include a stable JSON mode for automation. No network administration endpoint is needed.

| Field | Meaning |
|---|---|
| IDs, kind, state | Connection ID, random session ID, channel number for diagnostics, terminal or proxy, and lifecycle phase |
| Principal, source | Operator or agent label, key fingerprint, profile name and UUID, resolved ingress and egress keys, configuration generation and observed peer address |
| Start, elapsed, idle | Wall-clock start and monotonic durations. Terminal idle measures time since client input. Proxy idle measures time since payload in either direction. |
| Resources | Cgroup-relative path, host UID/GID lease, memory, CPU time, task count and cumulative byte counters |
| Endpoint | Terminal profile and a session-qualified PTY such as `8f2a…/pts/0`, or the requested TCP destination and connected numeric peer |
| Accounting | Disabled, pending, active or degraded, with an optional logind session ID |

A connection may own several sessions. List one row per channel. A principal can have several connections. Neither a recycled UID nor a terminal number identifies one uniquely. Select sessions for termination by full session ID. Never accept a caller-supplied host PID or cgroup path. Show only sanitized, bounded strings in a terminal listing. Avoid command lines and transcripts. Emit structured start, stop, rejection, quota, revocation and cleanup events. Keep source addresses and operator identities within the configured log retention and access policy.

### Optional host login accounting

**Default off.** This is a separate host integration for interactive terminals only. Neither native supervision nor TCP forwarding depends on PAM, libsystemd or D-Bus. A failure to register leaves the session usable and sets the accounting state to degraded.

1. Start an isolated host accounting helper per terminal after the shell is ready. The helper has no children in the cage and no PTY, private key or command stream. Give it a bounded lifetime tied to a per-session control channel.
2. Use a dedicated PAM service with `pam_systemd` and, on supported releases, the explicit `user-light` session class. Use a provisioned, locked, host-resolvable reporting identity, optionally mapped per principal. Never reuse the dynamic payload UID for this identity. When enabled, report only the observed network peer. A proxy address must never be labeled as the authenticated user’s original address.
3. Leave the host TTY unset. A private `pts/0` does not name the host's `/dev/pts/0`. Keep the helper outside the payload cgroup. Only the helper may enter the logind session scope. Verify payload cgroup membership independently before and after registration.
4. Keep the PAM transaction open for the session. On teardown close it and reap the helper. A helper crash, logind restart or external termination of the reporting scope affects visibility only. Terminate real sessions through the native control socket.

The helper represents the session on the host. If a row appears, `USER` identifies the reporting account and `WHAT` may show the helper. TTY and idle may be empty. The integration must never invent a host terminal or advertise the foreground command as verified. No synthetic utmp writes, direct login1 session creation, or edits to logind's runtime files.

**Why this is best-effort.** Ubuntu 26.04's procps source package `2:4.0.4-9ubuntu1` enables systemd support. In the patched `src/w.c`, the default path enumerates logind sessions and filters classes by the prefix `user`. For terminal information it also uses host device lookups, the process table and the session leader. Independent devpts instances can reuse the same terminal number. The PAM module creates a session scope and can create host runtime state. A reporting helper therefore needs a dedicated host identity and explicit deployment tests. Source review establishes the lookup behavior. The deployed PAM stack still needs live validation.

## 7. Deployment contract

Target Ubuntu 26.04. Select the OverlayFS layers by fixed paths inside a private tmpfs, which also works on kernels before 6.13, where descriptors cannot name layers. Check the actual kernel and security policy at launch, even on systems carrying newer release labels. The daemon requires no Bubblewrap, systemd, container runtime, runtime shell scripts or external mount utilities. LXD is an optional hosting environment. The shell and user programs come from the filtered guest or host toolset.

### Systemd installer

**`sudo wscaged install-systemd` installs the binaries and system units, runs setup, enables both units persistently and starts the service immediately.** The unattended form is `sudo wscaged install-systemd -n`. The long spelling is `--non-interactive`.

The `wscage` Cargo package installs both programs. It builds `wscaged` only with the feature `server`, and its default features include `install-systemd`, which has no effect without `server`. Compile the installer, clap subcommand and embedded unit templates only with this feature. A server built with `cargo build --release --no-default-features --features server` omits the command, including its help and completion entries. The explicit opt-in is `--features server,install-systemd`. Both builds retain standalone `setup`, `check` and `serve`. The feature has no effect on the client or optional login reporting. Normal operation requires no libsystemd linkage or calls to systemctl.

| Installed file | Mode | Purpose |
|---|---|---|
| `/usr/local/sbin/wscaged` | 0755 | Server, supervisor and local administration |
| `/usr/local/bin/wscage` | 0755 | Matching static musl client for this machine |
| `/usr/local/lib/systemd/system/wscaged-check.service` | 0644 | One-shot preflight before startup |
| `/usr/local/lib/systemd/system/wscaged.service` | 0644 | Foreground service with a delegated cgroup subtree |

The release bundle must contain both executables for the same release and host architecture. Package the unit templates in the server. Resolve the companion client from the verified release bundle, never from the caller's PATH or current directory. When invoked from an already installed matching pair, use the known installed paths. Verify all inputs before publishing any file. Keep binaries and unit files root-owned with no setuid bit or file capabilities. Host configuration, keys and runtime state stay at their normal locations.

#### Installation sequence

1. Require root, a live system manager and a trusted systemctl executable. Preflight the bundle and destination paths. Check for masks, a conflicting unit in a higher-priority directory, unsafe links or an unrelated destination file. Do not override an administrator mask or silently replace an unrelated program.
2. Stage all four files on their destination filesystems. Invoke the same setup routine as `wscaged setup` automatically, once per installation attempt. Use the wizard by default. Forward `-n` unchanged. Validate the resulting base plus all configuration drop-ins and provision all enabled principal key directories through setup. Reuse the installation lock without recursively acquiring it. Preserve the existing UUID, keys and operator files. On cancellation discard staged files and leave unit enablement unchanged.
3. Publish the staged files by atomic rename, preserving prior managed files for recovery from incomplete publication. Release setup and startup locks before contacting PID 1. Run the following commands in order through a fixed executable and argument list, without a shell.

```sh
systemctl daemon-reload
systemctl enable --now wscaged.service
```

4. Check both command results. Verify `systemctl is-enabled` reports `enabled` for each unit separately, verify the loaded fragment paths, and require `systemctl is-active wscaged.service` to succeed. The check unit can be inactive after a successful one-shot run. The installer exits successfully only after a live daemon has signaled readiness. Use the standard server configuration paths for this subcommand so setup and the installed units always read the same files.
5. On failure report the failed stage, systemctl diagnostics, actual enablement and active states, and how to inspect both journals. Return nonzero. Preserve completed setup and any successful enablement. Missing credentials in explicitly enabled TLS mode, unprovisioned networking or unavailable delegation can prevent startup even with `-n`. The installer must still request immediate activation after successful setup and publication. Never defer a failed start to reboot or weaken startup checks. Once corrected, repeat the command or start the already enabled daemon.

An identical rerun with an active, healthy managed service is a no-op for files and credentials. Validate the completed installation read-only, reassert enablement and check readiness. Do not rerun the wizard or restart the daemon. If files need replacement while the service is active, require an explicit maintenance stop so an upgrade cannot terminate sessions unexpectedly. Standalone setup retains its own exclusive lock rule.

#### Unit templates

Install `wscaged.service` as follows.

```ini
[Unit]
Description=wscaged terminal and TCP gateway
After=wscaged-check.service

[Service]
Type=notify
NotifyAccess=main
Environment=WSCAGED_CGROUP_ROOT=self
ExecStart=/usr/local/sbin/wscaged serve
ExecReload=/usr/local/sbin/wscaged reload
Delegate=yes
UMask=0077
KillMode=mixed
TimeoutStartSec=120s
TimeoutStopSec=60s
Restart=on-failure
RestartSec=5s

[Install]
WantedBy=multi-user.target
Also=wscaged-check.service
```

Install `wscaged-check.service` alongside it.

```ini
[Unit]
Description=Check wscaged configuration and runtime prerequisites
Wants=network-online.target
After=network-online.target
Before=wscaged.service

[Service]
Type=oneshot
Environment=WSCAGED_CGROUP_ROOT=self
ExecStart=/usr/local/sbin/wscaged check
Delegate=yes
UMask=0077
TimeoutStartSec=120s

[Install]
RequiredBy=wscaged.service
```

The main unit's `Also=` installs the check unit's enablement link. Its `RequiredBy=` and ordering make completion of the check a prerequisite for starting the daemon. Neither unit runs setup at boot. Both start as root so the supervisor can establish isolation. Only the privileged manager handles setup authority. The network-facing processes always drop privileges before serving traffic.

For these units, `WSCAGED_CGROUP_ROOT=self` means the initial service cgroup of the main process. Resolve it before moving into the manager leaf. Each unit uses its own delegation. The absolute `runtime.cgroup_root` is for the independently assigned subtree in standalone mode. Check real controller availability in the serving unit as well as the preflight unit. The check service releases its resources before exiting. A fatal prerequisite failure exits nonzero. A failure confined to one profile may permit degraded service when another healthy mode remains.

Under the standalone installer’s main unit, the supervisor sends `READY=1` through the systemd notification socket only after binding all active listeners, verifying policy, receiving readiness reports from every active HTTP frontend and the authenticator, and confirming at least one usable runtime. Keep the notification socket and environment out of payloads. With no notification socket, foreground serving proceeds independently. On SIGTERM the manager drains and reclaims sessions within the stop timeout. Keep the lifecycle journal available for crash reconciliation.

### Server configuration precedence

**Drop-ins take precedence over the base file.** Every server command that reads configuration must use the same loader. This includes setup validation, installation, checks, administration, startup and reload.

| Order | Source | Rule |
|---|---|---|
| 1 | `/etc/wscaged.toml` | Parse the base configuration first. |
| 2 | `/etc/wscaged.toml.d/*.toml` | Parse each matching file independently, in ascending bytewise order of its basename. Each file overrides the accumulated result. |
| 3 | Effective configuration | Apply schema defaults for absent values, validate references and policy, then publish one generation. |

Parse each TOML document into a table tree and validate every decoded [configuration key](#configuration-key-names) before merging. Retain source locations and validate field names and types in each fragment. Deserialize the merged tree into the typed maps, then check required fields and references. A drop-in can supply only the fields it changes. A profile can refer to an endpoint defined by a later file. An inline table is closed within its own TOML document. A separately parsed drop-in may extend it using a nested table header or another inline table.

**Migrating earlier design drafts.** Move listener and TLS settings under `[ingress.default]` and gateway source settings under `[egress.default]`. Use the former `name` as the table key for profiles and principals after validating it. Rename invalid entries and update references explicitly. Review old key directories before moving grants to the new paths. Do not scan two directory trees automatically. For previously inline-only entries specify `key_dir = false`. Preserve the previously published UUID on the original profile and explicitly assign distinct UUIDs to additional profiles. Add both endpoint references to each profile. Convert each principal’s former scalar `profile` field to a single-element `profiles` array, preserving the grant exactly. Reject the old scalar and mixed forms. Existing principal public key files named by a bare fingerprint must be renamed to `<fingerprint>.wscage.pub` before activation. Preserve their contents and check the resulting effective grants. No key re-enrollment is required. Reject legacy singleton endpoint tables, server listener or TLS fields, arrays of profiles or principals and redundant `name` fields. Emit a field-specific migration diagnostic. Never mix the two schemas silently.

A missing or empty drop-in directory contributes no overrides. Read only direct non-hidden regular files ending in `.toml`. Never recurse. Reject unsafe ownership, symlinks, unreadable matching files, TOML errors and unknown keys. Report the file, field and location of an error without including secret values. Use zero-padded filename prefixes such as `10-site.toml` and `90-local.toml`. Ordering is independent of locale, file creation time and modification time.

| Value | Merge rule |
|---|---|
| Tables and nested tables | Merge recursively except for the atomic host key selector below. Preserve fields omitted by a later file. |
| Scalars | The later value wins, including explicit `false` and zero where valid. Reject incompatible types. The path and `false` forms of `key_dir` are alternatives of a single setting and can replace each other. |
| `server.host_key` | Replace the whole selector with the later file’s value. A switch from `file` to `base64` never inherits the earlier field. Reject two selectors in one value. |
| Lists such as `public_keys`, `next_host_public_keys`, `profiles`, `allow`, `deny` and `dns` | Replace the entire earlier list. An explicit empty list clears it. Never append grants implicitly. |
| `ingress`, `egress`, `profile` and `principal` | Match by exact key within each map. Add new keys and recursively merge matching entries, including both endpoint references within a profile. An empty table adds no overrides. To remove an entry, remove its definitions from the contributing files. |

For example, put the following in `/etc/wscaged.toml.d/90-local.toml` over the generated base.

```toml
[server]
max_sessions = 12

[profile.default.egress]
allow = ["192.0.2.0/24"]
deny_host = true
```

The effective global session cap becomes 12. The existing `default` profile now allows only the example IPv4 prefix and excludes local host destinations. Both base `/0` entries disappear. IPv6 has no remaining grant. The UUID, both endpoint references, listener, principal and other omitted settings survive unchanged. This example is illustrative and is never installed automatically.

With the [shared endpoint example](#sharing-ingress-and-egress) installed, the following separate drop-in at `/etc/wscaged.toml.d/95-operator.toml` withdraws only the operator's `ops` grant. It preserves both key sources and access to `automation`. The agent’s grants are unchanged.

```toml
[principal.operator]
profiles = ["automation"]
```

Set `profiles = []` to suspend the principal across all profiles. Removing the drop-in restores the lower-precedence list on the next successful reload.

Setup creates the base file when absent and ensures a protected drop-in directory exists. Keep operator-written files intact. Never flatten merged settings into the base, even on reinstallation. A provisioning system can place site settings in a drop-in before running `install-systemd -n`. Include existing overrides in the wizard summary and identify settings where a drop-in takes precedence over an answer. Report each profile’s effective ingress, egress and destination policy after merging.

Rebuild from the base on every reload so removed files cease to contribute. Reject a broken candidate as a whole and keep the running generation. Apply the live policy tightening and restart rules below. For an explicit server `--config PATH`, read `PATH` and then `PATH.d/*.toml` using the same precedence. Installed units use the standard paths. The client configuration and standalone export manifest have their own loaders.

### Root setup

Run **`sudo wscaged setup`** for the interactive configuration wizard. Run **`sudo wscaged setup -n`** or **`sudo wscaged setup --non-interactive`** to create a default installation without prompts. These forms share one set of defaults, validation rules and commit logic. In an unprivileged LXD instance run setup as guest root. The host administrator still supplies outer mappings and delegation. Setup needs neither systemd nor a running daemon.

| Invocation on a fresh installation | Behavior |
|---|---|
| `sudo wscaged setup` | Prompt for configuration, showing the default for each setting. Enter accepts the displayed value. Validate each answer, show a summary and confirm before writing. |
| `sudo wscaged setup -n` | Use all defaults. Never prompt, read stdin or open a controlling terminal, even when a terminal is available. |
| `sudo wscaged setup --non-interactive` | Exact long spelling of `-n`, with identical behavior and exit status. |

Define `-n` and `--non-interactive` as aliases of one boolean on the clap `setup` subcommand. The wizard uses the controlling terminal for input and prompts. Without a terminal, a fresh interactive installation fails with a diagnostic pointing to `setup -n`. Never silently select unattended mode. Cancel, EOF or interruption before confirmation leaves the installation unchanged. The wizard asks for configuration only. It generates the initial profile UUID and signing keys itself.

### Setup defaults

The interactive defaults and both unattended forms produce the same configuration on fresh installations. Each installation independently generates a fresh initial profile UUIDv4 and fresh ML-DSA-44 and Ed25519 key pairs for its composite gateway signing identity. Do not embed random values in the defaults or copy keys between installations.

| Wizard group | Values used by default |
|---|---|
| Listener | Create `ingress.default` in the original namespace with no interface and automatic address selection. The effective default is `127.0.0.1:10987` and HTTP/1.1 only. Ask for namespace and device before displaying the address default. Selecting a device changes the automatic address to dual-stack `::`. Direct TLS is off. |
| Outbound sockets | Create `egress.default`. Offer an independent namespace, interface and local source address. Default to the daemon’s original network namespace, no interface and `::` with IPv4-mapped IPv6 for IPv4 connections. |
| Runtime | Use the gateway account, shell, export manifest, cgroup root and limits from the server example. The ID ranges start at 100000 or after the last range in `/etc/subuid` and `/etc/subgid`, whichever is higher. Keep login reporting off. |
| Network | Offer the site's routed pools and resolvers as optional inputs. Leave site-specific addresses unset if none were supplied, which selects the private pool with NAT and the resolvers of the host. Never install documentation prefixes as real routes. |
| Profile | Generate exactly one profile named `default`, referencing both `default` endpoints, with an unprivileged terminal, direct TCP forwarding and one stream per connection. |
| Terminal and TCP egress | Allow all IPv4 and IPv6 destinations. Write both `0.0.0.0/0` and `::/0`, with no denies or host exclusion. |
| Host identity | Generate the native signing key at `/var/lib/wscaged/host.wscage.priv`. Write an explicit file selector in `server.host_key` and an empty `next_host_public_keys` list. |
| Client enrollment | Create `principal.default` with `profiles = ["default"]`, `public_keys = []` and `key_dir = "/etc/wscaged/keys/default"`. Create the directory automatically, along with the resolved directories of all other enabled principals. Authorize no client keys. Enroll the first client through TOML or `wscaged authorize-client default`. |

When unrestricted egress is effective, show its effect in the wizard summary and in the unattended completion report. It includes reachable host, private, metadata and management destinations. Apply these destination rules to forwarded TCP as well. Keep inbound and source-validation policy independent. If the operator customizes the initial profile name, use that exact key as the sole entry in the initial principal’s `profiles` list. Setup omits the optional example identities and profiles.

### Installation and reruns

1. Require effective UID 0 before prompting or writing. Acquire an exclusive installation lock shared with the startup path. Fail if a running daemon owns the installation. Use trusted directory descriptors, reject symlinks and unsafe ownership, and use a restrictive umask.
2. Check for an existing installation. On a rerun in either mode, verify all configured profile UUIDs, signing keys, ownership and permissions. Provision missing enabled principal directories after successful validation. Report an already configured installation and return success without changing the identity, pins, access rules, certificates or user-edited configuration. The unattended flag never resets an installation. A partial, inconsistent or damaged existing identity requires explicit recovery from the operator's backup. Treat a missing identity in a previously initialized installation as damage. Record initialization in a persistent installation marker separate from the identity, and preserve any valid committed identity if interrupted before marking completion. Never silently create a replacement or offer a force flag. Clean up only recognized incomplete staging files from this setup process.
3. On a fresh installation collect and validate the settings for the selected mode. After confirmation in interactive mode, or immediately in unattended mode, create the protected configuration and state directories. Provision or validate the separate non-login role accounts and groups in section 1, distinct from the session pools. The `gateway_user` setting names the HTTP frontend role only. When creating `/etc/wscaged.toml`, generate the initial random UUIDv4 and write it into the initial profile before validating the staged base. Retain existing configuration and create the export manifest template where absent. Create `/etc/wscaged.toml.d/` if necessary. Merge the staged base and all drop-ins to determine the effective key sources before generating any host secret. Create the initial principal `default` and provision [all principal directories](#principal-key-directory-defaults) from the merged configuration, including `/etc/wscaged/keys/default` with the generated settings. Initialize the protected revocation file once. Never truncate it on a rerun. Use atomic writes and preserve existing operator files.
4. On an ordinary fresh installation generate both native signing components with the designated provider and OS randomness. Stage the 64-byte host key in a mode 0600 temporary file beside `/var/lib/wscaged/host.wscage.priv`. Derive its public key and test a signed round trip. Sync the file, publish atomically without replacement and sync the parent. If an administrator explicitly supplies a host key through a configuration override, validate and use that material in place. Never copy it to the default path, silently replace a missing configured file or log secrets. Complete validation of the entire candidate before marking setup successful.
5. Report whether the installation was created or validated, the effective profile names and UUIDs, the public fingerprint, the configuration path and remaining prerequisites. A failed run exits nonzero. Leave all listeners closed. Standalone setup never opens a session, alters upstream routing, grants LXD privileges, starts a service or substitutes the signing key for an HTTPS certificate. The separate installer starts the daemon after setup returns.

Before admitting traffic the administrator verifies the reserved IDs, enables IP forwarding, provisions optional address pools and cgroup delegation, reviews the export policy and enrolls the intended client keys. The public reverse proxy normally owns the TLS certificate and private key. Setup can succeed before host provisioning is complete. Keep deployment-specific profile UUIDs and signing identity out of images intended for cloning. Recreate volatile runtime directories at service start. A fresh installation with unfinished settings must fail `check` clearly.

### First installation and key exchange

The seven steps below require no client TOML file or named identities. To connect directly to the default daemon from the same host, use `wscage --no-tls <UUID>@127.0.0.1` in step 7. The existing UUID pin applies. For the standalone systemd installer, stage the site overrides, then run `sudo wscaged install-systemd` or `sudo wscaged install-systemd -n`. That single command performs the server setup in step 1 and the check and startup in step 6. Skip those two standalone steps. A running gateway with no authorized client keys accepts no sessions. Enroll the first key locally in step 3.

Run server administration commands with the required local privileges and client commands as the connecting user. The placeholder `<UUID>` stands for the actual output of `wscaged server-uuid` for the generated `default` profile. Select a different profile by passing its exact name to that command and use the corresponding ingress authority and enrolled principal. Replace the example hostname. The commands describe the intended interface.

| Order | Run on | Command | Expected result |
|---|---|---|---|
| 1 | Server | `sudo wscaged setup` | Answer the wizard or run `sudo wscaged setup -n` for all defaults. Complete the site-specific prerequisites before serving. |
| 2 | Client | `wscage keygen` | Create the default pair and copy the one public line from stdout. For an existing pair use `wscage public-key`. |
| 3 | Server | `wscaged authorize-client` | Paste the line from step 2 and press Enter to enroll it for `default`. Name a different principal explicitly if needed. |
| 4 | Server | `wscaged server-uuid` and `wscaged public-key` | Supply the UUID, authority and gateway public line to the client operator. |
| 5 | Client | `wscage trust-gateway <UUID>@edge.example.org` | Paste the gateway public line. Skip only when deliberately enrolling by TOFU. |
| 6 | Server | `wscaged check` then `wscaged serve` | Check the configured runtimes, then run the standalone HTTP/1.1 service in the foreground. Start admission only for healthy modes. |
| 7 | Client | `wscage <UUID>@edge.example.org` | With no UUID mapping, use the stored pin and the enrolled `default` identity to open one terminal. |

The server reads `/etc/wscaged.toml` followed by `/etc/wscaged.toml.d/*.toml`. The client uses [its own files](#client-files-and-key-generation) under `~/.wscage/`. The optional `~/.wscage/config.toml` can hold gateway aliases and [identity defaults by UUID](#client-identity-by-profile-uuid). Either table can appear alone. Use `--config PATH` to override the settings file for either program. Keep private key handling in the suite provider.

Separate durable server state in `/var/lib/wscaged` (root-owned, mode 0700) from runtime sockets and leases in `/run/wscaged`. Restrict signing material to its designated signer, and the journal and administrative socket to their owners. The manager must never pass a key to the cage. Limit private key access to the designated signer and administrative root account. Treat the server configuration, export manifest and all referenced key files and principal key directories as administrator-controlled. Validate them before use.

The following TOML shows the base file generated at `/etc/wscaged.toml` before any drop-in overrides. Keep the ingress address absent when the wizard uses automatic selection. A later drop-in can then specify only the interface. Use the freshly generated UUID in `profile.default.uuid`. The explicit host key filename points to the protected state file created by setup. Unattended setup leaves site-specific pools unset and the DNS list empty, and lists the usual tool directories that exist on the host in the export manifest. Provision actual nonoverlapping IDs, reviewed read-only exports and a delegated subtree before running `check`.

```toml
[server]
host_key = { file = "/var/lib/wscaged/host.wscage.priv" }
next_host_public_keys = []
gateway_user = "wscaged"
max_connections = 64
max_sessions = 64
login_reporting = false

[ingress.default]
port = 10987
tls = false

[egress.default]
bind_address = "::"

[runtime]
cgroup_root = "/sys/fs/cgroup/wscaged"
uid_start = 100000  # setup chooses a range that /etc/subuid leaves free
gid_start = 100000  # likewise for /etc/subgid
slots = 64
shell = "/bin/bash"
export_manifest = "/etc/wscaged/exports.toml"

[network]
dns = []

[principal.default]
profiles = ["default"]
key_dir = "/etc/wscaged/keys/default"
public_keys = []

[profile.default]
uuid = "6d725cab-d0e2-4a53-81f7-2985417b6140"
ingress = { endpoint = "default" }
egress = { endpoint = "default", allow = ["0.0.0.0/0", "::/0"] }
```

The network settings are optional, see section 4 for the defaults. For routed addresses, set `network.ipv4_pool` and `network.ipv6_pool` to the routed CIDRs allocated by the site, and `network.dns` to reachable resolver addresses. Use each ingress binding for all of its profiles’ routes, including status and metrics. Explicitly set the requested dual-stack mode on wildcard IPv6 sockets. Leave HTTP and TLS processing to the unprivileged frontend. Allocate a unique address of each enabled family to each live terminal. Reserve infrastructure addresses and reject pool conflicts. Use reachable resolver addresses outside the allocated session pools. Site administrators own upstream routing or translation and the parent firewall. The daemon owns only its session links, its policy objects and the translation of its private pool. It never changes the forwarding sysctls.

The export manifest is a separate TOML file. Each `[[export]]` names an absolute `source` directory and absolute guest `destination`. Every export is read-only and nonrecursive. Reject duplicate or overlapping destinations, traversal, host root exports and destinations outside the approved tool and data trees in section 3. Preflight must verify the selected shell, loader, libraries and required data are present. Package a reviewed example for the tested distribution.

The running daemon exposes `wscaged reload` through the local control socket. Rebuild the merged maps, indexes, public snapshots, credentials and policy as one candidate. Commit under a single generation after all participants have prepared it. On failure keep the preceding generation. Report affected map keys and fields. Never publish partial updates.

| Change | Activation |
|---|---|
| Principal key sources, staged host public keys, profile grants, quotas, profile ACLs and TLS certificate or key contents and paths | Reload. Reconcile active sessions, pending DNS and dials with the new policy. Revoke unauthorized access before acknowledging success. |
| Add or remove profiles using already active endpoints | Reload when the set of active endpoints stays unchanged. Remove references to deleted profiles in the same candidate. Update every affected route and public snapshot together. Cancel pending handshakes and close connections for removed profiles. |
| Change the active native host key source or material, change an existing profile UUID, transfer a UUID to another profile, rebind either endpoint, change the active endpoint set, socket bindings, namespace, device, TLS mode, resource pools or export layout | Require restart. Reject the entire reload candidate. Preserve pending operator edits on disk and report which change requires a restart. |

**Changing grants on reload.** Re-evaluate each live binding against the new key owner and profile set. Removing one grant cancels only that principal’s connections to the removed profile, including pending authorizations, streams, DNS work and dials. Enforce cancellation before reporting success. Leave other authorized connections intact, including other principals on the same profile and other WebSockets sharing an HTTP/2 or HTTP/3 transport. Reject stale handoffs. A new grant permits a fresh connection without another key import. Revoking a key cancels every connection using that key across all profiles. Other valid keys of the principal retain their grants.

Compare by stable keys and UUIDs. Never migrate an authenticated stream to another profile or egress. Recheck the route and principal binding against the committed generation before any handoff or OPEN. On controlled shutdown drain connections, reject new opens and reclaim remaining streams after the grace deadline.

### Reloading TLS credentials

**`sudo systemctl reload wscaged.service` reloads the certificate chain and TLS private key for HTTP/1.1, HTTP/2 and HTTP/3 without restarting the daemon.** Standalone operators use `sudo wscaged reload`. Both systemd layouts use synchronous `ExecReload` with their respective executable paths. The administrative client waits for the manager to commit or reject the new generation. Do not use a fire-and-forget signal.

1. For every active TLS ingress publish the chain and private key as a consistent pair on disk. Reload reopens both files even when the TOML values and paths are unchanged. Read one bounded candidate via protected descriptors, verify permissions and parse the complete PEM chain and private key. Validate the leaf validity period, chain structure, server purpose and key match. Reject unreadable, malformed, expired, not-yet-valid or inconsistent input. Never log key bytes.
2. The manager stages the merged policy and directs each TLS ingress’s unprivileged frontend to construct a replacement TLS configuration for both TCP and QUIC from the same credential snapshot. Keep private key material confined to the frontend. Changing certificate paths or contents is reloadable. Changing the bind address, port or whether TLS is enabled requires a restart.
3. Commit only after validation of the entire candidate. Publish a single generation across all ingresses, with each ingress’s own credential pair for new TCP and QUIC handshakes. Retain existing listeners and invalidate previous TLS resumption caches and ticket keys. A new connection after acknowledgement must authenticate with the new generation. Existing sockets, already-started handshakes and streams continue under their negotiated state. Reusing an established HTTP/2 or HTTP/3 connection does not perform a fresh TLS handshake.
4. If preparation fails, preserve the previous configuration, credential pairs and policy, return nonzero through `ExecReload` and record a sanitized diagnostic. Reject partial updates across transports or ingresses. Log the committed generation and each TLS ingress’s public certificate fingerprint after success. Report restart-only changes explicitly.

A TLS renewal never regenerates any profile UUID or native signing identity, modifies gateway pins or resets AEAD counters. Any independent authorization change in the same reload still applies. Cleartext ingresses participate in policy reload without reading TLS key files. Reload an external reverse proxy's own certificates through that proxy.

### Bare metal and VMs

Give the manager an exclusive cgroup v2 subtree, reserved UID and GID pools, a protected state directory, an approved export manifest, working networking and the setup privileges needed within its administrative domain. Use separate unprivileged accounts for the roles defined in section 1. Install an application-specific AppArmor policy as needed. Keep system-wide restrictions enabled.

The shipped units set `Delegate=yes`. The supervisor moves itself into its own leaf before enabling domain controllers. A custom unit using `DelegateSubgroup=manager` must account for the preselected manager leaf when locating the delegation root. The manager must identify the delegated root separately from its leaf. No per-session service or scope calls are required for containment. Without systemd the supervisor receives a preassigned subtree and implements the same leaf layout. The optional login reporter can be omitted completely.

### Unprivileged LXD system containers

The LXD host supplies the kernel and determines which operations the guest can perform. Treat the following as host provisioning requirements to verify on the actual LXD release, backing storage and security profile.

| Provisioning area | Requirement |
|---|---|
| Isolation | Keep `security.privileged=false`. Use an isolated outer mapping with `security.idmap.isolated=true` and an adequately sized `security.idmap.size`. Enable `security.nesting=true` where needed for nested operations. Nesting alone does not establish compatibility. |
| ID capacity | Reserve a guest-local pool disjoint from guest accounts and other ID consumers. For 64 simultaneous sessions using two IDs each, the manager needs 128 reserved guest UIDs and 128 GIDs. A guest pool of 100000–100127 needs a contiguous outer mapping starting at guest 0 with at least 100128 entries. An isolated 65536-entry mapping cannot cover this example. A 131072-entry mapping could, subject to host availability. Inspect effective maps after restart. |
| Kernel and policy | Allow the required nested user, PID, IPC, UTS, cgroup, mount and network namespaces. Check AppArmor, seccomp, nested namespace quotas and the new mount API. Test OverlayFS over the chosen layout, private tmpfs, restricted procfs, devpts, detached read-only exports and pivot. Keep policy changes specific to the instance. |
| Cgroups | Delegate a writable v2 subtree inside the guest. The parent must make CPU, memory and PID controllers available. Test actual `CLONE_INTO_CGROUP`, limit enforcement, `cgroup.kill` and empty-leaf removal. The outer container's limits remain upper bounds. |
| Network | Permit guest-local veth, routes, forwarding and nftables. Where named endpoints are configured, verify guest-local namespace handles, permission to enter the selected namespaces and device binding for each direction. Provide return routes for the delegated cage pools or approved translation on the egress path. Coordinate LXD NIC filtering, ICMPv6 and source validation. Keep the physical host firewall independent. |
| Accounting | Optional PAM/logind reporting occurs in the guest running `wscaged`. A physical host's `w` will not automatically enumerate guest logins. No physical-host reporting agent is part of v2. |

Implement `wscaged check` as a local diagnostic that validates configuration and probes a disposable instance of each enabled runtime profile. Verify the actual guest identity, read-only mount flags, negative access checks, private PTY, route policy and complete teardown. Never expose a listener during a probe. Distinguish unsupported kernel features, denied operations and missing delegated resources. Mark affected profiles unavailable if probes fail. A separate TCP forwarding profile can remain usable if all its own isolation checks pass. Use a VM as the alternative when a host cannot safely delegate the required features.

### Client and server packaging

Use one Rust workspace with separate protocol, client, gateway, runtime and Linux syscall modules. The local administrative modes share the server binary. Package optional PAM reporting as a separate helper so the core binaries can run without host login libraries. Use clap for the public-key and trust-management commands. The gateway has no SSH implementation dependency. Use maintained, independently reviewed implementations for the specified KEM, composite signature, HKDF and AEAD. Pin provider versions, check published primitive vectors and verify the exact composite context and binary encodings. Provider selection remains open, particularly for static musl builds. The existence of a crate does not establish production suitability.

Require HTTP/2 and HTTP/3 Extended CONNECT integration tests for the selected Rust libraries and musl targets. Validate QUIC server credential replacement on a live endpoint. The client can use Rustls with a default public trust set and optional explicit private CA for outer TLS. Keep server-only libraries out of its dependency graph. Verify the WebSocket adapter preserves the supplied request target and binary message boundaries. Use bounded byte-oriented CBOR codecs and keep the deterministic transcript encoder shared by both endpoints.

Build the client first for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`, then cover `armv7-unknown-linux-musleabihf` and `riscv64gc-unknown-linux-musl`. Verify the resulting ELF has no dynamic interpreter or required shared objects. Run the client in a minimal Linux environment without systemd, including a real OpenSSH ProxyCommand test. OpenSSH remains a separate program when that mode is used.

### Native Debian source package

Provide an optional release task, `make deb-source`, alongside the ordinary Rust builds. It must produce a complete, extractable Debian **source package**. It never installs packages, starts a daemon, generates host credentials, uploads files or runs either installer. Keep the Debian packaging in the same repository and release it together with the code.

#### Format and versioning

Use source name `wscage`. Set `debian/source/format` to exactly `3.0 (native)` and select XZ compression in `debian/source/options`. The code and packaging share one version history. Use a version such as `0.1.0` in `debian/changelog`, with no Debian revision suffix. Increment the version for every release, including packaging-only changes. Reconsider the native format if downstream packaging acquires an independent release cycle.

Stage a clean export of the tracked release tree, including `debian/`, lockfile, preferred source for generated content, tests, documentation and unit templates. Exclude build output, VCS metadata, live configuration, credentials, local Cargo caches and copied executables. Run `dpkg-buildpackage -S -us -uc` from that tree and collect the four files from its parent into a clean release directory outside the source tree.

| Example artifact | Role |
|---|---|
| `wscage_0.1.0.dsc` | Source descriptor with build metadata and checksums |
| `wscage_0.1.0.tar.xz` | Single native archive containing application source and Debian packaging together |
| `wscage_0.1.0_source.buildinfo` | Source-build environment metadata |
| `wscage_0.1.0_source.changes` | Source upload manifest and checksums |

Derive filenames from the changelog and generated manifests. Reject a split orig/debian tarball pair, a missing referenced artifact or a checksum mismatch. Keep the unsigned CI build separate from release signing. Sign release metadata with an authorized Debian maintainer or archive workflow, never the wscaged server identity. No private signing credentials belong in CI artifacts.

#### Debian build contract

- Maintain `debian/control`, `debian/changelog`, `debian/copyright`, executable `debian/rules`, source format and options, package-specific installation lists, service templates, man pages, maintainer scripts and `debian/tests/control`. Use debhelper with a compatibility level supported by the target suite. Set Standards-Version after reviewing that Policy version. Declare accurate build and runtime dependencies and use `Rules-Requires-Root: no` for the build.
- Make the standard rules targets work offline in a clean build environment. Ship all crates from the lockfile as `vendor/` in the source package while the suite lacks some of them, and declare the remaining build dependencies. Keep dependency resolution reproducible and locked. Do not fetch crates, toolchains or prebuilt crypto libraries during a package build. Report missing crate, target standard library or provider packages as build gaps for the suite. Never silently change a cryptographic suite or the client's target.
- Build the server with `cargo build --offline --locked --release --no-default-features --features server --bin wscaged`. Use an explicit feature allowlist if other packaged features are required. **Every packaged server must omit `install-systemd`**, its clap entry, completions and embedded installer payload. Check the resolved Cargo features and installed binary. Build package units from the shared unit sources independently of that feature. Keep ordinary supervision, cgroup delegation and readiness notification working.
- Build the client separately for the corresponding static Linux musl target, including when built on a glibc host. Declare only architectures verified for that binary. Map Debian host architectures explicitly, starting with `amd64` and `arm64`. The server may use the distribution toolchain and libc. Use the distribution's build flags and hardening practices where applicable. Account for linked Rust code, source availability, licenses and applicable Built-Using metadata.
- Have `debian/rules clean` restore a clean source tree. Honor the suite's reproducible build settings and use the changelog timestamp for release metadata. Test builds without root. Privileged namespace and service tests belong in a disposable integration environment.

| Binary package | Files and responsibilities |
|---|---|
| `wscage` | `/usr/bin/wscage`, client man page and completions. No service, PAM dependency, server setup or client key generation at install time. |
| `wscaged` | `/usr/sbin/wscaged`, two system units under `/usr/lib/systemd/system/`, administrative documentation, examples and server man page. Generate unit commands using `/usr/sbin/wscaged`. |

Keep packaged files out of `/usr/local`. The local installer remains available in the standalone release. Document how to resolve a pre-existing local unit that shadows the package. Never overwrite an administrator-owned unit. Packaged OpenSSH examples use `/usr/bin/wscage`.

### Debian postinst and service lifecycle

**On a fresh installation, `wscaged.postinst configure` provisions the server and its keys, then requests immediate service startup.** Use a noninteractive, idempotent maintainer script. Only the server package performs this sequence.

1. Check for an existing installation and conflicting local units. On a fresh machine invoke `/usr/sbin/wscaged setup --non-interactive` before the `#DEBHELPER#` section. Run with the package's required account-management dependencies available and no terminal. Create the role accounts, configuration, state and protected directories, fresh default profile UUIDv4 and the composite host key at `/var/lib/wscaged/host.wscage.priv` on a default installation. The generated config must point to this file. Provision every enabled principal directory from the merged configuration, including `/etc/wscaged/keys/default`, before enabling service startup. Validate the key pair and durable identity before allowing activation. No UUID or key may come from the binary or source archive.
2. Treat `/etc/wscaged.toml` and the generated export manifest as maintainer-script-managed configuration. Keep these generated files out of the binary payload and dpkg's conffile list. Ship examples under `/usr/share/doc/wscaged/examples/`. Preserve existing base configuration, higher-priority drop-ins, permission changes consistent with security policy, administrator deletions, principal key sources, persistent revocations, TLS credentials and the native host key. Do not overwrite site configuration to accommodate new defaults.
3. On upgrade or reconfiguration recognize the completed installation marker and validate existing identity read-only. Do not invoke the exclusive fresh setup path against a running daemon. Reconcile incomplete setup safely before activation. Provision directories for added principals without resetting keys or other settings. Fail configuration on inconsistent identity, invalid policy or unsafe ownership. Never rotate an identity to make an upgrade pass. Release setup locks before service invocation.
4. Use `dh_installsystemd` and the distribution helpers to reload unit definitions, enable the service on initial installation and start it immediately when allowed. Enable the check unit through the main unit’s dependency on it and avoid a second independent preflight invocation. Use `deb-systemd-invoke` for maintainer-script service actions. Respect `policy-rc.d`, a disabled or masked service on upgrade, and environments without a running systemd. Do not call `install-systemd`, use raw `systemctl enable --now` in maintainer scripts or background a daemon directly.
5. Preserve setup if local policy prevents startup. Give accurate diagnostics distinguishing policy suppression, missing site settings and genuine daemon failure. An upgrade must respect a stopped service and avoid unannounced destruction of interactive sessions. Use a documented drain and restart policy. On removal retain configuration and durable identity. On purge remove only package-managed configuration and state with explicit ownership tracking. Never recursively delete administrator drop-ins, imported site certificates, principal key directories, operator-supplied host keys or unrelated data.

**Fresh hosts awaiting configuration.** The default packaged daemon can bind its loopback HTTP/1.1 socket without a certificate. A new installation serves with its defaults unless the export manifest is empty, for example because none of the usual directories exist. In the packaged units only, set `WSCAGED_ALLOW_INITIAL_SETUP=1` for the first installation. When the only outstanding work is site configuration, allow preflight to start the supervisor, the local administration socket and the unprivileged loopback frontend. Serve status with `unavailable` and HTTP 503, serve metrics with `wscaged_accepting_connections 0` and reject otherwise valid upgrades with 503. Unknown paths still return 404. Advertise `STATUS=Awaiting site configuration` and signal local service readiness after the restricted listener is up. Limit this exception to the single default profile on the single default cleartext ingress at the default loopback address and port in the original namespace without an interface override. A missing or broken named endpoint never triggers the exception.

A provisioned installation starts normally. Keep standalone `wscaged check` strict. After completing site settings, restart to run full preflight. Retire the initial exception permanently after first successful full activation. Invalid signing credentials, broken delegation, failed privilege drops or an invalid explicit TLS configuration remain fatal. The standalone installer requires full readiness.

## 8. Acceptance tests

Run the server matrix on both an Ubuntu 26.04 bare-metal host or VM and an unprivileged LXD guest. These are release criteria. This document records no successful runtime test.

| Test | Required observation |
|---|---|
| Native Debian source | Build with `make deb-source`, verify all manifest hashes, extract with `dpkg-source -x`, inspect for secrets and build the extracted descriptor with sbuild in a clean target suite. Run Lintian, autopkgtest and a reproducibility comparison. Confirm the client ELF is static musl. |
| Debian packages | Inspect file lists and CLI help. Require both unit paths under the distribution prefix and no installer command or local-prefix writes. Exercise a fresh postinst with and without site settings, blocked startup, two distinct fresh identities, upgrade with custom drop-ins, failed setup retry, restart, removal, reinstallation and purge. Verify incomplete first startup exposes only loopback diagnostics and cannot admit a session. |
| Cargo feature | Build the server with default features, without defaults and with only `install-systemd` enabled. Verify the command and bundled units follow feature selection. Run standalone without systemd in all builds. Confirm the client dependency graph is unchanged. |
| Systemd installation | In a disposable booted system verify both binaries, ownership, modes, fragment paths, automatic setup and default versus unattended behavior. Verify `systemctl enable --now wscaged.service` enables both units, completes preflight and reaches active readiness immediately and after reboot. Check the live delegated tree, foreground shutdown and an identical reinstall. |
| Installer failures | Exercise an absent system manager, missing companion, conflicting unit, mask, cancellation, incomplete publication, invalid TLS settings and denied delegation. A failed start must return nonzero with state and diagnostics. Correct the prerequisite and retry without identity changes. |
| Configuration precedence | Check the base alone, missing directory, conflicting scalar values in two ordered drop-ins, repeated keys in all four maps, inline and expanded nested tables across files, list replacement, empty arrays, deleted fragments and flags set to false. Confirm the example removes both broad egress grants. Invalid files must leave the active generation intact. Verify setup and installation preserve pre-existing overrides. |
| Setup modes | On three fresh installations compare accepting every displayed default with `setup -n` and `setup --non-interactive`. Compare parsed settings excluding the generated UUID. Require distinct profile UUIDs and distinct public keys for both signature components. Run unattended forms without a TTY and with stdin closed. Test invalid answers, cancellation, EOF, missing TTY and a custom profile name. |
| Generated policy | Parse the fresh file. Require one `default` entry in each map, `principal.default.profiles = ["default"]`, correct references, one profile UUID, both all-address prefixes, no denials, no host exclusion, no required destination entries and no enrolled keys. Verify the first explicitly enrolled client can use the terminal. Check reachability of controlled internal and external test destinations in both families. |
| Principal directory provisioning | Install with `default` and two extra principals from drop-ins. Verify `/etc/wscaged/keys/default`, `/etc/wscaged/keys/operator` and `/etc/wscaged/keys/agent` exist before service activation. Repeat for the wizard, unattended setup, systemd installer and Debian. Test a custom path, a principal with spaces, `false`, a later reload, enrollment, preservation on reinstall, unsafe ancestors, symlinks and failure without a partial policy update. |
| Configuration names | Exercise period, NUL, slash and backslash in bare, quoted and escaped forms, nested tables, inline tables, array entries, aliases, references and overridden fragments. Require rejection before directory creation. Allow valid dotted grammar, spaces and punctuation in path, host, CIDR and Base64 values. |
| Setup and CLI | Run as a non-root user and verify no writes. Rerun all setup forms as root after an operator edit. Check that profile UUIDs, public key, configuration, ACLs and file modes are unchanged. Exercise concurrent setup, interrupted publication, invalid permissions, damaged identity, offline display and no-listener behavior. Check clap help, positional syntax and rejection of unknown commands. |
| Privilege separation | In both launch modes inspect process IDs, real, effective and saved credentials, groups, capability sets, `NoNewPrivs`, filters, namespaces and open descriptors before the first network operation. Inject a failure at each drop step. No role may continue privileged or expose an unintended key, socket or directory. |
| Internal IPC | Verify that frontend messages cannot authorize a launch. Deny stale or repeated grants, cross-connection references, mismatched ancillary descriptors, unattested worker messages and requests that bypass destination checks. Validate signer isolation and denied outbound connects. |
| Handoff and crash | Pipeline the first OPEN immediately after CONFIRM. Verify exactly one record owner with epoch 0 and sequence 1 in each direction. Fail the handoff before and after transfer, kill each role independently and verify scoped cleanup, key erasure and unaffected siblings where applicable. |
| Admission | Unknown, unproven and expired keys leave no cgroup, lease or outbound dial. Concurrent requests cannot oversubscribe the last slot. A revoked key loses all live sessions. |
| Hybrid KEX and pins | Check both signature roles, all KEM inputs and suite vectors against independent implementations. Reject unapproved key changes, mismatched server UUIDs, unrecognized suites, failed composite verification, conflicting first writes, invalid HTTPS chains and unknown keys without an enrollment flag. Test rotation and revocation. |
| TOFU overrides | Exercise strict, prompted and automatic first use for terminal, proxy and mux. Check confirmation, no-TTY behavior, silent proxy stdout, identical and conflicting concurrent writes, unreadable storage, restart and revoked keys. An invalid server proof never writes a pin. Neither override accepts a changed pin. |
| Untrusted HTTPS | Terminate TLS at a test intermediary. Check that both modes require native confirmation. Reject altered hellos, spliced proofs, replayed or reordered records, forged closes and false outer pong responses. A failed handshake never starts a child or dials a target. |
| CLI key exchange | For default and named identities compare successful `keygen` stdout, the saved public file and `public-key` byte for byte. Pipe stdout into `authorize-client` with the omitted and explicit principal forms. Check a single final LF and no other output. Simulate generation failure, an existing pair and a broken stdout pipe. Verify key recovery without regeneration. |
| Key text and comments | Round-trip client and host lines with default, custom and empty comments. Check `user@host`, `root@host`, UTF-8, spaces, CRLF, an omitted comment, standard Base64 equality, invalid tokens, control characters, size limits, multiple records and corrupted keys. Changing only the comment must preserve the fingerprint, pin and principal. Reject conflicting owners and enrollment of the server’s own signing key. |
| Principal key sources | Test TOML alone, directory alone, both and neither. Exercise formatted lines and raw Base64 keys, duplicates within one principal, cross-principal conflicts, invalid entries, unreadable directories and clearing one source. Confirm withdrawal requires loss of the last copy and a persistent revocation overrides both sources across reload and restart. |
| Discovery | In a temporary `key_dir` check every example basename, a non-UTF-8 stem, a trailing space, a hidden staging file and a nested tree. Observe that no private, hidden or wrong-suffix entry is opened. Verify CLI output and raw bytes, failure on a matching symlink or FIFO, CLI publication with the public suffix and withdrawal after moving a sole public file to a hidden name. |
| Host key configuration | Confirm default setup, standalone installation and package postinst all point to `/var/lib/wscaged/host.wscage.priv`. Compare the derived public key and fingerprint for the same private value loaded from a file and from Base64. Check raw lengths, both padding forms, bad input, unsafe modes, directory rejection, atomic selector replacement and no secrets in output, logs or worker descriptors. |
| Host key lifecycle | Rerun setup without changing the key. Test an existing provisioned override, a missing committed secret, a staged public key, active key replacement at the same path, TLS renewal and an invalid reload. Verify all profile UUIDs and the live signer remain unchanged on rejected reload. |
| Binary CBOR | Test binary fragmentation, embedded NUL, invalid UTF-8 data, oversize messages, extra objects, text frames, non-minimal integers and malformed lengths. A failed tag never reaches the inner decoder. |
| Explicit WS | Compare `--no-tls`, a canonical `ws://` operand and an explicit WS alias for PTY, proxy and mux. Verify `--no-tls` selects 10987 on a portless authority or WS URL, a portless WS URL without the flag uses 80 and WSS uses 443. Preserve explicit ports including 80 with the flag. Test direct loopback access without a port. Reject a `wss://` conflict and WS with h2 or h3. Test invalid WSS certificates and failed connects with no WS retry. Reuse pins across schemes, isolate mux sockets, require both proofs and reject altered ciphertext on WS. |
| Proxy environment | Run shorthand, terminal, proxy, OpenSSH and mux against controlled HTTP, HTTPS and SOCKS5 proxies, with no client config. Cover both SOCKS DNS modes. Verify explicit direct mode, credential rejection on the CLI and invalid or duplicate options. Test lowercase-only and uppercase-only environments, conflicting values, empty lowercase values and both CGI markers. Confirm that `http_proxy` still works when `HTTP_PROXY` is ignored. Cover WS and WSS, both default gateway ports, explicit ports and IPv6. Exercise no environment, `NO_PROXY` host boundaries, CIDRs, port qualifiers and `*`. |
| WSS fallback | With only `http_proxy` set, verify CONNECT to the gateway on port 443 and validate its certificate. Repeat with empty HTTPS variables. Check that `HTTPS_PROXY` wins over `http_proxy`, that `http_proxy` wins over `ALL_PROXY`, and that `no_proxy` bypasses both. Exercise the CGI exception. A malformed or unreachable HTTPS proxy must fail without trying the HTTP proxy. |
| HTTP proxy tunnel | Capture the CONNECT request and confirm only the gateway authority appears in the target. Verify proxy-only DNS, independent certificate checks, nested TLS, WS inside an HTTPS proxy, HTTP/2 inside the tunnel, Basic redaction, 407, denied ports, malformed replies, timeouts, strict HTTP/3 rejection and mux mismatch. Assert no direct TCP or UDP escape on failure, no proxy credentials at the gateway and no diagnostics on proxy stdout. |
| SOCKS5 addressing | Record resolver calls and SOCKS requests for both WS and WSS. With `socks5`, test local A and AAAA results and numeric CONNECT. With `socks5h`, use a proxy-only name and require a domain request with zero local gateway queries. Include literal IPv4 and IPv6, a named proxy, port 1080, overrides, WSS via `http_proxy`, bypass, DNS failure, unreachable address retry and an SSH target visible only inside OPEN_TCP. Verify gateway SNI, certificate and authority after local resolution. |
| SOCKS5 negotiation | Test anonymous and credentialed sessions, percent decoding, field length limits, method mismatch, failed auth, fragmented and coalesced replies, every bound address type, truncation, denial and deadline expiry. Verify redaction and clean proxy stdout. Reject local DNS fallback in remote mode, direct retries, UDP relay, QUIC and mux reuse across DNS modes. |
| Direct address | Verify implicit terminal mode, DNS, IPv4, bracketed IPv6, default port 443 and explicit ports. Reject malformed addresses and conflicts with a named gateway. Check equivalent direct and named routes select the same pin. Verify the UUID never appears in URL userinfo. |
| Client files | In a clean temporary home, run `wscage keygen` and require exactly the two default files with safe modes and no config. Enroll, pin and connect via shorthand, TCP proxy and mux without a config file. Verify `public-key` matches the public file. Check that alternate XDG settings do not move the files. |
| Named client keys | Run `wscage keygen laptop`, verify exactly one additional pair and exercise `--identity laptop` with no TOML. Check unchanged default files, pins and selection. Test a named-only home, concurrent key generation, existing or partial pairs, mismatched keys, path injection and symlinks. |
| Optional client config | Test absent and empty default files, mapping-only and alias-only files, settings overrides, malformed or unreadable files and an explicitly requested missing file. Verify that changing the settings path leaves the identity and trust locations fixed. |
| Client identity selection | Run both shorthand examples with no alias and no local `default` key. Check their different signing fingerprints on the same host. Repeat with a port override, another authority, explicit WS, full URL, a custom-route alias, ProxyCommand and mux. Check CLI override, explicit alias identity, UUID mapping and fallback in that order. Confirm a direct operand never inherits a matching alias’s override. |
| First-use diagnostics | With an empty home, and again with an empty config file, assert the exact four-line missing-default message on stderr and nonzero status for shorthand, terminal, proxy and mux. Require empty stdout, no network activity, no TOFU prompt and no files created. Repeat with an unrelated named pair and confirm it is never selected implicitly. Distinguish a missing mapped pair, a partial pair and inaccessible files. |
| Client identity failure | Reject duplicate or malformed UUIDs and invalid names. A missing selected key fails before dialing, even with TOFU. Verify no second key is offered after rejection. Change the mapping and rotate a key under the same name. Reject stale broker attachments and preserve existing streams, pins and server grants. |
| Profile UUID | Confirm offline output for `default` and named profiles matches the respective client address and status JSON. Reject unknown names and an omitted name when `default` is absent. Check persistence across restart, restore and key rotation. Reject missing UUIDs before connecting, even with TOFU. Check two gateways on one origin use independent pins. Route to another UUID with the same signing key and check proof failure before client disclosure. |
| Native HTTP versions | Test GET and HEAD on status and metrics, PTY, TCP and unknown paths over HTTP/1.1, HTTP/2 and HTTP/3. Verify ALPN, both settings frames, no 101 on Extended CONNECT, fragmented WebSocket messages, per-stream reset, oversized inputs, unavailable UDP and strict client selection. |
| TLS rotation | Keep a PTY and TCP stream live on each transport. Replace certificate and key at unchanged paths and run `systemctl reload wscaged.service`. Require new TCP and QUIC connections to see the replacement fingerprint while established sessions continue. Test mismatched, expired and unreadable candidates. Verify a nonzero reload result and retention of the old pair across both endpoints. |
| Ingress binding | Check the unmodified base, a namespace-only override and an interface-only drop-in over that base. Require `127.0.0.1`, `127.0.0.1` inside the selected namespace and dual-stack `::` on the selected interface respectively. Verify explicit IPv4, IPv6-only and address overrides. Exercise both TCP and QUIC and ensure requests on another interface fail. |
| Egress binding | Observe IPv4 as `::ffff:192.0.2.10` on an `AF_INET6` outbound socket and as IPv4 in ACLs. Verify actual source IP, interface, route and DNS namespace for both families. Cover explicit source addresses, ephemeral ports and incompatible families. Fail if DNS or connections escape to another interface or namespace. |
| Independent namespaces | Provision two named namespaces with the same interface name but different addresses. Confirm ingress and egress use the intended handles, admin IPC stays reachable and PTY networks remain private. Exercise all four combinations independently on each side. If a device exists only in the original namespace, selecting that name in a different namespace must fail. Cover missing names, wrong descriptor types, namespace replacement, removed interfaces and LXD permission denials. |
| Listener | With the generated base verify exactly one IPv4 loopback bind on port 10987, HTTP/1.1 only, no certificate reads and a working WebSocket Upgrade through a TLS-terminating proxy. Reject HTTP/1.0, h2c, HTTP/2 prior knowledge and direct TLS on the default port. Exercise explicit HTTPS separately and reject bad TLS credentials without transport fallback. |
| Standalone routes | Only the exact UUID-prefixed ws, status and metrics paths reach handlers. Require identical 404 responses for an absent, malformed, uppercase, encoded or foreign UUID on all three paths. Check 404 for root, trailing slashes, percent-encoded equivalents, /metrics and unrelated paths, including OPTIONS and attempted upgrades. Check 405 on known paths for unsupported methods. Verify query independence. |
| Status JSON | Verify health codes, active and staged public keys, equality of the first two CLI fields, absence of comments, GET and HEAD, cache headers and absence of client or session details. Substitute a bogus status key at the proxy and verify that the pin store remains unchanged. |
| Prometheus | Parse the complete scrape with a Prometheus parser. Check content type, zero series, label bounds, HEAD, failure status, live counts across multiplexing, cleanup and drain, and counter resets on restart. Verify the absence of identifying data. |
| External URLs | Exercise custom paths through reverse proxy rewrites, query ordering, escapes, IPv6 authorities and URL redaction. Rerouting must not change the expected key or authorization. |
| Record lifecycle | Reproduce the sample records. Check simultaneous directional updates, per-direction sequence state, wrong phase or epoch, abrupt cancellation while writing, stream ID exhaustion, cross-stream replay and clean versus truncated shutdown. |
| Multiplexing | On each transport, in one WebSocket connection run two shells and a proxy. Block one reader, resize the other, deny an extra stream under a restricted profile, then close one channel. Siblings stay responsive. Exceed the channel limit and verify rejection. A dropped WebSocket connection must reclaim all leaves. |
| Shell semantics | Repeated commands preserve cwd and variables. Resize, Ctrl+C, Ctrl+Z, job control, a full-screen editor, non-UTF-8 bytes and final output before exit all work. Disconnect restores the local terminal. |
| Simultaneous cages | Two sessions under one principal have different host identities, namespace IDs and cgroups. The same filename in each home, work and temporary directory has independent content. Two private PTYs may both be `pts/0`. |
| Filtered host view | Approved tools and loaders start. A host-only canary, management sockets, host processes and sibling files remain inaccessible. Opening inherited descriptors cannot recover the old root. Host tools cannot be modified. |
| Map resolution | Load quoted keys, the same key in different maps, forward references and reordered entries. Assert identical effective routes and permissions. Reject missing or wrong-map references, invalid or repeated UUIDs even across listeners, conflicting binds, unsupported legacy shapes and policy fields placed on endpoints. |
| Shared endpoints | Load the base plus `30-profiles.toml`. Expect two listeners, three profiles and nine routes. Check all three paths for each UUID on both ingresses. Require generic 404 on the wrong one. Exercise both single-endpoint sharing variants. Confirm unreferenced entries open no sockets. Adding `20-endpoints.toml` unchanged to this example must fail with a listener conflict. |
| Profile grants | Enroll the operator key once. Use it concurrently for `ops` and `automation` with independent pins. Check the full grant matrix, including the agent’s denied `ops` request and both denied `default` requests. Reject unauthorized selections before ACCEPT. Verify `[]` denies all and reject missing, scalar, duplicate or unknown grants and one key under two principals. |
| Grant changes | With both operator profiles and the agent active, reload `95-operator.toml`. Close only the operator’s `ops` WebSocket and cancel its in-flight work. Verify `automation` stays live for both principals. Test rollback on invalid input, restoring access without key import, suspension via `[]` and key revocation across all profiles. |
| Profile boundaries | Run both profiles on separate WebSockets over one HTTP/2 or HTTP/3 transport. Check aggregate principal quotas, profile caps, isolated mux handles, profile-specific metrics and unchanged PTY and TCP OPEN formats. Ensure public responses cannot enumerate siblings. |
| Policy isolation | Use the same operator key for both profiles. On controlled routes allow `10.1.2.3` for `ops` and deny it for `automation`, including PTY, direct TCP, mapped IPv4 and cached DNS. Verify isolation in either request order and during concurrent dials. Repeat after changing just one ACL. No shared session sockets or quota leakage. |
| Atomic reload | Stage a valid ACL update with a bad certificate on one of two TLS ingresses. Verify all frontends and the manager retain the old generation. Repair and retry. Check cleartext and TLS together. Remove one profile while another shares its endpoints. Verify route withdrawal and scoped cancellation. Test a restart-only change separately. |
| Profiles | Parse the minimal `ChatGPT dot` profile verbatim. Exercise both address families against controlled endpoints. Verify empty allow, deny precedence, host-local filtering, globally routed internal prefixes, alternate paths, translated traffic, DNS and live policy tightening. |
| Direct TCP | Without any destination entries on the server, open streams to an FQDN, dotted IPv4 and bracketed IPv6 with independent destination ports. Check gateway port 10987 with `--no-tls`, port 443 with WSS and an explicit override. Reject missing ports, bare aliases, invalid labels, unbracketed IPv6, zone identifiers and bad CBOR address lengths. |
| Gateway DNS and policy | Confirm the client sends a hostname without looking it up, numeric IPs trigger no DNS, and the gateway never dials denied addresses. Test mixed A and AAAA answers, mapped addresses, answer changes between opens, bounded failure, cancellation and tightening a rule during a dial. |
| OpenSSH configuration | With no client TOML, run the three host entries through `ssh -G` and capture the actual ProxyCommand argv from an isolated test helper. Test port override, bracketed IPv6, identity selection, explicit SOCKS5h overriding conflicting environment and bypass settings, and a missing pin without a TTY. With the real client and a test sshd, use a destination resolvable only in the gateway egress namespace. Record DNS requests on the client, optional proxy and gateway. Only the gateway may query the destination. Test direct, HTTP CONNECT, SOCKS5, SOCKS5h, a gateway DNS failure without local retry, and login, scp, sftp and cancellation. |
| TCP and SSH | Exercise a binary echo service independently of SSH. Check the encrypted OPEN_TCP example, `%h:%p` and bracketed IPv6 ProxyCommand forms. Verify host key checking, login, file transfer, byte equality, directional EOF, stderr separation and multiplexing. |
| Limits and failures | Exercise PID, inode, memory and bandwidth limits. Interrupt every startup phase. Kill the frontend, authenticator, connection worker, resolver, connector, relay, manager and reporter separately. Check that no orphan, namespace handle, stale policy, lease collision or leaked descriptor survives recovery. |
| Host reporting | Compare the native list with `loginctl` and `w` with two cages and a real host PTY. No private PTY is attributed to a host TTY. Confirm the payload never leaves its cgroup. Repeat with no logind and a failed PAM transaction. |
| LXD denial | Withhold one required permission or controller at a time. Verify an actionable diagnostic and rejection of affected sessions with no weakened fallback. |

## Technical references

- [WebSocket proxy handshake · RFC 6455 §4.1](https://www.rfc-editor.org/rfc/rfc6455.html#section-4.1), [CONNECT · RFC 9110 §9.3.6](https://www.rfc-editor.org/rfc/rfc9110.html#section-9.3.6), [Basic authentication · RFC 7617](https://www.rfc-editor.org/rfc/rfc7617.html) and [HTTP/3 connection establishment · RFC 9114 §3](https://www.rfc-editor.org/rfc/rfc9114.html#section-3)
- [SOCKS5 · RFC 1928](https://www.rfc-editor.org/rfc/rfc1928.html), [username/password authentication · RFC 1929](https://www.rfc-editor.org/rfc/rfc1929.html) and [curl SOCKS URL conventions](https://everything.curl.dev/usingcurl/proxies/socks.html)
- [curl proxy environment variables](https://everything.curl.dev/usingcurl/proxies/env.html) and [WebSocket proxy conventions](https://websockets.readthedocs.io/en/stable/topics/proxies.html). The precedence and bypass rules above define this client’s behavior.
- [UUID representation and version 4 · RFC 9562](https://www.rfc-editor.org/rfc/rfc9562.html)
- [HTTP/2 · RFC 9113](https://www.rfc-editor.org/rfc/rfc9113.html), [HTTP/3 · RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html), [QUIC TLS · RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html), [WebSockets over HTTP/2 · RFC 8441](https://www.rfc-editor.org/rfc/rfc8441.html) and [WebSockets over HTTP/3 · RFC 9220](https://www.rfc-editor.org/rfc/rfc9220.html)
- [Binary WebSocket messages · RFC 6455](https://www.rfc-editor.org/rfc/rfc6455), [HTTP request targets · RFC 9112](https://www.rfc-editor.org/rfc/rfc9112.html#section-3.2.1), [well-known URIs · RFC 8615](https://www.rfc-editor.org/rfc/rfc8615) and [IANA registry](https://www.iana.org/assignments/well-known-uris/)
- [Deterministic CBOR · RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2.1), [standard Base64](https://www.rfc-editor.org/rfc/rfc4648.html#section-4) and [clap subcommands](https://docs.rs/clap/latest/clap/_derive/_tutorial/index.html)
- [Prometheus exposition formats](https://prometheus.io/docs/instrumenting/exposition_formats/), [metric naming](https://prometheus.io/docs/practices/naming/) and [scrape configuration](https://prometheus.io/docs/prometheus/latest/configuration/configuration/)
- [X25519MLKEM768 · RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html), [hybrid key exchange design · RFC 9954](https://www.rfc-editor.org/rfc/rfc9954.html), [ML-KEM · FIPS 203](https://csrc.nist.gov/pubs/fips/203/final), [X25519 · RFC 7748](https://www.rfc-editor.org/rfc/rfc7748.html), [Composite ML-DSA · RFC 10073](https://www.rfc-editor.org/rfc/rfc10073.html), [key serialization · §§4.1–4.2](https://www.rfc-editor.org/rfc/rfc10073.html#section-4.1)
- [HKDF · RFC 5869](https://www.rfc-editor.org/rfc/rfc5869), [ChaCha20-Poly1305 · RFC 8439](https://www.rfc-editor.org/rfc/rfc8439.html) and [per-record nonce construction precedent · RFC 9846](https://www.rfc-editor.org/rfc/rfc9846.html#section-5.3). The wscage transcript, framing and key schedule are specific to this proposal.
- [IP literal syntax · RFC 3986](https://www.rfc-editor.org/rfc/rfc3986.html#section-3.2.2) and [DNS names · RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html#section-2.3.4)
- [OpenSSH client configuration and ProxyCommand](https://man.openbsd.org/ssh_config#ProxyCommand), [Unix descriptor passing](https://man7.org/linux/man-pages/man7/unix.7.html) and [Linux PTYs](https://man7.org/linux/man-pages/man7/pty.7.html)
- [Linux capabilities](https://man7.org/linux/man-pages/man7/capabilities.7.html), [credential changes](https://man7.org/linux/man-pages/man2/setresuid.2.html), [no new privileges](https://man7.org/linux/man-pages/man2/PR_SET_NO_NEW_PRIVS.2const.html), [dumpability](https://man7.org/linux/man-pages/man2/PR_SET_DUMPABLE.2const.html) and [descriptor cleanup](https://man7.org/linux/man-pages/man2/close_range.2.html)
- [Process creation](https://man7.org/linux/man-pages/man2/clone.2.html), [user namespace mappings](https://man7.org/linux/man-pages/man7/user_namespaces.7.html), [PID namespaces](https://man7.org/linux/man-pages/man7/pid_namespaces.7.html) and [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html)
- [OverlayFS](https://docs.kernel.org/filesystems/overlayfs.html), [tmpfs](https://docs.kernel.org/filesystems/tmpfs.html), [devpts](https://docs.kernel.org/filesystems/devpts.html), [mount cloning](https://man7.org/linux/man-pages/man2/open_tree.2.html) and [root replacement](https://man7.org/linux/man-pages/man2/pivot_root.2.html)
- [Named namespaces in iproute2](https://man7.org/linux/man-pages/man8/ip-netns.8.html), [setns](https://man7.org/linux/man-pages/man2/setns.2.html), [namespace type checks](https://man7.org/linux/man-pages/man2/NS_GET_NSTYPE.2const.html), [SO_BINDTODEVICE](https://man7.org/linux/man-pages/man7/socket.7.html) and [IPV6_V6ONLY](https://man7.org/linux/man-pages/man2/IPV6_V6ONLY.2const.html)
- [Network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) and [nf_tables netlink operations](https://docs.kernel.org/netlink/specs/nftables.html)
- [LXD instance options](https://canonical.com/lxd/docs/latest/reference/instance_options/), [LXD user namespace mapping](https://canonical.com/lxd/docs/latest/userns-idmap/) and [Ubuntu security features](https://documentation.ubuntu.com/security/security-features/security-features-overview/)
- [Debian Policy on native source packages and builds](https://www.debian.org/doc/debian-policy/ch-source.html), [versions](https://www.debian.org/doc/debian-policy/ch-controlfields.html), [configuration files](https://www.debian.org/doc/debian-policy/ch-files.html), [maintainer scripts](https://www.debian.org/doc/debian-policy/ch-maintainerscripts.html) and [system integration](https://www.debian.org/doc/debian-policy/ch-opersys.html)
- [dpkg-source](https://manpages.debian.org/trixie/dpkg-dev/dpkg-source.1.en.html), [dpkg-buildpackage](https://manpages.debian.org/trixie/dpkg-dev/dpkg-buildpackage.1.en.html), [dh_installsystemd](https://manpages.debian.org/trixie/debhelper/dh_installsystemd.1.en.html) and [deb-systemd-invoke](https://manpages.debian.org/trixie/init-system-helpers/deb-systemd-invoke.1p.en.html)
- [Cargo features](https://doc.rust-lang.org/cargo/reference/features.html), [systemd unit loading and installation](https://www.freedesktop.org/software/systemd/man/latest/systemd.unit.html), [systemctl enablement](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html), [service types](https://www.freedesktop.org/software/systemd/man/latest/systemd.service.html), [process termination](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html) and [resource control](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [systemd cgroup delegation](https://systemd.io/CGROUP_DELEGATION/), [PAM on Ubuntu 26.04](https://manpages.ubuntu.com/manpages/resolute/man8/pam_systemd.8.html) and [logind session API](https://www.freedesktop.org/software/systemd/man/latest/org.freedesktop.login1.html)
- [Ubuntu 26.04 procps source package](https://packages.ubuntu.com/resolute/procps), especially `debian/rules` and patched `src/w.c` functions `get_session_tty`, `get_tty_device`, `find_best_proc`, `idletime` and `main`. See the [TTY handling patch](https://sources.debian.org/patches/procps/2:4.0.4-9/w_process_tty/) and [session class filtering patch](https://sources.debian.org/patches/procps/2:4.0.4-9/w_lib_count_user_sessions/).
- [Rust platform support](https://doc.rust-lang.org/rustc/platform-support.html)
