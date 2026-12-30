# Deploying wscaged

This guide is for the administrator of the gateway host. It covers bare metal, virtual machines and
unprivileged LXD or Incus containers.

## Requirements

- 64-bit Linux with cgroup v2, OverlayFS in user namespaces, nftables and veth interfaces. Ubuntu
  26.04 is the target.
- An IPv4 and an IPv6 prefix for terminals, routed to this host. Each terminal gets one address from
  each prefix.
- DNS resolvers outside those prefixes.
- UIDs and GIDs that nothing else uses: two of each per terminal, 128 by default. Setup looks for a
  free range after the entries in `/etc/subuid` and `/etc/subgid`.

`wscaged check` tests all of this, creates a test cage and removes it.

## Install

The standalone release needs both programs of the same version in one directory:

```sh
wscaged install-systemd
```

It asks for the settings. `wscaged install-systemd -n` uses the defaults. The Debian package runs the
unattended setup by itself, and its README.Debian describes the differences.

Without systemd, create a cgroup subtree with the controllers `cpu`, `memory` and `pids`, set
`runtime.cgroup_root` to it, and run:

```sh
wscaged setup
wscaged check
wscaged serve
```

## Site settings

The first start fails until these exist. Put your settings in `/etc/wscaged.toml.d/`, with owner root
and mode 0600, and leave `/etc/wscaged.toml` as setup created it.

1. Copy `examples/10-site.toml` to `/etc/wscaged.toml.d/10-site.toml` and change the prefixes and the
   resolvers.
2. Review `/etc/wscaged/exports.toml`. Terminals can read these host directories.
   `examples/exports-ubuntu-26.04.toml` has the entries for Ubuntu 26.04.
3. Enable forwarding, and allow the pools in the firewall of the host:

   ```
   net.ipv4.ip_forward = 1
   net.ipv6.conf.all.forwarding = 1
   ```

4. Start the service, or repeat `wscaged install-systemd`.

## Restrict what users can reach

The generated profile allows every destination that the host can reach. That includes the host itself,
private networks and cloud metadata services. `examples/10-site.toml` denies these. The rules apply to
terminals and to forwarded streams. An empty `allow` list denies everything.

To give a key less access than another one, create two profiles and two principals, as in
`examples/30-profiles.toml`. A key belongs to exactly one principal.

## Publish the gateway

By default a reverse proxy on the same host terminates TLS and forwards WebSockets to
`127.0.0.1:10987` with HTTP/1.1. It must pass at least one of these paths unchanged:

```
/.well-known/wscage/<UUID>/ws
/api/v1/wscage/<UUID>/ws
```

Clients use the first unless they pass `--use-api`. Two more paths below each prefix, `status` and
`metrics`, are for monitoring. If the public should not see them, do not forward them for either prefix.
Versions before 0.1.2 serve only the first prefix, so check existing proxy rules when you upgrade.

Upgrade gateways to 0.1.2 before clients. Clients from 0.1.2 on use the WebSocket subprotocol `binary`,
which older gateways refuse with status 400. A 0.1.2 gateway still accepts older clients.

`wscaged` can also serve HTTPS with HTTP/1.1, HTTP/2 and HTTP/3 itself, see `examples/50-tls.toml`.
After a renewal of the certificate, run `systemctl reload wscaged`. Existing connections continue.

## Clients

```sh
wscaged authorize-client operator < operator.wscage.pub
wscaged server-uuid
wscaged public-key
```

Send the UUID and the host key to the user over a channel that an attacker on the network path cannot
change. The user pins the key with `wscage trust-gateway`. The option `--tofu` accepts the first key it
sees and therefore does not protect the first connection.

`wscaged revoke-client <fingerprint>` refuses a key permanently and ends its connections.

## Operation

| Task | Command |
|---|---|
| List sessions | `wscaged sessions` |
| End a session | `wscaged terminate <id>` |
| Activate changed policies, keys and certificates | `wscaged reload` |
| Read the log | `journalctl -n 100 -u wscaged` |

Changes of listeners, pools, UUIDs, exports and the host key need a restart, which ends all sessions.
`reload` names these changes and rejects the whole set. Members of the group `wscaged-operator` can
list and inspect sessions. All other commands need root.

Back up `/etc/wscaged.toml`, `/etc/wscaged.toml.d`, `/etc/wscaged` and `/var/lib/wscaged` together, and
protect the copy, because it contains the host key. Clients refuse a gateway that comes back with
another key. Do not put these files into images that you clone.

## Unprivileged containers

- Set `security.nesting=true` and keep `security.privileged=false`.
- The container's ID map must include the range in `runtime.uid_start` and `runtime.gid_start`. With the
  default range, 65,536 IDs are too few.
- The host must have the modules for veth, nftables and OverlayFS loaded.
- The limits of the container apply on top of those of the cages.

If `wscaged check` reports a missing feature that the host cannot provide, use a virtual machine.

## What wscaged does not protect against

- Vulnerabilities in the kernel, which all cages share.
- Reading exported files. Everything in the exported directories that is world-readable can leave
  through the network or the terminal.
- Terminal output. Programs in a cage can print escape sequences to the user's terminal.
- Loss of availability. A proxy on the path can always cut the connection.
