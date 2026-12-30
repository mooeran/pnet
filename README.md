# pnet

`pnet` is a peer-to-peer tunnel runtime built on [libp2p](https://libp2p.io/). It lets authenticated nodes discover one another by name and expose selected TCP, Unix-socket, or in-process services through encrypted tunnels.

Every node can register and resolve peers, serve resources, or act as a relay. A node with no `boot_addrs` is simply a root name-service node; it is not a special product role or a single point of trust. Node identity and authorization are based on mTLS certificates issued by a shared CA.

## Highlights

- mTLS authentication with a certificate-bound libp2p peer ID.
- Peer-name discovery with TTL-based registration and resolution.
- Named resources for TCP, Unix sockets, and virtual in-process ports.
- Local `ftun` forwarding from a TCP port to a remote resource, and UDP forwarding to a fixed `host:port` target.
- Built-in SOCKS5, HTTP CONNECT, SNI, and HTTP tunnel services.
- Per-resource ACLs by peer name or certificate group.
- Circuit Relay v2 support for nodes behind NAT.
- Optional configuration distribution from a trusted peer.
- Optional system VPN/TUN support; see [doc/vpn.md](doc/vpn.md).

## How It Works

```text
                         mTLS + libp2p
                         TCP / QUIC / WS

  root/name-service  <---------------------->  node-a
       |                                      exposes resources
       |                                      (for example: web)
       |
       +------------------------------->  node-b
                                             uses $node-a/web
                                             through local ftun
```

The certificate `Subject CN` is the node's peer name. The certificate also carries the libp2p peer ID derived from the node private key. A non-root node uses a complete libp2p multiaddr in `boot_addrs`, including the root node's `/p2p/<peer-id>` component.

## Requirements

- Go 1.25.7 or newer.
- Make for the standard build targets.
- A network path between nodes, or a configured relay for nodes behind NAT.
- Python 3 is optional and is used only by the local quick-start example.

The normal source build produces a native binary. The release Makefile targets currently package Linux, macOS, and Windows amd64 binaries.

## Quick Start

The following example runs three pnet processes on one machine:

1. `center` is the root name-service node.
2. `node-a` exposes a local HTTP server as the `web` resource.
3. `node-b` forwards a local port to `node-a/web`.

For production, place the nodes on separate hosts, use absolute paths for credentials, and restrict firewall access to the required pnet listen ports.

### 1. Build pnet

```bash
# Run from the project directory.
make pnet
```

The binary is written to `./bin/pnet`. If Make is unavailable, the equivalent command is:

```bash
mkdir -p bin
go build -o bin/pnet .
```

The Go module replaces upstream libp2p v0.48.0 with the public
[`mooeran/go-libp2p`](https://github.com/mooeran/go-libp2p) fork at the fixed
`v0.48.1-pnet.1` tag. The fork adds the QUIC business-certificate identity
hook, configurable QUIC incoming-stream limits, and WebSocket `http-path`
multiaddr support required by pnet. A sibling checkout is not required.

### 2. Create a CA and node certificates

Keep the CA private key offline after all node certificates have been issued. Do not commit any `.key` files or expose them through a public configuration directory.

```bash
mkdir -p demo
umask 077

./bin/pnet cert gen-ca \
  --peername pnet-ca \
  --group demo \
  --days 3650 \
  --out-cert demo/ca.crt \
  --out-key demo/ca.key

for node in center node-a node-b; do
  ./bin/pnet cert issue \
    --peername "$node" \
    --group demo \
    --days 3650 \
    --ca-cert demo/ca.crt \
    --ca-key demo/ca.key \
    --out-cert "demo/$node.crt" \
    --out-key "demo/$node.key"
done

./bin/pnet cert verify \
  --cert demo/node-a.crt \
  --ca demo/ca.crt \
  --key demo/node-a.key \
  --peername node-a
```

`cert issue` generates the node key when it does not already exist, creates the certificate request in memory, and signs the node certificate. It prints the resulting peer ID as JSON. You can also derive a peer ID later with:

```bash
./bin/pnet cert peerid --key demo/center.key
```

### 3. Create the configuration files

The paths below are relative to the process working directory. The commands in the next section run from `demo/`, so the certificate files resolve correctly.

Create `demo/center.yml`:

```yaml
p2p:
  ca_files:
    - ca.crt
  node_cert_file: center.crt
  node_key_file: center.key
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4101
    - /ip4/0.0.0.0/udp/4101/quic-v1
```

Print the center identity and copy its `peerid` value:

```bash
(cd demo && ../bin/pnet -c center.yml --print-identity)
```

The output looks like this:

```text
peername=center
peerid=12D3KooW...
```

Replace `<CENTER_PEER_ID>` in both configurations below with that value. Create `demo/node-a.yml`:

```yaml
p2p:
  boot_addrs:
    - /ip4/127.0.0.1/tcp/4101/p2p/<CENTER_PEER_ID>
  ca_files:
    - ca.crt
  node_cert_file: node-a.crt
  node_key_file: node-a.key
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4102
    - /ip4/0.0.0.0/udp/4102/quic-v1

resources:
  - name: web
    type: tcp
    target: 127.0.0.1:8080
```

Create `demo/node-b.yml`:

```yaml
p2p:
  boot_addrs:
    - /ip4/127.0.0.1/tcp/4101/p2p/<CENTER_PEER_ID>
  ca_files:
    - ca.crt
  node_cert_file: node-b.crt
  node_key_file: node-b.key
  listen_addrs:
    - /ip4/0.0.0.0/tcp/4103
    - /ip4/0.0.0.0/udp/4103/quic-v1

ftun:
  - listen: 127.0.0.1:18080
    target: $node-a/web
```

The peer name in `$node-a/web` comes from the `--peername node-a` certificate command. It is not necessary to put a `peername` field in the YAML configuration.

### 4. Start the example

Open separate terminals. Run the pnet processes from `demo/` so the relative certificate paths work:

Terminal 1, the root name-service node:

```bash
cd demo
../bin/pnet -c center.yml
```

Terminal 2, a local service on `node-a`:

```bash
mkdir -p demo/www
printf 'hello from node-a\n' > demo/www/index.html
python3 -m http.server 8080 --directory demo/www --bind 127.0.0.1
```

Terminal 3, the resource provider:

```bash
cd demo
../bin/pnet -c node-a.yml
```

Terminal 4, the forwarding node:

```bash
cd demo
../bin/pnet -c node-b.yml
```

To test the forwarded service from the repository root, wait until `node-a` and
`node-b` have logged a successful connection to the center, then run:

```bash
curl http://127.0.0.1:18080/
```

Expected output:

```text
hello from node-a
```

You can inspect the current registry from `node-b` or measure the name-resolution path:

```bash
(cd demo && ../bin/pnet peers -c node-b.yml --json)
(cd demo && ../bin/pnet ping -c node-b.yml --target node-a)
```

`pnet peers` queries the running daemon that owns the same config file (same user account) over a local authenticated endpoint, so it reports the daemon's real connected peers and registry. If no daemon is reachable and the config has `boot_addrs`, it falls back to a direct member-sync query; a root config (no `boot_addrs`) without a running daemon returns an error instead of a self-only snapshot.

Stop the processes with `Ctrl-C` when finished. The node private keys remain in `demo/`; delete the demo directory when it is no longer needed.

## Configuration Basics

The full configuration reference is in [doc/pnet.md](doc/pnet.md). The fields most commonly needed for a first deployment are:

| Field | Purpose |
| --- | --- |
| `p2p.ca_files` | One or more trusted CA certificates. |
| `p2p.node_cert_file` | This node's certificate. Its Subject CN is the peer name. |
| `p2p.node_key_file` | The private key matching the node certificate. |
| `p2p.boot_addrs` | Upstream multiaddrs used for registration and peer resolution. Empty means a root node. |
| `p2p.listen_addrs` | TCP, QUIC, WebSocket, or WSS listen multiaddrs. |
| `p2p.config_sync_peer` | Optional trusted peer that distributes configuration. |
| `resources` | Services this node exposes to other authenticated peers. |
| `ftun` | Local listeners forwarding to direct TCP targets or `$peer/resource` targets. UDP listeners use `udp://host:port` and a fixed `host:port` target, optionally through `socks5_proxy`. |
| `policy` | Node-wide denied peer names, groups, and CRL files. |
| `relay_service` | Enables Circuit Relay v2 service on this node. |
| `relay_peernames` | Relay nodes this node should reserve and use. |

### Expose a TCP or Unix resource

```yaml
resources:
  - name: postgres
    type: tcp
    target: 127.0.0.1:5432

  - name: redis-socket
    type: unix
    target: /run/redis/redis.sock
```

Resource names are addressed as `$peer-name/resource-name` by `ftun`. `tcp` also accepts a Unix socket path; use `unix` when you want the intent to be explicit.

### Restrict a resource with ACLs

```yaml
resources:
  - name: postgres
    type: tcp
    target: 127.0.0.1:5432
    allowed_peernames:
      - app-server
    deny_groups:
      - untrusted
```

Deny rules take precedence. If an allow list is present, the peer must match an allowed peer name or group.

### Enable a local SOCKS5 or HTTP proxy

```yaml
socks5:
  enabled: true
  listen: 127.0.0.1:1080
  # username: alice
  # password: replace-with-a-secret

http_proxy:
  enabled: true
  listen: 127.0.0.1:8080
```

The SOCKS5 and HTTP services are local listeners. Bind them to loopback unless you deliberately need remote clients.

SOCKS5 accepts only unauthenticated clients when both `username` and `password` are empty. Set both to require RFC 1929 username/password authentication. Setting just one fails configuration validation. Each value must be 1–255 bytes, and the username cannot start or end with whitespace. The proxy compares the password byte for byte. Without `upstream`, UDP ASSOCIATE uses a separate UDP socket. With `upstream`, clients still send UDP to that local socket, and pnet carries the datagrams on one TCP connection to another pnet SOCKS5, which sends the real UDP. See [doc/pnet.md](doc/pnet.md) for routing and proxy details.

### Use a relay for nodes behind NAT

Enable the relay service on a reachable node:

```yaml
p2p:
  relay_service:
    enabled: true
```

On a node that should reserve and use that relay:

```yaml
p2p:
  relay_peernames:
    - center
```

The node still needs a working `boot_addrs` path to discover the relay. The relay tracker automatically reserves a Circuit Relay v2 slot and publishes the relay address through the registry.

## CLI Reference

```text
pnet [options]                 Start a node (the default action)
  -c, --config FILE            Configuration file (default: pnet.yml)
  --cert-file FILE             Override p2p.node_cert_file
  --key-file FILE              Override p2p.node_key_file
  --print-identity              Print peer name and peer ID, then exit

pnet ping -t PEERNAME -c FILE  Resolve a peer and measure round-trip time
pnet peers -c FILE             Print daemon connected peers and the registry snapshot
pnet peers -c FILE --json      Print peer status as JSON

`pnet peers` talks to the running daemon identified by the config file path
(same user). Without a reachable daemon it falls back to member sync for
configs with `boot_addrs`, and errors out for root configs.

pnet cert --help               Show certificate tooling
pnet cert gen-ca ...           Generate a trust-domain CA
pnet cert issue ...            Issue a node certificate and key
pnet cert verify ...           Verify chain, CRL, peer ID, and peer name
pnet cert inspect ...          Inspect certificate identity fields
pnet cert peerid --key FILE    Derive a libp2p peer ID from a private key
```

For command-specific flags, run `./bin/pnet --help` or `./bin/pnet cert <command> --help`.

## Security Notes

- Treat `ca.key` and every node `.key` file as secrets. Store them with restrictive permissions and never commit them.
- Keep the CA private key offline after issuing node certificates whenever possible.
- Use resource ACLs for least-privilege access; successful mTLS authentication alone does not mean a peer should access every resource.
- Bind local SOCKS5, HTTP, SSH, and administrative listeners to `127.0.0.1` unless external access is intentional.
- Prefer SSH public-key authentication. If password authentication is required, pnet accepts bcrypt hashes with cost 10 or higher; legacy MD5 password values are rejected.
- Treat logs as sensitive operational data. Debug logs can include peer identities, routes, resource names, and backend addresses.
- `boot_addrs` must contain a correct `/p2p/<peer-id>` component. A stale peer ID prevents discovery even when the IP and port are reachable.
- Split-tunnel VPN is the default design. Read [doc/vpn.md](doc/vpn.md) before enabling a default route or deploying a full-tunnel VPN.

## Build, Test, and Release

See the [development guide](doc/development.md) for the package map, testing workflow, and implementation conventions.

```bash
# Build the local binary at ./bin/pnet
make pnet

# Unit tests
make test

# Service end-to-end tests; certificates are generated in a temporary directory
make e2e

# Cross-platform release archives under ./dist
make dist
```

The release flow is tag-driven:

```bash
./script/release.sh
```

To build the Docker image locally:

```bash
make docker-pnet
```

The Docker and deployment details are documented in [doc/pnet.md](doc/pnet.md). The HTTP tunnel protocol has additional documentation in [doc/httptun.md](doc/httptun.md).

## Repository Layout

```text
main.go                 CLI entry point
config/                 YAML configuration and validation
pki/                    CA, certificate, CRL, and peer ID tooling
service/                Node runtime, member sync, relays, and proxies
tunnel/                 Named resource tunnel protocol
vpn/                    System VPN/TUN implementation
doc/pnet.md             Full runtime and deployment reference
doc/vpn.md              VPN design and operations
```

## License

pnet is released under the [MIT License](LICENSE).
