<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.5.7)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.5.7 **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath (including the NAT-driven choice on Linux), routes (since v0.5.7 also for
the mesh's address ranges, and no longer removed with a peer), packet-filter placement and
DNS integration. The post-quantum PSK exchange that feeds the WireGuard PSK slot is specified in
`06-pq-psk.md`; relay paths, hole punching and path selection in `07-relay-protocol.md`;
inbound-rule semantics in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to the v0.5.7 source snapshot (commit a622154).

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.5.7 client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-pq-psk.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; a v0.5.7 peer uses
   a random placeholder, so no handshake can succeed before the exchange completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (v0.5.7 always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present) — standard cryptokey routing — §5.3.
6. Enforce inbound policy at the destination on decrypted traffic, admitting new connections only
   to its own mesh address (`04-netmap-and-policy.md` §13) — §9.
7. Roam: update a peer's endpoint to the source address of any authenticated handshake or
   transport message from it (standard WireGuard behavior) — §6.
8. **New in v0.5.7:** keep the mesh's address ranges and every address a peer has had routed
   to its mesh interface for as long as the tunnel is up, and drop there what no current
   peer has, so that a packet for a mesh address is dropped in the tunnel instead of
   following the host's other routes (`04-netmap-and-policy.md` §10.2) — §5.4. This binds
   the node on its own host; it does not change what peers see on the wire.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics, the Linux datapath choice) is local behavior; it is listed so a replacement client
behaves the same on the host, but it does not affect the wire. v0.5.7 changes nothing in the
WireGuard protocol, ports, keys or PSK handling of this document; its changes are in §4.1
(what is reported as observed), §5.1, §5.4 and §5.5 (routes and endpoints), the new §5.7
and §5.8, §10 and §11.

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.5.7 implements the WireGuard protocol exactly as in the WireGuard whitepaper (rev. e2da747),
without extensions or modified constants (`core/wireguard` is unchanged since v0.2.1):

| Item | Value | Source |
|---|---|---|
| Noise construction | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | `core/wireguard/noise.go:28` |
| Identifier | `WireGuard v1 zx2c4 Jason@zx2c4.com` | `core/wireguard/noise.go:29` |
| mac1 label / cookie label | `mac1----` / `cookie--` | `core/wireguard/noise.go:30-31` |
| Message types | 1 Initiation (148 B), 2 Response (92 B), 3 Cookie Reply (64 B), 4 Transport (≥ 32 B) | `core/wireguard/handshake.go:19-29` |
| Transport padding | plaintext padded to a multiple of 16 bytes | `core/wireguard/keypair.go:76` |
| Replay window | 128 × 64-bit words ((128−1)·64 = 8128 packets) | `core/wireguard/keypair.go:150-152` |
| Initiation flood limit | ≥ 20 ms between accepted initiations per peer (`HandshakeInitiationRate = 1s/50`) | `core/wireguard/noise.go:46`, `core/wireguard/handshake.go:297` |
| Timestamp | TAI64N, must strictly increase per peer | `core/wireguard/handshake.go:228,293` |

Timer constants (whitepaper §6.1) used by the userspace device (`core/wireguard/noise.go:35-47`):

| Constant | Value |
|---|---|
| `RekeyAfterMessages` | 2^60 |
| `RejectAfterMessages` | 2^64 − 2^13 − 1 |
| `RekeyAfterTime` | 120 s |
| `RejectAfterTime` | 180 s |
| `RekeyAttemptTime` | 90 s |
| `RekeyTimeout` | 5 s |
| `KeepaliveTimeout` | 10 s |
| `CookieRefreshTime` | 120 s |

### 2.2 Interoperability evidence (informative)

`core/xref` (a CI-only module, `core/xref/doc.go`) runs the v0.5.7 engine against reference
implementations:

- **wireguard-go** (`golang.zx2c4.com/wireguard`, `core/xref/go.mod`): handshake + ICMP echo in both
  directions, with and without a PSK, plus a negative control that a mismatched PSK does not
  complete a handshake (`core/xref/wireguardgo_test.go:85,97,137`). These tests pass on the
  snapshot (re-run for this document: `go test -run WireguardGo ./core/xref` → ok).
- **Linux kernel WireGuard** (`core/xref/interop/kernel.sh`, run in a privileged container by
  `core/xref/interop/docker.sh`): public-key derivation matches `wg pubkey`, both initiation
  directions with/without PSK, and the mismatched-PSK negative control. (Not re-run for this
  document.)

Consequently a client MAY use the Linux kernel module, wireguard-go, or any other conformant
WireGuard implementation as its datapath, as long as it can set per-peer PSKs at runtime. The
v0.5.7 Linux client itself uses the kernel module when it has a public address and the module is
available, and the userspace engine otherwise (§8).

### 2.3 Keys

- The node's WireGuard private key is a 32-byte X25519 scalar, clamped as usual
  (`core/wireguard/keys.go:45-51`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go:332`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:84-86`).
- **New in v0.3.0:** the same WireGuard key pair also keys two non-WireGuard MACs: the PQ Init
  authentication (`06-pq-psk.md`) and the punch-probe MAC (`07-relay-protocol.md`), both from the
  X25519 static-static secret of the two nodes' WireGuard keys (`client/daemon/daemon.go:265,289-294`).
  WireGuard itself is unaffected.

---

## 3. Interface (local behavior)

| Platform | Datapath | Interface name | Source |
|---|---|---|---|
| Linux, kernel WireGuard | kernel `wireguard` link | `subspace0` | `client/datapath/linux.go:28-30` |
| Linux, userspace (behind NAT, `-userspace`, or kernel unavailable) | TUN (`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`) | `subspace0` | `client/datapath/linux.go:45`, `client/tun/tun_linux.go:14-37` |
| macOS | utun control socket | `utunN` (next free unit, chosen by the kernel) | `client/datapath/darwin.go:16-21`, `client/tun/tun_darwin.go` |
| other OS | — | unsupported: `datapath: unsupported platform` | `client/datapath/other.go:10` |

- On Linux kernel mode, if `subspace0` already exists (`EEXIST`, a leftover from an unclean exit)
  it is deleted and recreated (`client/datapath/linux.go:118-127`). The link is configured with the
  private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/linux.go:128-133`).
- **MTU is 1420** on every platform (`client/datapath/linux.go:83`, `client/datapath/darwin.go:52`),
  then the link is set up. Peers SHOULD use 1420 as well (it is the WireGuard default for
  IPv4/IPv6 underlay with 80 bytes of overhead); a different MTU still interoperates but may
  fragment. **Interop note:** relayed WireGuard datagrams are capped at 1500 bytes of payload
  (`relayproto.MaxPayload`, `07-relay-protocol.md` §3.7); a 1420-byte inner packet becomes a
  1452-byte WireGuard transport message, which fits. A client with an MTU above 1468 SHOULD NOT be
  used, because full-size packets sent through a relay are silently dropped as malformed.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:89-115`). This is local only.
- `Close` removes the interface (kernel: the link, then the nftables table; macOS: utun
  disappears with the socket, taking its routes) (`client/datapath/linux.go:365-372`,
  `client/datapath/darwin.go:54-55`). **Changed in v0.5.6 (unchanged in v0.5.7):** the kernel
  datapath deletes the link before the table; up to v0.5.5 the table went first, which left
  the link up for a moment with no policy at all. The userspace datapath on Linux deletes
  its guard-only table (§9) after the TUN is closed (`client/datapath/userspace.go:146-156`,
  `client/datapath/linux.go:89-94`). Conntrack entries are neither flushed nor unmarked on
  close. **Since v0.5.7** this is also the only moment a route goes: the routes of §5.4 are
  never deleted one by one, they disappear with the interface.

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:112` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:103`, `client/daemon/daemon.go:108-110` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/daemon.go:283` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket | `client/datapath/userspace.go:67`, `client/daemon/daemon.go:283`, `client/pq/pq.go:157,441` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error).
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (up to 8 local addresses with the WireGuard port, default-route address
  first), `datapath` (`"kernel"` or `"userspace"`), `client_version`, and — on the userspace datapath
  only — the relay-observed `mapped` addresses and `nat` classification
  (`client/daemon/daemon.go:386-390,773-791`). Field definitions are in `03-node-api.md`.
- It also reports `observed`: for each current peer, the endpoint the datapath has for it,
  if that endpoint is valid, is not a relay virtual address and not loopback, and the
  peer's last WireGuard handshake is at most **15 minutes** old (`observedFor`,
  `client/daemon/daemon.go:1472-1503`). **Changed in v0.5.7:** up to v0.5.6 the limit was
  150 s. By the source's account an idle session's handshake is older than that "every
  other minute", and each time an observation came or went the coordinator sent every node
  a new map (`03-node-api.md` §5.2; `04-netmap-and-policy.md` §6.2).
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-pq-psk.md` §6.3, §7.2). Do not use port 65535.
- A peer's PQ address is `(each usable address in peer.endpoints) : peer.pq_port`, where
  usable is the filter of §5.5 (new in v0.5.7); a peer with `pq_port == 0` gets no direct PQ
  address (`client/daemon/daemon.go:592,598-603`).
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). v0.5.7 does not open them itself (the nftables table only
  drops: traffic arriving *on the mesh interface*, since v0.5.6 also cut connections leaving
  through it and packets addressed to the mesh address on other interfaces, §9; it accepts
  nothing on another interface).

### 4.2 Socket sharing (informative, but determines what arrives on the WireGuard port)

- **Userspace datapath:** the WireGuard UDP socket is wrapped by `relaynet.Sock`
  (`client/daemon/daemon.go:262-267`, `client/relaynet/magicsock.go:17-22`). The same port also
  carries relay control frames, echo (STUN-like) requests and punch/punch-ack probes; datagrams that
  `relayproto.IsFrame` recognizes are diverted before WireGuard sees them
  (`client/relaynet/magicsock.go:81-96`). Relayed WireGuard datagrams are delivered to the device as
  if they came from a per-peer *virtual address* in `fd73:7562:7370::/48`, port 1
  (`client/relaynet/paths.go:32-41`) — or, for **15 s** after the path selector switched the peer to
  a punched direct address, from that address (`punchHold`, `client/relaynet/paths.go:24,318-339`),
  so that WireGuard roaming does not move the peer back to the relay before the switch sticks.
  Writes to a virtual address go to the relay (`client/relaynet/magicsock.go:221-240`).
  Deliveries from keys that are not current peers are dropped (`client/relaynet/paths.go:306-316`).
  Wire formats are in `07-relay-protocol.md`.
- **Kernel datapath:** the kernel owns the WireGuard socket. A relayed peer's kernel endpoint is a
  per-peer loopback socket `127.0.0.1:<ephemeral>` owned by the daemon (`relaynet.Forwarder`,
  `client/relaynet/forwarder.go:13-51`); deliveries from non-peers open no socket
  (`client/relaynet/forwarder.go:73-79`). There is no endpoint discovery and no punch answering on
  the WireGuard port in kernel mode — which is why Linux nodes behind NAT default to the userspace
  datapath (§8).
- The PQ exchange always has its own socket on `wg_port + 1`, in both datapaths
  (`client/pq/pq.go:6-9`).

A from-scratch client MUST therefore be prepared for a v0.5.7 peer to send it, on its WireGuard
port, only standard WireGuard messages (types 1–4) — relay/punch frames are sent only to relays and
to peers' WireGuard ports during hole punching (`07-relay-protocol.md` specifies those and how to
answer a punch).

**Interop note (punching across versions):** since v0.3.0 punch probes and acks are authenticated
(MAC keyed from the two WireGuard keys) and a v0.5.7 node answers only authenticated probes from
current peers (`client/relaynet/magicsock.go:106-148`). v0.2.x nodes send unauthenticated probes
and do not understand the new format, so hole punching never succeeds between a v0.5.7 node and a
v0.2.x node; they use plain direct candidates (WireGuard handshakes) or relays.

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap the client accepts, and from the closed
map it applies when it fails closed (`client/daemon/daemon.go:552-660`; maps older than the
current one are ignored, `04-netmap-and-policy.md` §10; the closed map, §10.2 there):

- If the map's lease has expired (`now ≥ lease_expires`) or `quarantined` is true, **no peers** are
  configured: all WireGuard peers are removed and the PQ peers cleared
  (`client/daemon/daemon.go:582,629-635`). **Changed in v0.5.7:** the routes to the removed
  peers stay (§5.4); up to v0.5.6 they were removed with the peers. A periodic check (every
  30 s) applies the closed map when the lease expires without renewal
  (`client/daemon/daemon.go:870-882`): it has no peers, and it keeps the node's address,
  the mesh ranges and the mesh domain. Up to v0.5.6 the map applied then had only `self`
  and the old lease.
- Otherwise one WireGuard peer per entry of `peers[]`, keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their cached PSKs
  (`client/daemon/daemon.go:607-611`, `client/datapath/linux.go:207-211`, `client/wgdev/device.go:189-204`).
  **Changed in v0.5.7:** their routes are not removed (§5.4).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/linux.go:176-204`, `client/wgdev/device.go:166-168`).

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).

### 5.2 Mesh addressing

- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace; on the userspace datapath the
  same call then installs the guard-only nftables table for that address, since v0.5.6, §9)
  (`client/datapath/linux.go:61-76`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:36-42`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/daemon.go:558-564`). The previous address is not removed from
  the interface, but since v0.3.0 the inbound filter admits traffic only to the new address and
  cuts connections to the old one (`client/datapath/linux.go:152-169`,
  `client/datapath/userspace.go:94-102`; §9).
- Routes: a host route per peer address and, **new in v0.5.7**, a route for each mesh
  range of the map (`mesh_ranges`, the deployment's `mesh_cidr`; §5.4). No route for a
  tranche prefix (`self.prefix4`) is installed. Up to v0.5.6 there were only the per-peer
  host routes.
- **Interop note (IPv6):** the coordinator still never assigns `mesh_ip6` (`04-netmap-and-policy.md`
  §1). v0.5.7 shows `self.mesh_ip6` in `subspace status` (`mesh_ip6`) if a map carries one
  (`client/daemon/daemon.go:1221-1223`) but still never assigns it to the interface (the only
  datapath use of `MeshIP6` is the peer AllowedIPs, `client/daemon/daemon.go:587-590`), even though
  it installs `/128` routes to peers' `mesh_ip6`. Traffic a v0.5.7 node sends to a peer's
  `mesh_ip6` therefore leaves with a non-mesh IPv6 source address and is dropped by the receiver's
  cryptokey routing check; and since v0.3.0 a v0.5.7 node's inbound filter admits nothing new to any
  address but its `mesh_ip4`, so IPv6 sent *to* it is dropped as well. In practice **mesh IPv6 does
  not work with v0.5.7 nodes in either direction**; mesh traffic is IPv4. A from-scratch client
  MUST NOT rely on IPv6 to or from a v0.5.7 node. Since v0.5.7 a deployment's IPv6 mesh
  range, if it has one, is routed to the mesh interface like the IPv4 one (§5.4), so a
  packet to an address in it that no peer has is dropped in the tunnel.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present
(`client/daemon/daemon.go:587-590`). Nothing wider (no subnet routes, no exit node). Kernel peers
are configured with *replace allowed IPs* (`client/datapath/linux.go:196-197`).

Receive side (userspace device): a decrypted packet whose inner source is not in the sending peer's
allowed IPs is dropped (`client/wgdev/device.go:575-580`); the kernel does the same. Send side:
outgoing packets are routed to the peer whose allowed IPs contain the destination, longest prefix
first (`client/wgdev/device.go:285-299`).

A client MUST send mesh traffic to a v0.5.7 peer with its own `mesh_ip4` as the inner IPv4 source
and the peer's `mesh_ip4` as the destination; anything else is dropped.

### 5.4 Routes (local behavior; changed in v0.5.7)

The client adds routes through the mesh interface for two kinds of prefix
(`client/datapath/datapath.go:49-57,92-109`):

- **every allowed-IP prefix of every peer** (`mesh_ip4/32`, `mesh_ip6/128`), each time a
  peer set is applied (`SetPeers`; `client/datapath/linux.go:205,231`,
  `client/datapath/userspace.go:114-117`);
- **new in v0.5.7: every mesh range** the client accepted from the map's `mesh_ranges`
  (`04-netmap-and-policy.md` §11.1), each time a map is applied, before its peers
  (`SetMeshRanges`; `client/daemon/daemon.go:565-570`, `client/datapath/linux.go:237-243`,
  `client/datapath/userspace.go:120-126`).

**Routes are never removed while the tunnel is up (changed in v0.5.7).** Both calls end in
the same helper, `addRoutes`: for each wanted prefix that this datapath has not routed yet,
add the route and remember the prefix. Nothing removes a route: not a peer leaving the
map, not a map without peers (lease over, quarantine, the closed map), not a later map with
other ranges. The routes go when the interface goes (`Close`, §3): on `down`, `logout`,
daemon exit and the re-execution after an update. Up to v0.5.6 every `SetPeers` also
deleted the routes of prefixes that no peer had any more, and there were no routes for mesh
ranges, so a packet to a peer that had left, or to any peer once the lease had run out,
followed whatever other route of the host matched (`04-netmap-and-policy.md` §10.2).

A route that cannot be added does not stop the others. The helper goes on, returns the
first error and does not remember the failed prefix, which is therefore tried again the
next time it is wanted. The daemon logs the error and goes on applying the map: as
`configure peers` when it came from a peer set, as `routing the mesh ranges to the tunnel`
when it came from the ranges (`client/daemon/daemon.go:566-570,629-631`).

Vector (`TestAddRoutes`, `client/datapath/routes_test.go:27-52`): wanted
`10.96.0.2/32`, `10.96.0.3/32`, `10.96.0.0/12`, and adding the second fails: an error is
returned and the first and third are routed. A later call that wants only `10.96.0.3/32`
(a smaller set) removes nothing and adds that route. A third call with all three adds
nothing.

Mechanics per platform:

- Linux (both datapaths): main table (254), `RTPROT_STATIC`, scope **link** for IPv4 and universe
  for IPv6, unicast, output interface = mesh interface, no metric (`client/netlink/link.go:346-378`).
  Added with create|replace, so a route the host already has for the same destination,
  table and metric is replaced (`client/netlink/link.go:381-385`).
- macOS: `/sbin/route -q -n add -inet|-inet6 <prefix> -interface utunN`
  (`client/datapath/darwin.go:44-50`). The `route delete` call that v0.5.6 had is gone.
- No default route, no policy routing, no fwmark.

**A packet for a mesh address that no peer has.** With these routes the host hands the mesh
interface packets for addresses that lie in a mesh range, or were a peer's, but that no
current peer has among its allowed IPs. They end there:

| Datapath | What happens to the packet | Source |
|---|---|---|
| userspace (macOS utun, Linux TUN) | the device reads it from the TUN, finds no peer whose allowed IPs contain the destination, and discards it: nothing is sent, no ICMP error is returned to the sender, nothing is logged | `client/wgdev/device.go:270-277,285-299`, `client/datapath/userspace.go:120-121` |
| kernel (Linux) | the WireGuard module refuses it; in the source's words, "the kernel refuses packets to an address no peer has (ENOKEY)" | `client/datapath/linux.go:237-238` |

Either way nothing leaves the host. A client MUST NOT forward such a packet to a peer or to
another interface (`04-netmap-and-policy.md` §10.2). The node's own mesh address is a local
address of the interface and is not concerned.

**Interop note (coordinator up to v0.5.6):** its maps have no `mesh_ranges`, so a v0.5.7
client adds routes for its peers only. Those stay as described; a mesh address the node
never had a peer for still follows the host's other routes.

### 5.5 Endpoints (initial)

For each peer the daemon computes an initial endpoint (`client/daemon/daemon.go:592-594,613-616`),
then path selection (`07-relay-protocol.md`) may change it every second via `SetEndpoint`.

**New in v0.5.7:** before anything else the peer's `endpoints` are reduced to the usable
ones (`usableEndpoints`, `client/daemon/daemon.go:689-710`): an entry is dropped if it has
an IPv6 zone or port 0, if its address is unspecified, multicast, loopback or link-local,
or if it lies inside one of the map's `mesh_ranges`; IPv4-mapped addresses are unmapped and
duplicates dropped. The exact rule, its order and vectors are in `04-netmap-and-policy.md`
§12.5. "Candidates" below are the usable ones; up to v0.5.6 they were `peer.endpoints` as
received.

1. `pickEndpoint(candidates, self.public_addr, local prefixes)` (`client/daemon/daemon.go:727-759`):
   - If `self.public_addr` is valid and equals the address of one of the peer's candidates (same
     NAT), pick the peer's first private (RFC 1918 / ULA) candidate that lies in one of this host's
     local subnets; else its first private candidate.
   - Otherwise the first candidate that is neither private nor loopback.
   - Otherwise the first candidate; otherwise none.
2. The candidate list given to path selection is `[best] + candidates`, deduplicated and cut to
   the first 4 (`client/relaynet/paths.go:142-178`).
3. The configured endpoint is `paths.Initial(peer)`: the current path endpoint if one was chosen,
   else the first candidate, else the peer's relay endpoint (virtual address / loopback forwarder)
   (`client/relaynet/paths.go:180-195`).

`peer.endpoints` may include the peer's relay-observed NAT mapping (`04-netmap-and-policy.md`
§6.3); the client treats it like any other candidate. A peer left with no usable candidate
is reached through a relay only.

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/linux.go:198-203`, `client/wgdev/device.go:181-185`). This
keeps endpoints learned by roaming.

**Endpoints not given to the kernel (kernel datapath; new in v0.5.7).** Even when the rule
above would set it, the kernel datapath leaves an endpoint out of the peer's configuration
if its address has a zone or is the unspecified address: the peer is created or updated
without an endpoint (`client/datapath/linux.go:198-203`). The daemon's netlink layer
refuses a device configuration in which any peer has such an endpoint, before anything is
sent to the kernel (`netlink: invalid endpoint …`, `client/netlink/wireguard.go:161-167,294-298`);
up to v0.5.6 that refusal failed the whole peer update (§5.7). The same test is not made
in `SetEndpoint`, where the netlink layer's refusal fails that one call.

### 5.6 Persistent keepalive

A single value for all peers (`client/daemon/daemon.go:576-581`):

- **25 s** if the node is "behind NAT", defined as: none of its local candidate addresses (the first
  8, default-route address first) is both non-private and global unicast
  (`client/daemon/daemon.go:763-791`);
- **0 (off)** otherwise.

Kernel peers always get the value set explicitly (`client/datapath/linux.go:195-196`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed — and, on Linux, also keeps the kernel datapath (§8). Because the same
"behind NAT" test now selects the userspace datapath on Linux, kernel-datapath peers normally have
keepalive off; only a Linux node behind NAT started with `-kernel` sends keepalives from the kernel.

### 5.7 Kernel datapath: a peer update that fails (new in v0.5.7; `client/datapath/linux.go:176-235`)

On the kernel datapath a peer set is applied as one netlink device configuration: an entry
for every peer of the map (PSK, keepalive, replace-allowed-IPs, and the endpoint when §5.5
gives one) and a removal for every configured peer that is no longer in the map. v0.5.7
changed what happens when that call fails:

1. The error of the batch is kept as the error to return.
2. Every entry of the batch, updates and removals alike, is applied again **one by one**,
   each in a device configuration of its own. An entry that fails is logged at warning
   level (`configure peer`, with `peer`, `remove` and `err`) and skipped; the others take
   effect.
3. Whether or not the batch failed, the peers' allowed-IP prefixes are recorded as mesh
   sources for the inbound policy (§9; `04-netmap-and-policy.md` §13.3) and their routes are
   added (§5.4), also for a peer whose entry failed.
4. `SetPeers` returns the first error: that of the batch, else the first route error, else
   none. The daemon logs it as `configure peers` and goes on applying the map (inbound
   rules, PQ peers, DNS; `client/daemon/daemon.go:629-635`).

Up to v0.5.6 the call returned at the batch's error: no peer was added, updated or
removed and no route was touched, so the node kept its previous peer set, with peers that
had left the map or been revoked still configured, for as long as the cause lasted.

**Interop note:** the cause upstream names is a peer endpoint with an IPv6 zone
(`[fe80::1%eth0]:41820`, `[2001:db8::1%eth0]:41820`). The daemon's netlink layer refuses a
configuration that contains one (§5.5), and a coordinator up to v0.5.6 passes a zoned
address from a node's report on to its peers (`04-netmap-and-policy.md` §6.1). By the
source's account one such candidate "froze the peer configuration of every kernel node that
got it" (upstream finding #30; `server/coord/limits_test.go:577-579`). v0.5.7 closes this
in three places: the coordinator drops such addresses from reports, the client drops them
from the maps it receives (`04-netmap-and-policy.md` §12.5), and the kernel datapath leaves
such an endpoint out and no longer lets one failing entry stop the rest. A v0.5.7 client is
therefore safe with a coordinator up to v0.5.6; a kernel-datapath client up to v0.5.6 is
safe only with a coordinator that sends no zoned endpoint. The userspace datapath has no
batch: it sets its peers in one in-process call that cannot fail
(`client/datapath/userspace.go:109-118`).

### 5.8 The datapath interface (informative; changed in v0.5.7)

Both datapaths are driven through one Go interface (`Datapath`,
`client/datapath/datapath.go:38-72`). It is internal to the client; it is listed because
v0.5.7 changed two of its contracts, and a replacement client needs the same division of
work to meet §5.4.

| Call | Contract in v0.5.7 | Change |
|---|---|---|
| `Kind`, `Interface`, `Port` | `"kernel"` or `"userspace"`; OS interface name; WireGuard UDP port | — |
| `SetAddress(ip)` | assign the node's mesh address; inbound mesh traffic is admitted only to it | — |
| `SetPeers(peers)` | replace the peer set and **add** the routes to it; routes are never removed before `Close`; a peer the datapath cannot configure does not keep the others from changing; the first error is returned | up to v0.5.6: "replaces the peer set and the routes to it" (routes of vanished prefixes were deleted), and the kernel datapath stopped at the first error (§5.7) |
| `SetMeshRanges(ranges)` | route the mesh's address ranges to the interface until `Close` | **new in v0.5.7** |
| `SetEndpoint(peer, ep)` | point one peer at an endpoint without touching its sessions | — |
| `SetPSK(peer, psk, rekey)` | rotate one peer's PSK (§7.2) | — |
| `SetInbound(rules)` | replace the inbound rules; cut what they no longer allow (§9) | — |
| `Stats()` | per-peer endpoint, last handshake, byte counters | — |
| `Close()` | remove the interface, with it the routes, and the filter | — |

Per map, the daemon calls them in this order (`client/daemon/daemon.go:552-660`):
`SetAddress` (only when the address changed), `SetMeshRanges` (only when the map has at
least one acceptable range), `SetPeers`, `SetInbound`. An error from any of them is logged
and the rest of the map is still applied; after a failed `SetAddress` the address is set
again with the next map.

| | userspace (`userspace.go`) | kernel (`linux.go`) |
|---|---|---|
| `SetPeers` | hand the peer list to the device, then add routes for all allowed IPs | configure the device in one batch, entry by entry if that fails (§5.7), record the prefixes as mesh sources, then add routes for all allowed IPs |
| `SetMeshRanges` | add the routes to the TUN; "the device drops what it has no peer for" | add the routes to the WireGuard link; "the kernel refuses packets to an address no peer has (ENOKEY)" |
| route bookkeeping | a set of prefixes already routed, per datapath instance, only ever added to (`addRoutes`) | the same |
| adding a route | Linux: rtnetlink as for the kernel datapath; macOS: `/sbin/route … add` | rtnetlink `RTM_NEWROUTE` with create and replace (§5.4) |

---

## 6. Roaming (normative)

A client MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake initiation from that peer (the response is sent there)
  (`client/wgdev/device.go:482-485`),
- a valid handshake response (`client/wgdev/device.go:508`),
- an authenticated transport packet (`client/wgdev/device.go:558`).

This is standard WireGuard roaming, and v0.5.7 relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints and punched paths without touching sessions
(`client/relaynet/magicsock.go:17-22`, `client/relaynet/forwarder.go:13-18`). The kernel module does
the same natively.

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`client/daemon/daemon.go:364-374`). The PSK is
  **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until the PQ
  exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise psk2).
  Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes are retried
  every 5 s, and the queue is dropped after `RekeyAttemptTime` = 90 s
  (`client/wgdev/device.go:309-321,612-619`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange.
- A client MUST NOT configure a zero PSK for a v0.5.7 peer: the v0.5.7 peer never has one, so the
  handshake would simply fail.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:355-362`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now (`initiate(force=true)`, if an endpoint is known) | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:207-225` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/linux.go:245-249`, `client/netlink/wireguard.go:322-327` |

The established WireGuard session is not torn down when the PSK changes; it keeps running on its
existing keys until the next handshake. `rekey=true` is passed only on the PQ **initiator** side
(on the Ack); see `06-pq-psk.md` §7.

### 7.3 Fail-closed

If no PQ exchange succeeds for 10 minutes (`pq.MaxPSKAge`, `client/pq/pq.go:46`), or the peer's
static ML-KEM key changes in the map, the PQ manager installs a fresh **random** PSK
(`06-pq-psk.md` §7.4). New handshakes then fail; the current session dies at the latest after
`RejectAfterTime` (180 s) from its creation.

---

## 8. Datapath selection (per OS)

The choice is made once per tunnel start (`newSession`), from the host's addresses at that moment
(`client/daemon/daemon.go:258-262,1559-1576`):

| OS / flags | Rule | Source |
|---|---|---|
| any, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:104` |
| Linux, `subspace daemon -kernel` | **kernel** if the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/cmd/subspace/main.go:105`, `client/datapath/linux.go:26-46`, `client/netlink/client.go:163-192` |
| Linux, no flag, **behind NAT** (§5.6: no non-private global-unicast address among the first 8 local addresses) | **userspace** (new in v0.3.3; logged with the reason) | `client/daemon/daemon.go:1572-1573` |
| Linux, no flag, not behind NAT | as with `-kernel` | `client/datapath/linux.go:38-45` |
| macOS | always userspace on utun (`-kernel` has no effect) | `client/datapath/darwin.go:14-22` |
| others | unsupported | `client/datapath/other.go` |

`-userspace` and `-kernel` together are refused (`client/cmd/subspace/main.go:115-117`). The probe
needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

Rationale (informative): kernel WireGuard owns its UDP port, so the daemon can neither send nor
answer punch probes from it, and a kernel node that fell back to a relay stayed relayed. `-kernel`
is meant for hosts behind a 1:1 NAT that everyone reaches directly (cloud elastic IPs), which the
address test classifies as "behind NAT".

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/daemon.go:387`); the
coordinator stores anything other than `"kernel"`/`"userspace"` as empty
(`server/coord/nodeapi.go:334-341`). In **enrollment** (`EnrollStart.datapath`) the value is a
guess: `"kernel"` on Linux unless the rule above selects userspace (`-userspace`, or behind NAT
without `-kernel`), otherwise `"userspace"` (`client/daemon/daemon.go:983-986`).

**Interop note (mixed versions):** v0.2.x Linux nodes use the kernel datapath whenever it is
available, behind NAT or not, and cannot answer punch probes; v0.5.7 nodes behind NAT switch to
userspace after upgrading (visible as a `datapath` change in sync). None of this changes the wire
protocol between peers. v0.5.7 did not change the choice.

### 8.1 Userspace device timers (informative)

The userspace device (`client/wgdev`; protocol behaviour and timers unchanged since v0.2.1,
internal locking changed in v0.5.2, see the note at the end of this section) runs a 250 ms tick
(`client/wgdev/device.go:85,589-645`):

- Retries an initiation every `RekeyTimeout` (5 s, no jitter) while a handshake is in progress;
  gives up after `RekeyAttemptTime` (90 s) and drops queued packets.
- Initiator rekeys when its current keypair is ≥ 120 s old (on send and on tick) or after
  2^60 messages. Only the initiator of a session rekeys on time.
- Sends a keepalive (empty transport message) after receiving data but sending nothing for 10 s,
  and every `Keepalive` interval when persistent keepalive is on.
- After consuming a handshake response, sends queued packets or, if none, a keepalive so the
  responder can confirm the session (`client/wgdev/device.go:513-518`).
- Keypairs are unusable after 180 s and are dropped after 540 s (3 × `RejectAfterTime`).
- Sends cookie replies (mac2 demanded) when more than 64 initiations arrive within one second
  (`client/wgdev/device.go:688-704`).
- Not implemented (differs from wireguard-go, harmless for interop): the "no reply after
  KeepaliveTimeout + RekeyTimeout → new handshake" rule and rekey jitter.

**Fixed in v0.5.2 (userspace datapath only):** up to v0.5.1 the device kept its
session-index table under the device lock, and retiring an index with a peer locked (on a
rekey, an initiation or the tick) could deadlock against a reader of the peer statistics
(the sync loop's `observed`, the `status` op). Per upstream's account of an incident on a
v0.5.1 node (commit f8bf0bf), such a node stops reading its TUN and UDP sockets, stops
syncing and stops answering its control socket until the daemon is restarted. v0.5.2 gave
the index table its own lock
(`client/wgdev/device.go:68-76,379-398,437-441`). Nothing on the wire changed, and
kernel-datapath nodes were never affected.

---

## 9. Packet filter position (normative placement, semantics in 04)

Inbound policy is enforced **at the destination**, on decrypted packets arriving from the mesh, and
only for that direction; outbound is not restricted (only recorded for connection tracking; since
v0.5.6 the kernel datapath also drops what the node itself sends on a connection it has cut). Since
v0.3.0 new connections are admitted only to the node's own mesh address, and connections a peer
opened are cut when the rules stop allowing them (`04-netmap-and-policy.md` §13.1). v0.5.7
changes nothing in this section: the filter, the nftables table and the conntrack handling
are those of v0.5.6. When the node fails closed it applies an empty rule list
(`04-netmap-and-policy.md` §10.2), which admits nothing new and cuts what peers had opened.

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input), `output` (hook output, **since v0.5.6**)
  and `forward` (hook forward), priority **0**, policy accept. `input`:
  `iifname "subspace0" jump mesh`, then (**since v0.5.6**)
  `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop`: the mesh address
  answers only on the mesh interface and to the host itself. `output` (**since v0.5.6**):
  `oifname "subspace0" ct mark & 0x40000000 != 0x00000000 counter drop`. `forward`: from
  `subspace0`, only `ct state established,related accept`, then `counter drop` — nothing new
  is forwarded from the mesh. Chain `mesh`: (**since v0.5.6**)
  `ct mark & 0x40000000 != 0x00000000 counter drop`, then
  `ct state established,related accept`, `ct state invalid drop`,
  `ip daddr <mesh_ip4> jump allow`, `counter drop`; chain `allow`: one accept rule per allowed
  (source set, protocol, ports) — ICMP/ICMPv6 of any type is accepted from every rule's sources
  (`client/netlink/nftables.go:177-235,607-775`, `client/datapath/linux.go:306-351`; the
  rules as `nft` prints them are in `04-netmap-and-policy.md` §13.3). The table is
  replaced atomically on every map and on every mesh address change
  (`client/netlink/nftables.go:794-804`, `client/datapath/linux.go:152-169,251-268`). Right after
  the interface is created and before any map, the table is applied with **no rules and no local
  address**, so nothing new is admitted until the first map (`client/datapath/linux.go:140-144`).
  When the rules change, the conntrack entries of peer-opened connections the new rules don't
  allow are **marked** over ctnetlink (mark bit 30, `0x40000000`), and the two mark rules
  above drop their packets in both directions for as long as the entries live (**changed in
  v0.5.6, unchanged in v0.5.7**; `client/datapath/linux.go:270-304`, `client/netlink/conntrack.go:164-212`). If
  marking fails the entries are deleted instead, as v0.3.0 – v0.5.5 always did
  (`client/netlink/conntrack.go:133-162`); a deleted entry comes back with the node's own
  next packet on the connection, which is why the client marks since v0.5.6
  (`04-netmap-and-policy.md` §13.1 rule 6, §13.3).
  Note: a drop in another table (ufw, firewalld) still wins; and host ports that Docker publishes
  via DNAT are **not** reachable over the mesh on this datapath (they traverse `forward`).
- **Userspace datapath:** a stateful filter hook inside the device: outbound packets (TUN → peer)
  are recorded; inbound packets are checked **after decryption and after the cryptokey source check,
  before being written to the TUN** (`client/wgdev/device.go:575-584`,
  `client/datapath/userspace.go:51,60-66`). The datapath hands the mesh address to the filter on
  `SetAddress` (`client/datapath/userspace.go:94-102`); a new filter has no local address and no
  rules: it drops everything inbound until the address is set, and admits nothing new until the
  rules are set too (`client/filter/filter.go:88-91,345-348`).
  The rules themselves are never compiled to nftables on this datapath. **Since v0.5.6
  (Linux only):** when the mesh address is set, the datapath installs an nftables table
  `subspace` that holds one base chain, `input`, with the single rule
  `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop`, because the
  filter sees only what arrives through the TUN while Linux would answer for the address on
  any interface; the table is deleted when the datapath closes. This is best effort: if it
  cannot be installed the daemon logs a warning and runs without it
  (`client/datapath/linux.go:45,50-76,89-94`; `04-netmap-and-policy.md` §13.1 rule 9, §13.3).
  Up to v0.5.5 this datapath installed no table, and on macOS it still installs none.
  **New in v0.5.4:** when the datapath is
  opened, the filter takes over the flow table the previous daemon process saved in
  `<state>/flows.json`, if it is at most 2 minutes old, and the table is saved again when the
  datapath closes, so a daemon restart no longer cuts established connections
  (`client/datapath/userspace.go:33-35,51-59,146-156`); the same two conditions apply to the
  flows taken over, and those a peer opened pass nothing until the rules have judged them
  (`04-netmap-and-policy.md` §13.4). Also since v0.5.4, the filter admits ICMP only as the
  answer to what this node sent (`04-netmap-and-policy.md` §13.2). v0.5.4 did not change the
  kernel datapath.

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending v0.5.7 peer to filter.

---

## 10. OS DNS integration (local behavior; informative)

Mesh DNS is best effort: the tunnel works without it (`client/daemon/daemon.go:307-316`). The
stub resolver (`client/meshdns`, records from the NetMap — see `04-netmap-and-policy.md` §14) listens
at an address chosen by the DNS hook (`client/oshook/oshook.go:169-482`). Before any hook runs, the
client lowercases the domains, drops search domains that are not valid domain names, and
refuses a `mesh_domain` that is not one (`client/oshook/oshook.go:181-226`; rules in 04 §14.2).

| Host | Hook | Stub listen | Non-mesh queries |
|---|---|---|---|
| macOS | write `/etc/resolver/<mesh_domain>`: `nameserver 127.0.0.1` / `port 53530` / `timeout 2` | `127.0.0.1:53530` (+ `127.0.0.1:53` for all queries) | not sent to the stub, unless the map has `dns_upstreams` (v0.5.0): then every network service's DNS servers point at the stub (saved and restored) |
| Linux where lookups go through systemd-resolved (`resolvectl` present, and `/etc/resolv.conf` names `127.0.0.53`/`127.0.0.54` or nsswitch `hosts:` lists `resolve` before `dns`) | `resolvectl dns IF 127.0.0.1:53530`; `resolvectl domain IF ~<mesh_domain> <search…>`; `resolvectl default-route IF false`; removal `resolvectl revert IF` | `127.0.0.1:53530` | not sent to the stub, unless the map has `dns_upstreams` (v0.5.0): then routing domain `~.` and `default-route true` |
| Linux otherwise (including systemd-resolved in "uplink" mode) | rewrite `/etc/resolv.conf` in place (through a symlink if it is one) with a first line `# Managed by subspace …`, `nameserver 127.77.0.53`, other lines kept, a merged `search` line; original saved to `<state>/resolv.conf.orig` and restored on down | `127.77.0.53:53` | forwarded by the stub: to `dns_upstreams` first when the map has them (v0.5.0), then to the original nameservers (port 53) |

The hook is (re)installed when `mesh_domain`, `search_domains` or `dns_upstreams` change
(`client/daemon/daemon.go:479-484`), and every **2 s** the client
checks that a managed `resolv.conf` hasn't been overwritten and re-applies it; overwrites in the first
minute after the tunnel comes up are expected and not counted (`client/daemon/daemon.go:636-659,1516-1557`).

**Failing closed (changed in v0.5.7).** When the map being applied has a lease that is over,
which is the case for the closed map of `04-netmap-and-policy.md` §10.2, the stub is given
the mesh domain and no records (`client/daemon/daemon.go:636-645`): every name in the mesh
domain answers NXDOMAIN and is not forwarded. The hook stays installed, because the closed
map keeps `mesh_domain`, `search_domains` and `dns_upstreams`, so the system goes on
sending those names to the stub. Since v0.5.7 this also holds from the start of a session
whose cached map has expired: the closed map made from it installs the hook before the
first sync. Up to v0.5.6 the stub kept answering with the expired map's records, and a
session that started from an expired cached map had no hook until its first map
(`04-netmap-and-policy.md` §14.4).

The forwarding order, local-only names, the 30 s pause after unreachable fallbacks, the TCP
listener and crash recovery are specified in 04 §14.2–§14.3.
(v0.2.1 checked every 30 s and treated a `resolv.conf` symlink into `/run/systemd/resolve/` as
"resolved active".)

---

## 11. Lifecycle (informative)

Bring-up order (`client/daemon/daemon.go:251-335`): choose the datapath (§8) → open it (interface,
port, MTU, and a filter that is empty or, on the userspace datapath since v0.5.4, holds the flows
the previous daemon process saved, §9) → open the PQ socket on port+1 and give it the WireGuard
identity → relays
→ control client (coordinator authenticated by the pinned mesh root, `03-node-api.md`) → DNS
stub/hook → apply the cached NetMap if it verifies: as it is while its lease is valid, and
(**changed in v0.5.7**) as the closed map made from it when its lease is over, which gives
the interface its address, the routes for the mesh ranges and the stub its domain before
the first sync (`client/daemon/daemon.go:317-328`; `04-netmap-and-policy.md` §10.2; up to
v0.5.6 an expired cached map was not applied) → start sync/maintenance (with the
2 s DNS watch)/path/sshd loops. Tear-down (`client/daemon/daemon.go:230-249`): relays, forwarder, PQ,
sshd, DNS hook, then the datapath (kernel: delete the link, then the table, in this order
since v0.5.6; userspace, since v0.5.4: write
the filter's flows to `<state>/flows.json`, which `down` and `logout` then remove,
`client/daemon/daemon.go:1067-1087`, and on Linux, since v0.5.6, delete the guard-only table).
The routes of §5.4 go with the interface; since v0.5.7 nothing removes them earlier.

---

## 12. Docs vs code

- Note: `docs/spec.md` §2 (open question) leans toward PQ messages "on the same port, with its own
  message type"; v0.5.7 uses a **separate port, wg_port + 1**, on both datapaths.
- Note: `docs/spec.md` §1a says the macOS daemon watches `PF_ROUTE` events and rebinds its socket on
  sleep/wake; no such code exists in v0.5.7 (no route-socket use in `client/`).
- Note: `docs/spec.md` §2 says on failure "the tunnel keeps the last good PSK until it expires,
  then tears down"; v0.5.7 does not remove the peer or interface — it installs a random PSK after
  10 minutes without a successful exchange (`06-pq-psk.md` §7.4).
- Note: `docs/spec.md` §1a describes the Linux TUN fallback as used "when the `wireguard` module
  can't be loaded"; §2 (updated) adds the behind-NAT default. Both match the code (§8); the address
  test treats a host with only private addresses behind a 1:1 NAT (e.g. EC2 with an elastic IP) as
  behind NAT, hence the `-kernel` override.
- Note: `docs/spec.md` §1a's platform table and §4 give Linux on the TUN fallback a "userspace
  filter" and nftables to kernel WireGuard only. Since v0.5.6 the userspace datapath on Linux
  also installs an nftables table, for the one guard rule of §9; the conntrack mark and the
  `output` chain of the kernel datapath are not in `docs/spec.md` either (v0.5.7 did not add
  them).
- Note: `docs/spec.md` §0 gained a paragraph on failing closed in v0.5.7. It says routes to
  peers are never removed "before `subspace down`"; in the code they go whenever the
  datapath closes, which is also on `logout`, when the daemon exits and when it
  re-executes after an update (§3, §5.4). Acceptance check 10 of `docs/spec.md` §1a
  ("`subspace down` and uninstall leave no routes … behind") still holds: the routes go
  with the interface.
- Note: the `Datapath` interface's comment says a peer "the datapath can't configure
  doesn't keep the others from changing" for `SetPeers` in general
  (`client/datapath/datapath.go:49-54`); only the kernel datapath has a per-peer path
  (§5.7), the userspace device's peer update cannot fail.

## 13. Open questions

- How v0.1.x clients configure their datapath is not visible in this snapshot; this document only
  describes this release. `pq_port = wg_port + 1` in v0.1.4 was verified against tag `v0.1.4`
  (`client/daemon/daemon.go` there, outside the snapshot); its WireGuard implementation was not
  re-checked.
- The kernel interop script (`core/xref/interop/kernel.sh`) was not re-run for this document.
- The datapath choice is not revisited while the tunnel is up: a Linux host that gains or loses a
  public address keeps its datapath until the next tunnel start.
- What the sender of a packet sees when the Linux WireGuard module has no peer for the
  destination (§5.4) is taken from upstream's comment (`ENOKEY`); it was not observed for
  this document, nor was what macOS `route add` does when the host already has a route for
  a mesh range (on Linux the route is replaced, §5.4).
- The routes of §5.4 use the host's ordinary longest-prefix routing. A more specific route
  that the host has for part of a mesh range (another interface inside `mesh_cidr`) is not
  touched by v0.5.7; whether traffic to such addresses is meant to stay out of the tunnel is
  not stated upstream.
