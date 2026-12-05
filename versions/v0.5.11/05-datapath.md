<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.5.11)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.5.11 **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath (including the NAT-driven choice on Linux), routes, packet-filter placement and
DNS integration. The post-quantum PSK exchange that feeds the WireGuard PSK slot is specified in
`06-pq-psk.md`; relay paths, hole punching and path selection in `07-relay-protocol.md`;
inbound-rule semantics in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to the v0.5.11 source snapshot (commit 133602a).

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.5.11 client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-pq-psk.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; a v0.5.11 peer uses
   a random placeholder, so no handshake can succeed before the exchange completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (v0.5.11 always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present) — standard cryptokey routing — §5.3.
6. Enforce inbound policy at the destination on decrypted traffic, admitting new connections only
   to its own mesh address (`04-netmap-and-policy.md` §13) — §9.
7. Roam: update a peer's endpoint to the source address of any authenticated handshake or
   transport message from it (standard WireGuard behavior) — §6.

Requirements that security fixes since v0.5.0 added for a client (each is detailed where cited;
the wire formats are unchanged by all of them):

8. Route the mesh's address ranges (`mesh_ranges`) to the tunnel for as long as the tunnel is up,
   including while failed closed, and never remove a peer route before the interface goes, so that
   traffic for a mesh address never leaves in clear by another route (v0.5.7) — §5.4.
9. Hold every address a map names to those ranges, and the ranges to private address space
   (v0.5.8) — §5.2.
10. When a peer's PSK ends without a successor (fail-closed, or the peer's static ML-KEM key
    changed), end the WireGuard sessions agreed under it at once (v0.5.8) — §7.3.
11. Keep the node's mesh address unreachable from the host's other interfaces (v0.5.6; reported
    since v0.5.8) — §9.1.
12. Take a datagram that arrived through a relay only for the peer the relay path stands for, and
    never accept a datagram from the network whose source is a relay-path address (v0.5.8) — §2.4.
13. Count only initiations with a valid mac1 towards "under load", and answer a cookie reply by
    re-sending the same initiation with mac2, not a new one (v0.5.8) — §2.4.
14. Judge the age of sessions, PSKs and the map's lease by the wall clock as well as the monotonic
    clock, so a sleep doesn't extend them (v0.5.8) — §11.1.
15. Never use a peer endpoint candidate in the relay path prefix `fd73:7562:7370::/48`, in
    `0.0.0.0/8` or equal to `255.255.255.255` (v0.5.11) — §5.5.
16. On a datapath where relayed datagrams reach the WireGuard engine through a per-peer socket
    (kernel WireGuard), pass a relayed datagram only if it is the named peer's: an initiation that
    decrypts to that peer's key, or a message carrying a receiver index sent to that peer
    (v0.5.11) — §4.2.
17. Leave out every peer whose mesh address is held by another peer or by this node (v0.5.11,
    SHOULD) — §5.1.
18. Under load, bound the DH work initiations with a valid mac2 can cause per source, and don't
    redo the work for an initiation repeated byte for byte from the same source (v0.5.11,
    SHOULD) — §2.4. Kernel datapath: put the filter back promptly when another program removes it
    (v0.5.11, SHOULD) — §9.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics, the Linux datapath choice) is local behavior; it is listed so a replacement client
behaves the same on the host, but it does not affect the wire.

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.5.11 implements the WireGuard protocol as in the WireGuard whitepaper (rev. e2da747), without
extensions or modified constants. `core/wireguard` changed since v0.5.0 only in ways that leave
the wire format as it was: transport padding stops at the MTU (below), key material is kept on
the stack and wiped, sessions can be wiped, and helpers were added for the cookie handling of §2.4.

| Item | Value | Source |
|---|---|---|
| Noise construction | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | `core/wireguard/noise.go:26` |
| Identifier | `WireGuard v1 zx2c4 Jason@zx2c4.com` | `core/wireguard/noise.go:27` |
| mac1 label / cookie label | `mac1----` / `cookie--` | `core/wireguard/noise.go:28-29` |
| Message types | 1 Initiation (148 B), 2 Response (92 B), 3 Cookie Reply (64 B), 4 Transport (≥ 32 B) | `core/wireguard/handshake.go:19-29` |
| Transport padding | plaintext padded to a multiple of 16 bytes, but never past the tunnel MTU (v0.5.8; the rule of the Linux and Go implementations) | `core/wireguard/keypair.go:127-142` |
| Replay window | 128 × 64-bit words ((128−1)·64 = 8128 packets) | `core/wireguard/keypair.go:212-215` |
| Initiation flood limit | ≥ 20 ms between accepted initiations per peer (`HandshakeInitiationRate = 1s/50`) | `core/wireguard/noise.go:51`, `core/wireguard/handshake.go:311` |
| Timestamp | TAI64N, must strictly increase per peer | `core/wireguard/handshake.go:242,307` |

Timer constants (whitepaper §6.1) used by the userspace device (`core/wireguard/noise.go:33-41`):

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

**Padding and the MTU (v0.5.8).** With the interface MTU of 1280 (§3), a multiple of 16, every
transport message a v0.5.11 node sends for a packet of at most 1280 bytes still has a plaintext
that is a multiple of 16 bytes. Until v0.5.7 a full 1420-byte packet was padded to 1424. A
receiver MUST take the packet's real length from its IP header and SHOULD NOT require the padded
length to be a multiple of 16 (the v0.5.11 device doesn't: `client/wgdev/device.go:1544-1560`).

### 2.2 Interoperability evidence (informative)

`core/xref` (a CI-only module, `core/xref/doc.go`, unchanged since v0.5.0) runs the engine against
reference implementations:

- **wireguard-go** (`golang.zx2c4.com/wireguard`, `core/xref/go.mod`): handshake + ICMP echo in both
  directions, with and without a PSK, plus a negative control that a mismatched PSK does not
  complete a handshake (`core/xref/wireguardgo_test.go:85,97,137`). These tests pass on the
  snapshot (re-run for this document against the v0.5.11 tree: `go test -run WireguardGo ./core/xref` → ok).
- **Linux kernel WireGuard** (`core/xref/interop/kernel.sh`, run in a privileged container by
  `core/xref/interop/docker.sh`): public-key derivation matches `wg pubkey`, both initiation
  directions with/without PSK, and the mismatched-PSK negative control. (Not re-run for this
  document.)

Consequently a client MAY use the Linux kernel module, wireguard-go, or any other conformant
WireGuard implementation as its datapath, as long as it can set per-peer PSKs at runtime and end
a peer's sessions on demand (§7.3). The v0.5.11 Linux client itself uses the kernel module when it
has a public address and the module is available, and the userspace engine otherwise (§8).

### 2.3 Keys

- The node's WireGuard private key is a 32-byte X25519 scalar, clamped as usual
  (`core/wireguard/keys.go:46-49`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go:491`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:84-86`).
- **Since v0.3.0** the same WireGuard key pair also keys two non-WireGuard MACs: the PQ Init
  authentication (`06-pq-psk.md`) and the punch-probe MAC (`07-relay-protocol.md`), both from the
  X25519 static-static secret of the two nodes' WireGuard keys (`client/daemon/wiring.go:179,207`).
  WireGuard itself is unaffected.
- *(informative, v0.5.8)* Private and pre-shared keys print as `(private key)` / `(preshared key)`
  under every `fmt` verb and in `log/slog` (`core/wireguard/keys.go:82-95`). A replacement client
  SHOULD likewise never log a PSK.

### 2.4 Handshake handling in the userspace device (v0.5.8)

These rules are what a v0.5.11 node does with handshake messages. They stay within the WireGuard
protocol; a from-scratch client that runs its own WireGuard engine MUST implement the ones marked
MUST to be as robust as upstream, and every client must tolerate a peer that behaves this way.

- **What counts as load.** An initiation is looked at only if its mac1 is valid for this node's
  public key; anything else is dropped before it is counted. More than 64 such initiations within
  one second put the device under load, and it then demands a valid mac2 (cookie reply otherwise)
  (`client/wgdev/device.go:1067-1108,1562-1579`, `core/wireguard/handshake.go:471-486`). Until v0.5.7
  every datagram whose first byte was 1 counted. A client MUST NOT count messages without a valid
  mac1.
- **Initiations with a valid mac2 are budgeted under load (v0.5.11).** A valid mac2 proves the
  source address, not an honest sender. While under load, an initiation that passed the mac2
  check is worked on only if its source has a token — per IPv4 address, per IPv6 /64, per relay
  path address — burst 5, then 20 a second, and the device as a whole has one: burst 100, then
  1000 a second. At most 4096 sources are tracked; when the table is full, sources idle for the
  time their bucket takes to refill are forgotten, and a new source is refused if none are
  (`client/wgdev/device.go:241-256,972-1012,1109-1113`). An honest peer sends an initiation every
  few seconds at most and never meets these limits. A client SHOULD bound DH work per source in
  a similar way.
- **Repeated initiations are dropped (v0.5.11).** An initiation identical to one already worked on
  from the same source address and port (same mac1, which covers the whole message before it) is
  dropped without the DH work, loaded or not; the device remembers the last 4096. The initiation
  re-sent with a mac2 after a cookie reply is not affected, because one that drew a cookie reply
  was never worked on and so is not remembered (`client/wgdev/device.go:1014-1036,1114-1116`).
  Such a repeat could only fail (stale timestamp) or be refused as a replay; a client MAY do the
  same.
- **Handshake messages don't hold up transport data (v0.5.11).** Initiations and responses of
  the right sizes go to a queue of 1024 served by a goroutine of their own; a message that finds
  the queue full is dropped, as a lost datagram would be. Cookie replies and transport data stay
  on the socket reader (`client/wgdev/device.go:926-970`). Before, a flood of initiations delayed
  every peer's packets. Not observable on the wire except as handshake messages dropped under
  overload, which WireGuard's retries cover.
- **Answering a cookie reply.** On a valid cookie reply to the initiation in flight, the device
  sends **that same initiation again at once with mac2 filled in**, once per initiation; a second
  cookie reply waits for the retry timer (`client/wgdev/device.go:1227-1247`,
  `core/wireguard/handshake.go:577-593`). It does not create a new initiation: the response to
  either copy completes the handshake, so a forged cookie reply (anyone who saw the initiation and
  knows the responder's public key can make one) costs one datagram and cannot stop the handshake.
  A client MUST NOT abandon the handshake state of an initiation because a cookie reply arrived.
  **Interop note:** the responder sees the re-sent initiation as a replay of the first (same
  timestamp) if it already consumed the first; that is expected and harmless.
- **Retries.** An initiation is retried `RekeyTimeout` (5 s) plus a random time after the last
  one. The random part is below 334 ms for the first retry and doubles with each further retry of
  the same handshake, up to three doublings (below 2.672 s)
  (`client/wgdev/device.go:218-219,839-882`). This separates two nodes whose initiations crossed
  (each drops its own handshake for the other's). Up to v0.5.7 the retry came at exactly 5 s.
- **A new PSK's handshake keeps its distance.** `SetPSK(rekey=true)` starts a handshake at once
  unless an initiation went to the peer less than 50 ms ago (a responder refuses two within
  20 ms); then it starts when the 50 ms have passed, unless a session was made meanwhile
  (`client/wgdev/device.go:223,545-573`).
- **Relay paths name one peer.** A datagram whose source is a relay-path address (a peer's virtual
  address, or a punched address that relayed datagrams are being labelled with for the moment,
  §4.2) is accepted — as an initiation, a response or transport data — only for the peer that
  address stands for; the endpoint is moved only then
  (`client/wgdev/device.go:1051-1057,1078-1084,1119-1128,1174,1265`, `client/daemon/wiring.go:58-78`).
  A relay names the sender of what it delivers, and must not be able to move one peer's endpoint
  to another peer's relay path. Datagrams that arrive **on the socket** with a virtual source
  address are dropped (`client/relaynet/magicsock.go:207-209`). A client that represents relay
  paths as endpoints MUST apply the same rule.
- **Answers through a relay are paced.** Handshake responses and cookie replies that go back
  through a relay are limited per peer to a burst of 3, then one a second
  (`client/wgdev/device.go:235-236,1061-1065,1088-1108,1136-1138`); an initiation from a relay path that
  stands for no current peer is dropped unanswered. Direct answers are not limited beyond
  WireGuard's own rules.
- **Sessions made across a drop are discarded.** A handshake that was in progress when the peer's
  sessions were dropped (§7.3) installs nothing: its session, agreed under the PSK that ended, is
  wiped (`client/wgdev/device.go:521-530,1147-1152,1190-1196`).

---

## 3. Interface (local behavior)

| Platform | Datapath | Interface name | Source |
|---|---|---|---|
| Linux, kernel WireGuard | kernel `wireguard` link | `subspace0` | `client/datapath/linux.go:12-14` |
| Linux, userspace (behind NAT, `-userspace`, or kernel unavailable) | TUN (`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`) | `subspace0` | `client/datapath/kernel.go:57-73`, `client/tun/tun_linux.go:14-37` |
| macOS | utun control socket | `utunN` (next free unit, chosen by the kernel) | `client/datapath/darwin.go:21-31`, `client/tun/tun_darwin.go` |
| other OS | — | unsupported: `datapath: unsupported platform` | `client/datapath/other.go:10` |

- On Linux kernel mode, if `subspace0` already exists (`EEXIST`, a leftover from an unclean exit)
  it is deleted and recreated (`client/datapath/kernel.go:196-205`). The link is configured with the
  private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/kernel.go:206-211`). If a later step of kernel setup fails (the link won't
  come up, the nftables table is refused), the link and table are removed and the userspace
  datapath is opened on the same netlink client (`client/datapath/kernel.go:57-73,214-222`; until
  v0.5.7 that fallback was handed a closed client and no tunnel came up).
- **MTU is 1280** on every platform since v0.5.8 (`wireguard.DefaultMTU`,
  `core/wireguard/noise.go:43-48`; set at `client/datapath/kernel.go:126-131`,
  `client/datapath/darwin.go:84-86`), then the link is set up. It was **1420** up to v0.5.7. 1280
  makes a full packet one datagram through a relay and over an IPv6 or small-MTU underlay:
  1280 + 32 (transport message) + 77 (relay Data frame) + 48 (IPv6, UDP) = 1437. A replacement
  client SHOULD use 1280. **Interop note:** the MTU is not negotiated and not carried in any
  message; nodes on v0.5.7 or earlier still send inner packets of up to 1420 bytes, which a
  v0.5.11 node decrypts and writes to its TUN as they are. Relayed WireGuard datagrams are capped
  at 1500 bytes of payload (`relayproto.MaxPayload`, `core/relayproto/relayproto.go:91-93`;
  `07-relay-protocol.md` §3.7); a client with an MTU above 1468 SHOULD NOT be used, because
  full-size packets sent through a relay are silently dropped as malformed.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:117-150`). This is local only. The utun's
  descriptor is close-on-exec since v0.5.8 (`client/tun/tun_darwin.go:59-72`).
- `Close` removes the interface (kernel: link first, then the nftables table; userspace on Linux:
  the guard table of §9.1; macOS: utun disappears with the socket, taking its routes)
  (`client/datapath/kernel.go:133-138,650-667`, `client/datapath/darwin.go:88-89`).
  Conntrack entries are not flushed on close.

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:277` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:107`, `client/daemon/daemon.go:178-180` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/wiring.go:202` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket | `client/datapath/userspace.go:95`, `client/daemon/wiring.go:202`, `client/pq/pq.go:269,1036` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error). Since v0.5.8 a tunnel
  start that failed is tried again after a wait that doubles (§11.2); up to v0.5.7 it was tried once.
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (up to 8 local addresses with the WireGuard port, default-route address
  first), `datapath` (`"kernel"` or `"userspace"`), `client_version`, its session token `instance`
  (v0.5.8, §7.4) and — on the userspace datapath only — the relay-observed `mapped` addresses and
  `nat` classification (`client/daemon/sync.go:152-172`, `client/daemon/daemon.go:820-837`). Field
  definitions are in `03-node-api.md`.
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-pq-psk.md` §6.3, §7.2). Do not use port 65535.
- A peer's PQ addresses are, in this order: each of the peer's usable endpoint candidates (§5.5)
  with the port replaced by `peer.pq_port` (none if `pq_port == 0`), then the peer's relay path
  (its virtual address, port 2). The relay path is always last (v0.5.8; it was first before, see
  `06-pq-psk.md`) (`client/daemon/apply.go:143-153,399-400`).
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). v0.5.11 does not open them itself (the nftables table only
  concerns traffic of the mesh interface and the mesh address, §9).

### 4.2 Socket sharing (informative, but determines what arrives on the WireGuard port)

- **Userspace datapath:** the WireGuard UDP socket is wrapped by `relaynet.Sock`
  (`client/daemon/wiring.go:178-184`, `client/relaynet/magicsock.go:27-33`). The same port also
  carries relay control frames, echo (STUN-like) requests and punch/punch-ack probes; datagrams that
  `relayproto.IsFrame` recognizes are diverted before WireGuard sees them
  (`client/relaynet/magicsock.go:201-215`). Relayed WireGuard datagrams are delivered to the device as
  if they came from a per-peer *virtual address* in `fd73:7562:7370::/48`, port 1 (port 2 is the
  peer's PQ relay path) (`client/relaynet/paths.go:77-86,251-263`) — or, for **15 s** after the path
  selector switched the peer to a punched direct address, from that address (`punchHold`,
  `client/relaynet/paths.go:27,1000-1023`), so that WireGuard roaming does not move the peer back to
  the relay before the switch sticks. While an address is used so, datagrams from it are taken for
  that peer only (§2.4; `client/relaynet/paths.go:1054-1089`).
  Writes to a virtual address go to the relay; when the path selector is trying a direct path, a
  copy of the same datagram also goes to that direct address (v0.5.8)
  (`client/relaynet/magicsock.go:482-510`).
  Deliveries from keys that are not current peers are dropped (`client/daemon/wiring.go:270-273`).
  Wire formats are in `07-relay-protocol.md`.
- **Kernel datapath:** the kernel owns the WireGuard socket. A relayed peer's kernel endpoint is a
  per-peer loopback socket `127.0.0.1:<ephemeral>` owned by the daemon (`relaynet.Forwarder`,
  `client/relaynet/forwarder.go:17-71,151-187`); deliveries from non-peers open no socket
  (`client/relaynet/forwarder.go:190-201`). There is no endpoint discovery and no punch answering on
  the WireGuard port in kernel mode — which is why Linux nodes behind NAT default to the userspace
  datapath (§8).
  **Attribution (v0.5.11).** The kernel takes a session's packets from whichever socket they come
  from and moves the peer's endpoint there, so the forwarder checks the relay's word before the
  kernel sees a relayed datagram, which it otherwise drops
  (`client/relaynet/forwarder.go:84-148,199-201`, `client/daemon/wiring.go:290`):
  - an initiation must decrypt (with this node's static key) to the static key of the peer the
    relay named; these checks are limited per peer to a burst of 10, then 5 a second;
  - a response, cookie reply or transport message must carry a receiver index that the kernel
    sent, as the sender index of an initiation or response, to that same peer through this
    forwarder (the last 48 per peer are remembered).

  A session made over a direct path has indexes the forwarder never saw: when the peer moves to a
  relay, its packets are dropped until either side handshakes again through the relay (WireGuard
  does so within about 15 s of getting no answer). This is the kernel-datapath form of the rule in
  §2.4 that a relay path names one peer; a client MUST NOT let a relay attribute a datagram to a
  peer other than the one whose keys it belongs to.
- The PQ exchange always has its own socket on `wg_port + 1`, in both datapaths
  (`client/pq/pq.go:6-9`).

A from-scratch client MUST therefore be prepared for a v0.5.11 peer to send it, on its WireGuard
port, only standard WireGuard messages (types 1–4) — relay/punch frames are sent only to relays and
to peers' WireGuard ports during hole punching (`07-relay-protocol.md` specifies those and how to
answer a punch).

**Interop note (punching across versions):** since v0.3.0 punch probes and acks are authenticated
(MAC keyed from the two WireGuard keys) and a v0.5.11 node answers only authenticated probes from
current peers (`client/relaynet/magicsock.go:225-304`). v0.2.x nodes send unauthenticated probes
and do not understand the new format, so hole punching never succeeds between a v0.5.11 node and a
v0.2.x node; they use plain direct candidates (WireGuard handshakes) or relays. Since v0.5.8 a node
sends the tagged probe form (Punch2) to peers known to speak it and the old form to all others, and
no longer answers the old form from a peer known to speak Punch2. Up to v0.5.10 "known" meant a
`client_version` in the map that is a release ≥ v0.5.8; from v0.5.11 it is the peer's `caps`
(`punch2`) when any peer in the map carries caps, and `client_version` only otherwise
(`client/daemon/apply.go:100-132,389`, `client/relaynet/magicsock.go:230-243,424-468`;
`07-relay-protocol.md` §10.1, `04-netmap-and-policy.md` for `caps`).

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap the client accepts (`client/daemon/apply.go:235-537`;
maps older than the current one are ignored, `04-netmap-and-policy.md` §10):

- If the map's lease is over or `quarantined` is true, **no peers** are configured (all WireGuard
  peers removed; PQ peers and relay tickets cleared). The node's address, the mesh ranges' routes
  and the DNS setup stay (§5.4; `client/daemon/apply.go:246-248,332,434-438`,
  `client/daemon/daemon.go:745-751`).
  The lease is over when **either** clock says so: the wall clock reached `lease_expires`, or as
  much time as the lease had left when the map arrived has passed (v0.5.8; a wall clock set back
  no longer keeps a lapsed lease alive) (`client/daemon/apply.go:217-219`). The maintenance loop
  sets a timer for that moment instead of checking every 30 s, and a wake from sleep checks at once
  (`client/daemon/maintain.go:76-77,133-136`, `client/daemon/netwatch.go:170`).
- Otherwise one WireGuard peer per entry of `peers[]` that has at least one mesh address inside the
  map's `mesh_ranges` (§5.2), keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their cached PSKs and their sessions, whose
  keys are overwritten (`client/daemon/apply.go:403-407`, `client/datapath/kernel.go:381-392`,
  `client/wgdev/device.go:487-502`). Their routes stay (§5.4).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/kernel.go:331-341`, `client/wgdev/device.go:450-474`).
- **A step that fails is retried (v0.5.8).** Setting the address, routing the ranges, configuring
  the peers, the filter or the DNS hook each report failure; the map is applied again after 2 s,
  doubling up to 5 minutes (30 s while failed closed), and the failure is shown in status
  (`client/daemon/apply.go:20-28,541-570`). One peer the kernel refuses no longer keeps the others
  (in particular removals) from applying: on failure the kernel datapath applies each peer change
  singly, and it removes the peers it configured even when the device can't be read
  (`client/datapath/kernel.go:342-434`). A client MUST NOT leave a removed peer configured because
  an unrelated peer update failed.

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).
Since v0.5.8 the coordinator may send such a peer with its keys and mesh addresses only — no
endpoints, no `pq_port`, no tranche, no version (`04 §5.2`). The client then
gives it the relay path as its endpoint until the peer's own handshake shows where it is, lets any
relay carry it, and speaks the pre-v0.5.8 forms to it unless the map gives the peer `caps`
(v0.5.11: a v0.5.11 coordinator gives a bare entry both caps, so a v0.5.11 client uses the v0.5.8
forms with it) (`client/daemon/apply.go:382-400`).

**Peers that share a mesh address are left out (v0.5.11).** A mesh address belongs to one node. If
a map gives the same mesh address (IPv4 or IPv6) to two peers, or to a peer and this node, every
peer holding it is left out of the peer set — not configured on the datapath, no PQ exchange, no
relay path — and the map's other peers are applied as usual. The client logs it once per set and
shows it in status as a map error (`client/daemon/apply.go:311-331,352-355,466-484`). The datapaths
would otherwise disagree on where packets to the address go (the kernel picks the last peer, the
userspace device the first), and packets from it could not be told apart. A coordinator never
sends such a map; a client SHOULD refuse such peers the same way.

### 5.2 Mesh addressing

- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace) (`client/datapath/kernel.go:92-99`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:56-63`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/apply.go:263-273`). The previous address is not removed from
  the interface, but since v0.3.0 the inbound filter admits traffic only to the new address and
  cuts connections to the old one (`client/datapath/kernel.go:285-300`,
  `client/datapath/userspace.go:126-134`; §9).
- **Addresses are held to the mesh's ranges (v0.5.8).** The client keeps of the map's `mesh_ranges`
  (v0.5.7; `core/api/api.go:302-307`) at most the first 8 that are canonical (no host bits), no
  wider than a /8, and wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
  (`client/daemon/daemon.go:753-772`; v0.5.7 looked only at a range's first address, so e.g.
  `192.168.0.0/13` passed). Then, since v0.5.8:
  - `self.mesh_ip4` outside those ranges is **not assigned**;
  - a peer's `mesh_ip4` / `mesh_ip6` outside them is left out of its allowed IPs, and a peer with
    no address left is **not a peer** (no WireGuard peer, no PQ exchange, no path selection);
  - each such address is named in the status error and logged once per set
    (`client/daemon/apply.go:254-273,339-351,465-474`).

  A client MUST apply the same checks: every address in a map becomes a route into the tunnel, and
  one outside the mesh would take traffic that was never the mesh's. A coordinator MUST send
  `mesh_ranges` that pass them and cover every address it assigns.
  **Interop note:** a map with no usable `mesh_ranges` — from a coordinator older than v0.5.7,
  which doesn't send the field, or from a deployment whose `mesh_cidr` is not private or is wider
  than a /8 — leaves a v0.5.8+ client with **no address and no peers**. Upgrade the coordinator
  before the clients (as always), and keep `mesh_cidr` within private space.
- Since v0.5.7 the mesh ranges themselves are routed to the tunnel (§5.4); before, only per-peer
  host routes were installed.
- **Interop note (IPv6):** the coordinator still never assigns `mesh_ip6` (`04-netmap-and-policy.md`
  §1). v0.5.11 shows `self.mesh_ip6` in `subspace status` (`mesh_ip6`) if a map carries one
  (`client/daemon/daemon.go:1379-1381`) but still never assigns it to the interface (the only
  datapath use of `MeshIP6` is the peer AllowedIPs, `client/daemon/apply.go:340-348`), even though
  it installs `/128` routes to peers' `mesh_ip6`. Traffic a v0.5.11 node sends to a peer's
  `mesh_ip6` therefore leaves with a non-mesh IPv6 source address and is dropped by the receiver's
  cryptokey routing check; and since v0.3.0 a node's inbound filter admits nothing new to any
  address but its `mesh_ip4`, so IPv6 sent *to* it is dropped as well. In practice **mesh IPv6 does
  not work with v0.5.11 nodes in either direction**; mesh traffic is IPv4. A from-scratch client
  MUST NOT rely on IPv6 to or from a v0.5.11 node.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present, each only if it lies
in the mesh's ranges (§5.2) (`client/daemon/apply.go:339-348`). Nothing wider (no subnet routes,
no exit node). Kernel peers are configured with *replace allowed IPs*
(`client/datapath/kernel.go:364-365`).

Receive side (userspace device): a decrypted packet whose inner source is not in the sending peer's
allowed IPs is dropped (`client/wgdev/device.go:1348-1353`); the kernel does the same. Send side:
outgoing packets are routed to the peer whose allowed IPs contain the destination, single
addresses by exact match and anything else longest prefix first (`client/wgdev/device.go:760-773`).

A client MUST send mesh traffic to a v0.5.11 peer with its own `mesh_ip4` as the inner IPv4 source
and the peer's `mesh_ip4` as the destination; anything else is dropped.

**No peer for a mesh address (v0.5.8, userspace device).** Because the whole mesh range is routed
into the tunnel, the OS hands the device packets for mesh addresses no peer has. Once the device
has been given its first peer set, it answers such a packet with an ICMP error written back to the
TUN, so the connection fails at once instead of timing out: IPv4 destination unreachable, **type 3
code 1** (host unreachable), quoting at most 548 bytes of the packet; IPv6 **type 1 code 3**
(address unreachable), quoting at most 1232 bytes. The error's source address is the packet's
destination. At most 10 a second in all (burst 10). No error is sent about an ICMP/ICMPv6 message
other than an echo request (for IPv6 also when it sits behind extension headers), a non-first
fragment, or a packet from or to an unspecified, loopback (IPv4 source), multicast or broadcast
address (`client/wgdev/icmp.go:15-125`, `client/wgdev/device.go:237-239,748-752`). The kernel
datapath refuses such packets itself (`ENOKEY`). This never reaches the wire.

### 5.4 Routes (local behavior; the "never in clear" rule is normative)

Routes through the mesh interface (`client/datapath/datapath.go:181-221`):

- one per allowed-IP prefix of every peer (`client/datapath/kernel.go:433`,
  `client/datapath/userspace.go:145-154`);
- since v0.5.7, one per mesh range (`SetMeshRanges`; `client/daemon/apply.go:274-279`,
  `client/datapath/kernel.go:436-440`, `client/datapath/userspace.go:156-160`).

**Routes are only ever added (v0.5.7).** Nothing removes a route before the interface goes: not a
peer leaving the map, not the lease running out, not quarantine. Traffic for a mesh address the
node has no peer for is dropped in the tunnel (kernel: `ENOKEY`; userspace: the ICMP error of
§5.3) instead of following the system's other routes. Up to v0.5.6 the routes went with the peers,
so a node that failed closed sent mesh-addressed traffic out by its default route. A client MUST
keep the mesh's ranges routed to its tunnel interface for as long as the interface exists,
whatever the state of its map, and MUST drop there what it has no peer for.

A route that couldn't be added is remembered, retried with the next list and with the apply retry
of §5.1, and shown in status (`route_errors`; `client/datapath/datapath.go:125-153,223-242`,
`client/daemon/daemon.go:1246,1319-1324`; `12 §12.2.5`).

- Linux (both datapaths): main table (254), `RTPROT_STATIC`, scope **link** for IPv4 and universe
  for IPv6, unicast, output interface = mesh interface, no metric (`client/netlink/link.go:346-378`).
  Added with create|replace.
- macOS: `/sbin/route -q -n add -inet|-inet6 <prefix> -interface utunN`
  (`client/datapath/darwin.go:76-82`).
- No default route, no policy routing, no fwmark.

### 5.5 Endpoints (initial)

A peer's endpoint candidates are the map's `peer.endpoints` after dropping what can't be an
underlay address: invalid entries, port 0, addresses with a zone, unspecified, multicast, loopback
and link-local addresses, **and any address inside the mesh's ranges** (it would loop into the
tunnel); IPv4-mapped addresses are unmapped and duplicates removed (v0.5.7). From v0.5.11 also
dropped: addresses in the relay path prefix `fd73:7562:7370::/48` (the virtual addresses that
stand for a peer through a relay, §4.2; a peer listing one could have this node send its traffic
for that peer to another peer's relay path), `0.0.0.0/8` and `255.255.255.255`
(`client/daemon/daemon.go:774-806`; the path selector drops relay path addresses from candidates
too, `client/relaynet/paths.go:378-388`). A client MUST NOT use a candidate in the relay path
prefix as a peer's endpoint. (A v0.5.11 coordinator also drops such addresses from what nodes
report, `03-node-api.md`.) Path selection (`07-relay-protocol.md`) then orders them from
where this node is, replacing `pickEndpoint` (removed in v0.5.8): the node tells the path selector
its local subnets and the addresses others see it at (`self.public_addr` and, on the userspace
datapath, the relay-observed mappings) (`client/daemon/apply.go:288-302,424-426`), and the selector
(`client/relaynet/paths.go:396-444`):

1. drops loopback, link-local, unspecified and multicast candidates;
2. puts first the peer's private (RFC 1918, ULA or 100.64.0.0/10) candidates that are on one of
   this node's subnets, if the peer is behind the same NAT (one of its candidates is an address
   others see this node at) or this node knows no public address of its own; then private
   candidates on other subnets if behind the same NAT;
3. then the public candidates in the map's order — IPv6 only if this node has a global IPv6
   address (or the candidate is on one of its subnets);
4. last, private candidates on one of this node's subnets when the peer is *not* behind the same
   NAT (more likely another network with the same numbers); private candidates that are neither
   on a local subnet nor behind the same NAT are left out.

The walk list is the first 4 of that order (if that leaves out a whole address family, the last
place goes to the best of that family); up to 8 are punched towards
(`client/relaynet/paths.go:25-26,355-364,453-471`). The configured endpoint is
`paths.Initial(peer)`: the current path endpoint if one was chosen, else the first of the walk
list, else the peer's relay endpoint (virtual address / loopback forwarder)
(`client/relaynet/paths.go:473-489`, `client/daemon/apply.go:427-429`). Path selection may change
it later via `SetEndpoint`; the path loop no longer runs every second but when there is something
to see (`07 §10.1 and §11.7`; `client/daemon/paths.go:16-56`).

`peer.endpoints` may include the peer's relay-observed NAT mapping (`04-netmap-and-policy.md`
§6.3); the client treats it like any other candidate.

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/kernel.go:370-377`, `client/wgdev/device.go:469-473`). This
keeps endpoints learned by roaming. The kernel datapath never sets an endpoint with a zone or an
unspecified address, and leaves an existing peer's endpoint alone while the device can't be read.

### 5.6 Persistent keepalive

Per peer since v0.5.8 (`client/daemon/apply.go:49-92,303-310,393-397`):

- **25 s** toward a peer if the node is "behind NAT" **and** the map lets that peer open
  connections to this node: an `inbound` rule names the peer (`peer`) or has one of the peer's
  mesh addresses among its `sources`;
- **0 (off)** otherwise.

"Behind NAT" is: none of the node's local candidate addresses (the first 8, default-route address
first) is both non-private and global unicast (`client/daemon/daemon.go:809-837`). It is worked out
at every apply, and again after a network change (§11.1). Up to v0.5.7 a node behind NAT sent a
keepalive every 25 s to every peer. A peer this node only ever opens connections to is reached
when there is something to send.

Kernel peers always get the value set explicitly (`client/datapath/kernel.go:363-365`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed — and, on Linux, also keeps the kernel datapath (§8). Because the same
"behind NAT" test selects the userspace datapath on Linux, kernel-datapath peers normally have
keepalive off; only a Linux node behind NAT started with `-kernel` sends keepalives from the kernel.

---

## 6. Roaming (normative)

A client MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake initiation from that peer (the response is sent there)
  (`client/wgdev/device.go:1157-1164`),
- a valid handshake response (`client/wgdev/device.go:1201`),
- an authenticated transport packet (`client/wgdev/device.go:1317`),

except that a source which is a relay-path address counts only for the peer it stands for (§2.4).

This is standard WireGuard roaming, and v0.5.11 relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints and punched paths without touching sessions
(`client/relaynet/magicsock.go:27-32`, `client/relaynet/forwarder.go:17-22`). The kernel module does
the same natively.

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`client/daemon/daemon.go:648-658`). The PSK is
  **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until the PQ
  exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise psk2).
  Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes are retried
  every 5 s plus jitter (§2.4), and the queue is dropped after `RekeyAttemptTime` = 90 s
  (`client/wgdev/device.go:783-802,1425-1428`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange (§7.4 says who starts it).
- A client MUST NOT configure a zero PSK for a v0.5.11 peer: the v0.5.11 peer never has one, so the
  handshake would simply fail.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:587-631`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now, or 50 ms after the last initiation if one just went out (§2.4), if an endpoint is known | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:532-573` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/kernel.go:444-454`, `client/netlink/wireguard.go:322-327` |

The established WireGuard session is not torn down when a PSK is **replaced by a successor**; it
keeps running on its existing keys until the next handshake. `rekey=true` is passed on the PQ
**initiator** side (on the Ack; the v1 exchange, which passed it on the Resp, was removed in
v0.5.5), and for a peer that started over (§7.4); see `06-pq-psk.md` §7.

*(informative, v0.5.8)* A userspace session whose own 120 s rekey comes due within 2 s before the
peer's next PSK rotation (or up to 3 s after it was due) waits for the rotation's handshake until
3 s after that time, then goes ahead if none came, so the two don't handshake twice in a row
(`client/wgdev/device.go:202-207,1447-1465`).

### 7.3 Fail-closed

If no PQ exchange succeeds for 10 minutes (`pq.MaxPSKAge`, `client/pq/pq.go:46`), or the peer's
static ML-KEM key changes in the map, the PQ manager installs a fresh **random** PSK
(`06-pq-psk.md` §7.4). New handshakes then fail.

**The sessions go with the PSK (v0.5.8).** Right after installing that random PSK the client ends
every WireGuard session with the peer (`client/pq/pq.go:391-401,1459-1474`,
`client/daemon/wiring.go:349-358`):

- userspace: the peer's current, previous and unconfirmed sessions are retired and their keys
  overwritten; queued packets wait for the next handshake (`client/wgdev/device.go:507-519,575-591`);
- kernel: WireGuard's netlink interface has no such call, so the peer is removed and configured
  again as it was (allowed IPs, keepalive, the PSK it has now, the endpoint the kernel was sending
  to); its counters start over (`client/datapath/kernel.go:456-492`). If that fails the map is
  applied again at once.

Up to v0.5.7 the session agreed under the ended PSK ran on until `RejectAfterTime` (up to 180 s).
A client MUST end a peer's sessions when it replaces the peer's PSK with a random one, and MUST
NOT keep a session completed by a handshake that was in flight at that moment (§2.4).

### 7.4 A peer that started over (v0.5.8)

A daemon holds its PSKs and sessions in memory, so a peer whose daemon restarted has neither, and
toward peers it may only answer it has no address to start the PQ exchange with. From v0.5.8:

- Every session (tunnel start) of a client draws a random 8-byte token, sent as 16 hex characters
  in `instance` of each sync report (`client/daemon/daemon.go:533-540`, `client/daemon/sync.go:164-167`).
  The coordinator passes it, as `peers[].instance`, to the nodes that may open connections to that
  peer (`core/api/api.go:504`; `04 §5.4`).
- A client remembers each peer's `instance` and `client_version` from the last map. When a later
  map carries a **different** `instance`, or a different `client_version`, for a peer it already
  knew, the peer started over (an update is a restart; a client older than v0.5.8 sends no token
  and is recognised by its version changing). A value seen for the first time, or absent, says
  nothing (`client/daemon/apply.go:358-381`).
- For such a peer the client asks the PQ manager to replace the PSK now rather than at the next
  rotation (`pq.Manager.Renew`; `client/daemon/apply.go:453-464`, `06 §7.9`).
  When that PSK is installed, this side starts the WireGuard handshake whichever side made the
  PSK: `SetPSK` with `rekey=true`; on the kernel datapath, which can't be told to handshake, the
  peer's sessions are dropped (as in §7.3) (`client/daemon/daemon.go:587-620`).
- It then sends **one UDP datagram of one zero byte to the peer's `mesh_ip4`, port 9 (discard)**
  through the tunnel, so that there is a packet to handshake for
  (`client/daemon/daemon.go:621-646`). A receiving client needs no listener there: its inbound
  filter drops the datagram unless its policy admits the port; the handshake and the authenticated
  packet are what matter (the restarted peer learns where this node is).

A client SHOULD implement both halves: send `instance`, and re-key at once on a peer's change.
**Interop note:** a client that sends no `instance` (v0.5.7 and earlier, or a third-party client)
keeps working — the coordinator then keeps sending its peers the full entries they need to start
the exchange themselves (unless the operator turned that off, `04 §5.2`) — but
after it restarts, a peer that may only be answered by it waits for the next PSK rotation (up to
about two minutes) before traffic flows again.

---

## 8. Datapath selection (per OS)

The choice is made once per tunnel start (`newSession`), from the host's addresses at that moment
(`client/daemon/wiring.go:164-190`, `client/daemon/daemon.go:1586-1603`):

| OS / flags | Rule | Source |
|---|---|---|
| any, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:108` |
| Linux, `subspace daemon -kernel` | **kernel** if the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/cmd/subspace/main.go:109`, `client/datapath/linux.go:11-29`, `client/datapath/kernel.go:57-73`, `client/netlink/client.go:163-192` |
| Linux, no flag, **behind NAT** (§5.6: no non-private global-unicast address among the first 8 local addresses) | **userspace** (since v0.3.3; logged with the reason) | `client/daemon/daemon.go:1599-1600` |
| Linux, no flag, not behind NAT | as with `-kernel` | `client/datapath/linux.go:22` |
| macOS | always userspace on utun (`-kernel` has no effect) | `client/datapath/darwin.go:19-31` |
| others | unsupported | `client/datapath/other.go` |

`-userspace` and `-kernel` together are refused (`client/cmd/subspace/main.go:127-129`). The probe
needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

Rationale (informative): kernel WireGuard owns its UDP port, so the daemon can neither send nor
answer punch probes from it, and a kernel node that fell back to a relay stayed relayed. `-kernel`
is meant for hosts behind a 1:1 NAT that everyone reaches directly (cloud elastic IPs), which the
address test classifies as "behind NAT".

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/sync.go:160`); the
coordinator stores anything other than `"kernel"`/`"userspace"` as empty
(`server/coord/nodeapi.go:466-473`). In **enrollment** (`EnrollStart.datapath`) the value is a
guess: `"kernel"` on Linux unless the rule above selects userspace (`-userspace`, or behind NAT
without `-kernel`), otherwise `"userspace"` (`client/daemon/daemon.go:1033-1036`).

**Interop note (mixed versions):** v0.2.x Linux nodes use the kernel datapath whenever it is
available, behind NAT or not, and cannot answer punch probes; v0.3.3 and later nodes behind NAT
use userspace (visible as a `datapath` change in sync). None of this changes the wire
protocol between peers.

### 8.1 Userspace device timers (informative)

Since v0.5.8 the userspace device (`client/wgdev`) has **no periodic tick** (it ran every 250 ms
before): one timer is set for the earliest moment anything is due for any peer, and nothing wakes
while nothing is (`client/wgdev/device.go:1371-1519`). What is done when due:

- Retries an initiation `RekeyTimeout` (5 s) plus jitter (§2.4) after the last one while a
  handshake is in progress; gives up after `RekeyAttemptTime` (90 s) and drops queued packets.
- The initiator of a session rekeys when the session is ≥ 120 s old, with or without traffic
  (subject to the wait for a PSK rotation, §7.2), or after 2^60 messages. Only the initiator of a
  session rekeys on time.
- Sends a keepalive (empty transport message) 10 s after receiving **data** that nothing was sent
  since, and every `Keepalive` interval when persistent keepalive is on. A received keepalive is
  not data and is not answered (up to v0.5.7 it was, so two idle nodes answered each other's
  keepalives for as long as the session lived) (`client/wgdev/device.go:1319-1325,1437-1441`).
- After consuming a handshake response, sends queued packets or, if none, a keepalive so the
  responder can confirm the session (`client/wgdev/device.go:1202-1213`).
- A session past `RejectAfterTime` (180 s) is over in both directions and its keys are overwritten
  at once (v0.5.8; before, it was unusable after 180 s and dropped after 540 s). Age is the larger
  of what the monotonic and the wall clock say (`wireguard.Elapsed`,
  `core/wireguard/noise.go:54-64`), so a session doesn't outlive a sleep; if the session in use
  ends that way while the monotonic clock makes it younger than 170 s, the device starts the
  handshake that replaces it instead of waiting for a packet to send
  (`client/wgdev/device.go:225-229,621-646,1280-1292`).
- Sends cookie replies (mac2 demanded) under load as in §2.4.
- A failed write counts as "sent" for the keepalive timers, as in the kernel and wireguard-go
  (`client/wgdev/device.go:296-300,823-829`).
- A read of the socket or the TUN that fails is retried after 10 ms, doubling to 1 s; after 8
  failures in a row the daemon is told and replaces the whole session (§11.2;
  `client/wgdev/device.go:257-264,698-724`).
- Not implemented (differs from wireguard-go, harmless for interop): the "no reply after
  KeepaliveTimeout + RekeyTimeout → new handshake" rule.

*(informative)* v0.5.2–v0.5.5 fixed a lock-order inversion in this device (the session index table
shared the device lock) that could stop a userspace node from reading its sockets until restart
(`client/wgdev/device.go:118-123`). No interface changed.

---

## 9. Packet filter position (normative placement, semantics in 04)

Inbound policy is enforced **at the destination**, on decrypted packets arriving from the mesh.
Since v0.3.0 new connections are admitted only to the node's own mesh address, and connections a
peer opened are cut when the rules stop allowing them (`04-netmap-and-policy.md` §13.1). Outbound
is not restricted, with one exception since v0.5.6/v0.5.8: **a cut connection stays cut in both
directions** — the node's own packets on it are dropped too, so a server here can't go on
streaming to a peer whose access was revoked, and the node's next packet can't bring the
connection back.

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input), `output` (hook output, v0.5.6) and `forward`
  (hook forward), priority **0**, policy accept (`client/netlink/nftables.go:178-221,608-776`,
  `client/datapath/kernel.go:28-29,592-636`):
  - `input`: `iifname "subspace0" jump mesh`; then, per local address,
    `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop` (§9.1);
  - `output`: `oifname "subspace0" ct mark & 0x40000000 != 0 counter drop`;
  - `forward`: from `subspace0`, only `ct state established,related accept`, then `counter drop` —
    nothing new is forwarded from the mesh;
  - chain `mesh`: `ct mark & 0x40000000 != 0 counter drop`, `ct state established,related accept`,
    `ct state invalid drop`, `ip daddr <mesh_ip4> jump allow`, `counter drop`;
  - chain `allow`: one accept rule per allowed (source set, protocol, ports) — ICMP/ICMPv6 of any
    type is accepted from every rule's sources.

  The table is replaced atomically, but since v0.5.8 only when it differs from what this process
  last installed **or** the kernel's nf_tables ruleset generation shows that anything was committed
  since (another program may have flushed the ruleset) (`client/datapath/kernel.go:561-590`,
  `client/netlink/nftables.go:800-805,831-843`). **From v0.5.11 the ruleset is also watched**:
  every 3 s, and whenever status is read, the datapath compares the generation with its last
  commit and, if anything was committed since (or its last attempt failed), applies its table
  again. A table that was gone (`nft flush ruleset`, a reload of `nftables.service`) is logged
  as restored and counted; a failure to put it back is logged once and shows as `guard_error`
  (§9.1) (`client/datapath/kernel.go:188-277,302-316`). Up to v0.5.10 a flushed table stayed gone
  until the next map, possibly hours, and meanwhile every peer reached every port. A kernel-datapath
  client SHOULD notice its filter being removed and restore it promptly. (The guard-only table of
  the userspace datapath, §9.1, is not watched.) Right after
  the interface is created and before any map, the table is applied with **no rules and no local
  address**, so nothing new is admitted until the first map (`client/datapath/kernel.go:218-222`).
  When the rules change — or a peer source appears that this process hasn't judged yet, e.g. after
  a daemon restart — conntrack entries of peer-opened connections to the mesh address that the
  rules don't allow are **marked** with bit 30 (`CutMark = 0x40000000`) over ctnetlink, and the
  table drops marked entries in both directions; if marking fails they are deleted instead
  (`client/datapath/kernel.go:498-559`, `client/netlink/conntrack.go:136-212`). Up to v0.5.5 the
  entries were deleted, which cut a connection only until this node's next packet on it. The cut
  stays owed until it has been done.
  Note: a drop in another table (ufw, firewalld) still wins; host ports that Docker publishes
  via DNAT are **not** reachable over the mesh on this datapath (they traverse `forward`); and the
  conntrack mark bit 30 is taken by subspace on hosts that use connection marks themselves.
- **Userspace datapath:** a stateful filter inside the datapath. Inbound packets are checked
  **after decryption and after the cryptokey source check, before being written to the TUN**
  (`client/wgdev/device.go:1348-1357`, `client/datapath/userspace.go:66-73`). Outbound packets are
  judged and recorded **where they are read from the TUN**, before the device has them: a packet
  on a connection the rules cut is dropped there (v0.5.8) (`client/datapath/userspace.go:46-64`,
  `client/filter/outbound.go:5-21`). The datapath hands the mesh address to the filter on
  `SetAddress` (`client/datapath/userspace.go:126-134`); a new filter has no local address and no
  rules and drops everything inbound until both are set (`client/filter/filter.go:112-115,402-405`).
  On Linux this datapath also installs the guard-only form of the `subspace` table (§9.1).
- **Connections survive a daemon restart on the userspace datapath (v0.5.2–v0.5.5).** On `Close`
  the filter's flow table is written to `<state dir>/flows.json` (mode 0600); the next daemon
  process reads and removes it when it opens the datapath, and takes it over if it is at most
  2 minutes old (`client/datapath/userspace.go:30-32,85-94,189-198`, `client/daemon/daemon.go:413-415`).
  Nothing is admitted on the file's word alone: flows the remote side opened pass nothing until
  the first rule set has judged them, flows to an address that is no longer local are dropped, and
  every flow keeps its expiry (`client/filter/filter.go:171-227`). Before, a restart (an update
  re-executes the daemon) cut every established connection into a userspace node. The kernel
  datapath needs no such file: conntrack outlives the daemon.

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending v0.5.11 peer to filter.

### 9.1 The mesh address is reachable through the tunnel only (v0.5.6; reported since v0.5.8)

The filter judges what arrives through the mesh interface. An OS that answers for a local address
on any interface (Linux does) would otherwise let a host on the same link as another interface
reach services on the mesh address with no policy applied. A client MUST keep its mesh address
unreachable from its other interfaces, or not expose services on it.

| Datapath | How | Not shielded when |
|---|---|---|
| Linux kernel | the `input` chain's drop rule above, part of the policy table | the table for the current address is not in place (`client/datapath/kernel.go:302-316`) |
| Linux userspace | table `subspace` in its guard-only form: just the `input` chain with that drop rule, applied when the address is set (v0.5.6; needs nf_tables) | the table couldn't be installed; the address is set all the same (`client/datapath/kernel.go:77-120`) |
| macOS | nothing to install: the kernel drops a packet that arrives on an interface other than the one holding its destination address | IP forwarding is on (`net.inet.ip.forwarding` ≠ 0: Internet Sharing, a virtual machine's shared network) or `net.inet.ip.check_interface` = 0 (`client/datapath/darwin.go:91-122`) |

While the address is not shielded the daemon says so in status (`guard_error`;
`client/daemon/daemon.go:1251,1325-1329`, `client/datapath/datapath.go:97-123`) and, on Linux, does not
start the managed sshd on it (`client/daemon/daemon.go:913-940`; `09-ssh.md`). On macOS the
condition is reported only.

---

## 10. OS DNS integration (local behavior; informative)

Mesh DNS is best effort: the tunnel works without it (`client/daemon/wiring.go:217-229`). The
stub resolver (`client/meshdns`, records from the NetMap — see `04-netmap-and-policy.md` §14) listens
at an address chosen by the DNS hook (`client/oshook/oshook.go:214-260`). Before any hook runs, the
client lowercases the domains, drops search domains that are not valid domain names, and
refuses a `mesh_domain` that is not one (`client/oshook/oshook.go:305-350`; rules in 04 §14.2).

| Host | Hook | Stub listen | Non-mesh queries |
|---|---|---|---|
| macOS | write `/etc/resolver/<mesh_domain>`: `nameserver 127.0.0.1` / `port 53530` / `timeout 2` | `127.0.0.1:53530` (+ `127.0.0.1:53` for all queries) | not sent to the stub, unless the map has `dns_upstreams` (v0.5.0): then every network service's DNS servers point at the stub (saved and restored) |
| Linux where lookups go through systemd-resolved (`resolvectl` present, and `/etc/resolv.conf` names `127.0.0.53`/`127.0.0.54` or nsswitch `hosts:` lists `resolve` before `dns`) | `resolvectl dns IF 127.0.0.1:53530`; `resolvectl domain IF ~<mesh_domain> <search…>`; `resolvectl default-route IF false`; removal `resolvectl revert IF` | `127.0.0.1:53530` | not sent to the stub, unless the map has `dns_upstreams` (v0.5.0): then routing domain `~.` and `default-route true` |
| Linux otherwise (including systemd-resolved in "uplink" mode) | rewrite `/etc/resolv.conf` in place (through a symlink if it is one) with a first line `# Managed by subspace …`, `nameserver 127.77.0.53`, other lines kept, a merged `search` line; original saved to `<state>/resolv.conf.orig` and restored on down | `127.77.0.53:53` | forwarded by the stub: to `dns_upstreams` first when the map has them (v0.5.0), then to the original nameservers (port 53) |

The hook is (re)installed when what the map asks of it changes (`client/daemon/apply.go:509-522`).
Since v0.5.8 the client no longer checks every 2 s whether a managed configuration was
overwritten: the hook reports when a file it depends on was written, and the client also looks
2 s, 5 s, 15 s and 45 s after the tunnel came up and every 5 minutes; overwrites in the first
minute are expected and not counted (`client/daemon/dns.go:12-31,66-97,153-181`). A stub address
that couldn't be listened on (UDP and TCP, or not at all) is tried again after 5 s, doubling up to
5 minutes (`client/daemon/dns.go:19-22,109-147`), and DNS settings left by an earlier process are
restored when a session starts (`client/daemon/wiring.go:218-221`).

**Failing closed keeps mesh names inside (v0.5.7/v0.5.8).** With the lease over or the node
quarantined, the stub keeps the mesh domain but has no records in it, and the short names the
search domains had made resolvable are answered NXDOMAIN by the stub instead of going to the
system's own resolvers (`client/daemon/apply.go:485-508`; `04 §14.4`).

The forwarding order, local-only names, the pause after unreachable fallbacks, the TCP
listener and crash recovery are specified in 04 §14.2–§14.3.
(v0.2.1 checked every 30 s and treated a `resolv.conf` symlink into `/run/systemd/resolve/` as
"resolved active".)

---

## 11. Lifecycle (informative)

Bring-up order (`client/daemon/wiring.go:164-240`): choose the datapath (§8) → open it (interface,
port, MTU, empty filter or the flow table carried over, §9) → the managed sshd's manager → open
the PQ socket on port+1 and give it the WireGuard identity → relays and path selector → control
client (coordinator authenticated by the pinned mesh root, `03-node-api.md`) → DNS hook recovery
and stub → apply the cached NetMap (in its closed form if its lease is over: address, mesh ranges
and DNS only; `client/daemon/daemon.go:554-585`) → start the sync, maintenance (with the DNS
watch), path, sshd and network-watch loops. Tear-down (`client/daemon/daemon.go:488-526`): relays,
forwarder, PQ, sshd, DNS hook, stub, then the datapath (kernel: delete link and table; userspace:
save the flow table). Nothing is applied once the session is over
(`client/daemon/apply.go:236-240`).

### 11.1 Sleep, wake and network changes (v0.5.8)

Go's monotonic clock stops while the machine sleeps, so timers alone find dead connections,
expired PSKs and an ended lease late. The session therefore watches for two things
(`client/daemon/netwatch.go:11-147`):

- **A sleep:** the wall clock ran at least 10 s ahead of the monotonic clock between two looks.
- **Another network:** the set of local addresses the node reports as its own, or the source
  address of its default route, changed. The kernel's announcements trigger the look (Linux:
  rtnetlink groups link, IPv4/IPv6 address, IPv4 route; macOS: a routing socket, ignoring host
  routes; `client/daemon/netwatch_linux.go:19-55`, `client/daemon/netwatch_darwin.go:16-67`),
  after 1 s of quiet or 5 s after a burst began; without announcements both are looked for every
  minute.

Either is followed by a **kick**, at most one per 5 s (`client/daemon/netwatch.go:152-197`):

1. a new control client (own connections) and a sync at once, reporting the addresses as they are;
2. the relays are registered again;
3. the map's lease is checked now (the node fails closed at once if the sleep outlasted it);
4. the search for direct paths starts over, and the map is applied again (NAT status, keepalives
   and candidate order depend on the machine's addresses);
5. PQ exchanges that had backed off are tried now and overdue rotations begin (`06-pq-psk.md`);
6. WireGuard sessions that are over by the wall clock are ended and their keys overwritten
   (userspace; the kernel keeps its own time) (`client/wgdev/device.go:593-619`,
   `client/datapath/kernel.go:494-496`);
7. certificate renewal backoff is cleared and the maintenance, sshd and path loops look now.

A replacement client SHOULD do the equivalent; item 3 and the wall-clock rule of §5.1 are the
security-relevant part (a sleeping laptop must not wake with peers the coordinator revoked a day
ago). No wire format is involved.

### 11.2 A tunnel that fails (v0.5.8)

- A tunnel start that fails (port still held by the process being replaced, no utun for a moment,
  no network yet at boot) is tried again after a wait that doubles each time
  (`client/daemon/daemon.go:417-469`). Up to v0.5.7 it was tried once and the node stayed down until `subspace up`.
- When the device's socket or TUN, or the PQ socket, keeps failing, the session is taken down and
  a new one started: at once if the old one had lasted, otherwise with the growing wait
  (`client/daemon/wiring.go:109-159`). Before, such a tunnel stayed up by every sign and carried
  nothing.

---

## 12. Docs vs code

- Note: `docs/spec.md` §2 (open question) leans toward PQ messages "on the same port, with its own
  message type"; v0.5.11 uses a **separate port, wg_port + 1**, on both datapaths.
- Note: `docs/spec.md` §1a says the macOS daemon watches `PF_ROUTE` events and "rebinds its UDP
  socket" on sleep/wake. Since v0.5.8 the daemon does watch the routing socket (macOS) and
  rtnetlink (Linux) and detects sleeps (§11.1), but it never rebinds the WireGuard or PQ socket:
  both stay bound to `[::]`; what it renews are the control client, the relay registrations, the
  path search and the PQ exchanges.
- Note: `docs/spec.md` §2 says on failure "the tunnel keeps the last good PSK until it expires,
  then tears down"; v0.5.11 does not remove the peer or interface — it installs a random PSK after
  10 minutes without a successful exchange and ends the peer's sessions (§7.3).
- Note: `docs/spec.md` §1a describes the Linux TUN fallback as used "when the `wireguard` module
  can't be loaded"; §2 (updated) adds the behind-NAT default. Both match the code (§8); the address
  test treats a host with only private addresses behind a 1:1 NAT (e.g. EC2 with an elastic IP) as
  behind NAT, hence the `-kernel` override.
- `docs/spec.md` §10 (v0.5.8) states MTU 1280, the event-driven timers, the keepalive rules and
  the per-peer persistent keepalive as §3, §5.6 and §8.1 do; no difference was found.

## 13. Open questions

- How v0.1.x clients configure their datapath is not visible in this snapshot; this document only
  describes this release. `pq_port = wg_port + 1` in v0.1.4 was verified against tag `v0.1.4`
  (`client/daemon/daemon.go` there, outside the snapshot); its WireGuard implementation was not
  re-checked.
- The kernel interop script (`core/xref/interop/kernel.sh`) was not re-run for this document.
- The datapath choice is not revisited while the tunnel is up: a Linux host that gains or loses a
  public address keeps its datapath until the next tunnel start (a network change re-applies the
  map but does not reopen the datapath, §11.1).
- What a v0.5.11 node's OS does with a decrypted inner packet larger than its own interface MTU
  (from a peer still on MTU 1420, §3) is the OS's TUN behavior and was not tested for this
  document.
