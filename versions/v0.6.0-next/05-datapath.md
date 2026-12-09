<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.6.0-next)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.6.0-next **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath (including the NAT-driven choice on Linux), routes, packet-filter placement,
DNS integration, the daemon's lifecycle on its host, and exit nodes (§12). The post-quantum PSK
exchange (keyx, suite sx1) that feeds the WireGuard PSK slot is specified in
`06-suite-and-keyx.md`; relay paths, hole punching and path selection in `07-relay-protocol.md`;
inbound-rule semantics and the map fields in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to commit `fded081` (branch `next`).

v0.6.0-next has no compatibility with v0.5.x nodes: the WireGuard layer itself is unchanged, but
no v0.5.x peer can complete the PSK exchange (06 §10), so no handshake with one ever succeeds
(§7.1). Where this chapter says "since v0.5.x" it names when a rule entered the code; the rule is
what fded081 does.

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.6.0-next client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-suite-and-keyx.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; a
   v0.6.0-next peer uses a random placeholder, so no handshake can succeed before the exchange
   completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (v0.6.0-next always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present; plus `0.0.0.0/0` for the exit
   peer in use, §12) — standard cryptokey routing — §5.3.
6. Enforce inbound policy at the destination on decrypted traffic, admitting new connections only
   to its own mesh address (`04-netmap-and-policy.md` §13) — §9.
7. Roam: update a peer's endpoint to the source address of an authenticated handshake response
   or transport message from it (standard WireGuard behavior); answer an initiation where it came
   from — §6.

Requirements that security fixes added for a client (each is detailed where cited; the wire
formats are unchanged by all of them):

8. Route the mesh's address ranges (`mesh_ranges`) to the tunnel for as long as the tunnel is up,
   including while failed closed, and never remove a peer route before the interface goes, so that
   traffic for a mesh address never leaves in clear by another route (v0.5.7) — §5.4.
9. Hold every address a map names to those ranges, and the ranges to private address space
   (v0.5.8) — §5.2.
10. When a peer's PSK ends without a successor (fail-closed, or the peer's static KEM key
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
    SHOULD) — §2.4. Put the filter (and on Linux the guard of §9.1) back promptly when another
    program removes it (v0.5.11/v0.5.14, SHOULD) — §9, §9.1.
19. Under load, charge initiations from the addresses (address and port) a peer is expected at
    to a fixed share of that peer's own, apart from strangers' (v0.5.13/v0.5.14, SHOULD) — §2.4.
    Take a peer to be at an initiation's source only once the session it made is confirmed by
    the peer's first transport packet (v0.5.14, SHOULD) — §6.
20. Accept an ICMP error as related to a connection only from the peer at the connection's far
    end, and admit only ICMP echo requests as new (kernel datapath since v0.5.14 and v0.5.13; the
    userspace filter always did, SHOULD) — §9.
21. Keep the mesh ranges unroutable while the daemon is down between restarts (Linux: unreachable
    routes beneath them, v0.5.14, SHOULD) — §5.4.

Exit nodes (§12) are optional for a client. A client that doesn't implement them configures a
peer that carries `exit: true` like any other peer and ignores `self.exit` and `exit_clients`.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics, the Linux datapath choice, the daemon's lifecycle) is local behavior; it is listed so a
replacement client behaves the same on the host, but it does not affect the wire.

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.6.0-next implements the WireGuard protocol as in the WireGuard whitepaper (rev. e2da747),
without extensions or modified constants. `core/wireguard` is unchanged from v0.5.12 to fded081
(only a test changed); earlier changes left the wire format as it was: transport padding stops at
the MTU (below), key material is kept on the stack and wiped, sessions can be wiped, and helpers
were added for the cookie handling of §2.4. The suite sx1 (06 §2) does not touch WireGuard: it
only makes the PSK.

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
transport message a node sends for a packet of at most 1280 bytes still has a plaintext that is a
multiple of 16 bytes; a larger packet is padded only up to the MTU. A receiver MUST take the
packet's real length from its IP header and SHOULD NOT require the padded length to be a multiple
of 16 (the device doesn't: `client/wgdev/device.go:1761-1777`).

### 2.2 Interoperability evidence (informative)

`core/xref` (a CI-only module, `core/xref/doc.go`, unchanged since v0.5.0) runs the engine against
reference implementations:

- **wireguard-go** (`golang.zx2c4.com/wireguard`, `core/xref/go.mod`): handshake + ICMP echo in both
  directions, with and without a PSK, plus a negative control that a mismatched PSK does not
  complete a handshake (`core/xref/wireguardgo_test.go:85,97,137`). These tests pass at fded081
  (re-run for this document: `go test -run WireguardGo .` in `core/xref` → ok).
- **Linux kernel WireGuard** (`core/xref/interop/kernel.sh`, run in a privileged container by
  `core/xref/interop/docker.sh`): public-key derivation matches `wg pubkey`, both initiation
  directions with/without PSK, and the mismatched-PSK negative control. (Not re-run for this
  document.)

Consequently a client MAY use the Linux kernel module, wireguard-go, or any other conformant
WireGuard implementation as its datapath, as long as it can set per-peer PSKs at runtime and end
a peer's sessions on demand (§7.3). The upstream Linux client itself uses the kernel module when
it has a public address and the module is available, and the userspace engine otherwise (§8).

### 2.3 Keys

- The node's WireGuard private key is a 32-byte X25519 scalar, clamped as usual
  (`core/wireguard/keys.go:46-49`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go:504`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:84-86`).
- The same WireGuard key pair also keys two non-WireGuard MACs: the PQ Init
  authentication (`06-suite-and-keyx.md` §3.4) and the punch-probe MAC (`07-relay-protocol.md`), both from the
  X25519 static-static secret of the two nodes' WireGuard keys (`client/daemon/wiring.go:179,208`).
  WireGuard itself is unaffected.
- *(informative, v0.5.8)* Private and pre-shared keys print as `(private key)` / `(preshared key)`
  under every `fmt` verb and in `log/slog` (`core/wireguard/keys.go:82-95`). A replacement client
  SHOULD likewise never log a PSK.

### 2.4 Handshake handling in the userspace device (v0.5.8)

These rules are what a v0.6.0-next node does with handshake messages. They stay within the
WireGuard protocol; a from-scratch client that runs its own WireGuard engine MUST implement the
ones marked MUST to be as robust as upstream, and every client must tolerate a peer that behaves
this way.

- **What counts as load.** An initiation is looked at only if its mac1 is valid for this node's
  public key; anything else is dropped before it is counted. More than 64 such initiations within
  one second put the device under load, and it then demands a valid mac2 (cookie reply otherwise)
  (`client/wgdev/device.go:1267-1308,1779-1796`, `core/wireguard/handshake.go:471-486`). A client
  MUST NOT count messages without a valid mac1.
- **Initiations with a valid mac2 are budgeted under load, in two pools (v0.5.11; reworked in
  v0.5.13 and v0.5.14).** A valid mac2 proves the source address, not an honest sender. While
  under load, an initiation that passed the mac2 check is worked on only if its source has a
  token (`client/wgdev/device.go:258-279,1044-1212,1309-1313`):
  - *Sources a peer is expected at* are charged to that peer. A relay-path address (§4.2) is
    charged to the peer it stands for (relay addresses that stand for no current peer share one
    budget). A direct source counts as expected when its **address and port** (IPv4-mapped
    addresses unmapped) equal the peer's current endpoint, one of the peer's map candidates (its
    `endpoints` after the filtering of §5.5, given to the device as `PeerConfig.Candidates`,
    `client/daemon/apply.go:441-444`), or one of the last **4** direct addresses its **confirmed**
    handshakes came from (§6; `client/wgdev/device.go:346-360,1407-1414,1522-1531`). Each peer
    has two budgets, one for all its direct addresses and one for its relay address, each a fixed
    share of 1000 a second: rate `min(20, 1000 / (2N+1))` a second, burst
    `min(5, max(1, ⌊100 / (2N+1)⌋))`, N = the number of peers on the device; so the peers together
    never get more than 1000 a second and none can spend another's share. An address several
    peers are expected at (one NAT's) is charged to the first of them with a token left. The list
    of expected addresses is rebuilt when the peer set changes, when a new handshake source is
    learned, or when it is a second old; budgets that refilled or whose peer left are then
    dropped.
  - *Every other source* is limited per IPv4 address or IPv6 /64 — burst 5, then 20 a second — and
    all of them together by one device budget, burst 100, then 1000 a second. That table holds
    4096 sources; a new source that finds it full replaces the least recently admitted of 8
    entries sampled (in Go's random map order). Another port on a peer's address (a stranger
    behind the same NAT, CGNAT or VPN exit) is a stranger.
  - A token bucket that refuses leaves itself as it was: only a take that succeeds counts as use
    (`client/wgdev/device.go:374-398`).

  **Interop note (symmetric NAT):** a peer behind a symmetric NAT that reaches this node from a
  port its map entry doesn't name is limited as a stranger until a handshake from that port is
  confirmed (its first transport packet arrives); from then on the port is among its last 4
  handshake sources and keeps counting as the peer's even after its endpoint moves on. On the
  initiating side the source of a valid response is learned at once (`client/wgdev/device.go:1411-1414`).
  Outside an initiation flood none of this is visible: an honest peer sends an initiation every
  few seconds at most and never meets these limits. A client SHOULD bound DH work per source in a
  similar way, and SHOULD keep its peers' known addresses apart from strangers' so that a flood
  from many addresses can't lock peers out of handshakes.
- **Repeated initiations are dropped (v0.5.11).** An initiation identical to one already worked on
  from the same source address and port (same mac1, which covers the whole message before it) is
  dropped without the DH work, loaded or not; the device remembers the last 4096. The initiation
  re-sent with a mac2 after a cookie reply is not affected, because one that drew a cookie reply
  was never worked on and so is not remembered (`client/wgdev/device.go:1214-1236,1314-1316`).
  Such a repeat could only fail (stale timestamp) or be refused as a replay; a client MAY do the
  same.
- **Handshake messages don't hold up transport data (v0.5.11).** Initiations and responses of
  the right sizes go to a queue of 1024 served by a goroutine of their own; a message that finds
  the queue full is dropped, as a lost datagram would be. Cookie replies and transport data stay
  on the socket reader (`client/wgdev/device.go:987-1031`). Before, a flood of initiations delayed
  every peer's packets. Not observable on the wire except as handshake messages dropped under
  overload, which WireGuard's retries cover.
- **Answering a cookie reply.** On a valid cookie reply to the initiation in flight, the device
  sends **that same initiation again at once with mac2 filled in**, once per initiation; a second
  cookie reply waits for the retry timer (`client/wgdev/device.go:1440-1460`,
  `core/wireguard/handshake.go:577-593`). It does not create a new initiation: the response to
  either copy completes the handshake, so a forged cookie reply (anyone who saw the initiation and
  knows the responder's public key can make one) costs one datagram and cannot stop the handshake.
  A client MUST NOT abandon the handshake state of an initiation because a cookie reply arrived.
  **Interop note:** the responder sees the re-sent initiation as a replay of the first (same
  timestamp) if it already consumed the first; that is expected and harmless.
- **Retries.** An initiation is retried `RekeyTimeout` (5 s) plus a random time after the last
  one. The random part is below 334 ms for the first retry and doubles with each further retry of
  the same handshake, up to three doublings (below 2.672 s)
  (`client/wgdev/device.go:235-236,900-943`). This separates two nodes whose initiations crossed
  (each drops its own handshake for the other's).
- **A new PSK's handshake keeps its distance.** `SetPSK(rekey=true)` starts a handshake at once
  unless an initiation went to the peer less than 50 ms ago (a responder refuses two within
  20 ms); then it starts when the 50 ms have passed, unless a session was made meanwhile
  (`client/wgdev/device.go:240,606-634`).
- **Relay paths name one peer.** A datagram whose source is a relay-path address (a peer's virtual
  address, or a punched address that relayed datagrams are being labelled with for the moment,
  §4.2) is accepted — as an initiation, a response or transport data — only for the peer that
  address stands for; the endpoint is moved only then
  (`client/wgdev/device.go:1251-1257,1278-1284,1319-1328,1383,1478`, `client/daemon/wiring.go:58-78`).
  A relay names the sender of what it delivers, and must not be able to move one peer's endpoint
  to another peer's relay path. Datagrams that arrive **on the socket** with a virtual source
  address are dropped (`client/relaynet/magicsock.go:207-209`). A client that represents relay
  paths as endpoints MUST apply the same rule.
- **Answers through a relay are paced.** Handshake responses and cookie replies that go back
  through a relay are limited per peer to a burst of 3, then one a second
  (`client/wgdev/device.go:252-253,1261-1265,1288-1308,1336-1338`); an initiation from a relay path that
  stands for no current peer is dropped unanswered. Direct answers are not limited beyond
  WireGuard's own rules.
- **Sessions made across a drop are discarded.** A handshake that was in progress when the peer's
  sessions were dropped (§7.3) installs nothing: its session, agreed under the PSK that ended, is
  wiped (`client/wgdev/device.go:582-591,1347-1352,1400-1406`).

---

## 3. Interface (local behavior)

| Platform | Datapath | Interface name | Source |
|---|---|---|---|
| Linux, kernel WireGuard | kernel `wireguard` link | `subspace0` | `client/datapath/linux.go:16-18` |
| Linux, userspace (behind NAT, `-userspace`, or kernel unavailable) | TUN (`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`) | `subspace0` | `client/datapath/kernel.go:63-79`, `client/tun/tun_linux.go:14-37` |
| macOS | utun control socket | `utunN` (next free unit, chosen by the kernel) | `client/datapath/darwin.go:22-33`, `client/tun/tun_darwin.go` |
| other OS | — | unsupported: `datapath: unsupported platform` | `client/datapath/other.go:10` |

- On Linux kernel mode, if `subspace0` already exists (`EEXIST`, a leftover from an unclean exit)
  it is deleted and recreated (`client/datapath/kernel.go:356-365`). The link is configured with the
  private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/kernel.go:366-371`). If a later step of kernel setup fails (the link won't
  come up, the nftables table is refused), the link and table are removed and the userspace
  datapath is opened on the same netlink client (`client/datapath/kernel.go:63-79,380-388`).
- **MTU is 1280** on every platform (`wireguard.DefaultMTU`, `core/wireguard/noise.go:43-48`; set
  at `client/datapath/kernel.go:245-250`, `client/datapath/darwin.go:132-134`), then the link is
  set up. 1280 makes a full packet one datagram through a relay and over an IPv6 or small-MTU
  underlay:
  1280 + 32 (transport message) + 77 (relay Data frame) + 48 (IPv6, UDP) = 1437. A replacement
  client SHOULD use 1280. **Interop note:** the MTU is not negotiated and not carried in any
  message; a node decrypts larger inner packets and writes them to its TUN as they are. Relayed
  WireGuard datagrams are capped
  at 1500 bytes of payload (`relayproto.MaxPayload`, `core/relayproto/relayproto.go:91-93`;
  `07-relay-protocol.md` §3.7); a client with an MTU above 1468 SHOULD NOT be used, because
  full-size packets sent through a relay are silently dropped as malformed.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:117-150`). This is local only. The utun's
  descriptor is close-on-exec since v0.5.8 (`client/tun/tun_darwin.go:59-72`).
- `Close` removes the interface (kernel: link first, then the nftables table; userspace on Linux:
  the guard table of §9.1, after its watch has stopped; macOS: the utun disappears with the
  socket, taking its routes, and the pf anchor of §9.1 is emptied and the daemon's reference on
  pf being enabled given back) (`client/datapath/kernel.go:252-265,919-936`,
  `client/datapath/darwin.go:136-160`). Conntrack entries are not flushed on close. On Linux the
  unreachable routes beneath the mesh ranges stay (§5.4), and so does an exit node's
  `subspace_exit` table (§12.3).

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:370` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:131`, `client/daemon/daemon.go:181-183` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/wiring.go:203` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket; while an exit node is in use both are also pinned to the physical interface (§12.2) | `client/datapath/userspace.go:107-115`, `client/daemon/wiring.go:203`, `client/pq/pq.go:276-280,1045` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error). A tunnel start that failed
  is tried again after a wait that doubles (§11.2).
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (up to 8 local addresses with the WireGuard port, default-route address
  first), `datapath` (`"kernel"` or `"userspace"`), `client_version` (a `git describe` string such
  as `v0.5.14-16-gfded081` on next builds), its session token `instance` (§7.4) and — on the
  userspace datapath only — the relay-observed `mapped` addresses and `nat` classification
  (`client/daemon/sync.go:190-210`, `client/daemon/daemon.go:870-887`). Field definitions are in
  `03-node-api.md`.
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-suite-and-keyx.md` §6.3, §7.2). Do not use port 65535.
- A peer's PQ addresses are, in this order: each of the peer's usable endpoint candidates (§5.5)
  with the port replaced by `peer.pq_port` (none if `pq_port == 0`), then the peer's relay path
  (its virtual address, port 2). The relay path is always last
  (`client/daemon/apply.go:143-153,413-414`; `06-suite-and-keyx.md` §6.3).
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). The client does not open them itself (the nftables table only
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
  Deliveries from keys that are not current peers are dropped (`client/daemon/wiring.go:271-274`).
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
  (`client/relaynet/forwarder.go:84-148,199-201`, `client/daemon/wiring.go:291`):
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
  (`client/pq/pq.go:6-8`).

A from-scratch client MUST therefore be prepared for a peer to send it, on its WireGuard port,
only standard WireGuard messages (types 1–4) — relay/punch frames are sent only to relays and to
peers' WireGuard ports during hole punching (`07-relay-protocol.md` specifies those and how to
answer a punch).

**Interop note (punch forms):** punch probes and acks are authenticated (MAC keyed from the two
WireGuard keys) and a node answers only authenticated probes from current peers
(`client/relaynet/magicsock.go:225-304`). A node sends the tagged probe form (Punch2) to peers
known to speak it and the older untagged form to all others, and doesn't answer the untagged form
from a peer known to speak Punch2. "Known" is the peer's `caps` (`punch2`) when any peer in the map
carries caps, and otherwise a `client_version` that is a release ≥ v0.5.8
(`client/daemon/apply.go:100-132,394`, `client/relaynet/magicsock.go:230-243,424-468`;
`07-relay-protocol.md` §10.1, `04-netmap-and-policy.md` for `caps`). The live master runs with
`-withhold-from-old-clients`, so every peer in every map carries both caps and only Punch2 is used;
a next build's `client_version` (`v0.5.14-16-gfded081`) is not a plain release and would not count
on its own.

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap the client accepts (`client/daemon/apply.go:235-553`;
maps older than the current one are ignored, `04-netmap-and-policy.md` §10):

- If the map's lease is over or `quarantined` is true, **no peers** are configured (all WireGuard
  peers removed; PQ peers and relay tickets cleared). The node's address, the mesh ranges' routes
  and the DNS setup stay (§5.4; `client/daemon/apply.go:246-248,337,449-453`,
  `client/daemon/daemon.go:774-780`).
  The lease is over when **either** clock says so: the wall clock reached `lease_expires`, or as
  much time as the lease had left when the map arrived has passed (v0.5.8; a wall clock set back
  no longer keeps a lapsed lease alive) (`client/daemon/apply.go:217-219`). The maintenance loop
  sets a timer for that moment instead of checking every 30 s, and a wake from sleep checks at once
  (`client/daemon/maintain.go:78-79,136-139`, `client/daemon/netwatch.go:173`).
- Otherwise one WireGuard peer per entry of `peers[]` that has at least one mesh address inside the
  map's `mesh_ranges` (§5.2), keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their cached PSKs and their sessions, whose
  keys are overwritten (`client/daemon/apply.go:417-421`, `client/datapath/kernel.go:553-564`,
  `client/wgdev/device.go:548-563`). Their routes stay (§5.4).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/kernel.go:503-513`, `client/wgdev/device.go:510-534`).
- **A step that fails is retried (v0.5.8).** Setting the address, routing the ranges, configuring
  the peers, the filter or the DNS hook each report failure; the map is applied again after 2 s,
  doubling up to 5 minutes (30 s while failed closed), and the failure is shown in status
  (`client/daemon/apply.go:20-28,557-586`). One peer the kernel refuses no longer keeps the others
  (in particular removals) from applying: on failure the kernel datapath applies each peer change
  singly, and it removes the peers it configured even when the device can't be read
  (`client/datapath/kernel.go:514-626`). A client MUST NOT leave a removed peer configured because
  an unrelated peer update failed.

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).
The coordinator may send such a peer with its keys and mesh addresses only — no endpoints, no
`pq_port`, no tranche, no version (`04 §5.2`; the live master always does, as it runs with
`-withhold-from-old-clients`). The client then gives it the relay path as its endpoint until the
peer's own handshake shows where it is, lets any relay carry it, and speaks the untagged forms to
it unless the map gives the peer `caps` (the master gives a bare entry both caps, so the tagged
forms are used with it) (`client/daemon/apply.go:387-414`). An exit node a node may use
(`exit: true`, §12) comes in full (name, endpoints, `pq_port`, `instance`) even when
`may_open` is false (`master/coord/netmap.go:210-221`).

**Peers that share a mesh address are left out (v0.5.11).** A mesh address belongs to one node. If
a map gives the same mesh address (IPv4 or IPv6) to two peers, or to a peer and this node, every
peer holding it is left out of the peer set — not configured on the datapath, no PQ exchange, no
relay path — and the map's other peers are applied as usual. The client logs it once per set and
shows it in status as a map error (`client/daemon/apply.go:311-331,357-360,482-500`). The datapaths
would otherwise disagree on where packets to the address go (the kernel picks the last peer, the
userspace device the first), and packets from it could not be told apart. A coordinator never
sends such a map; a client SHOULD refuse such peers the same way.

### 5.2 Mesh addressing

- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace) (`client/datapath/kernel.go:115-122`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:87-94`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/apply.go:263-273`). The previous address is not removed from
  the interface, but the inbound filter admits traffic only to the new address and cuts
  connections to the old one (`client/datapath/kernel.go:457-472`,
  `client/datapath/userspace.go:142-150`; §9).
- **Addresses are held to the mesh's ranges (v0.5.8).** The client keeps of the map's `mesh_ranges`
  (`core/api/api.go:308-313`) at most the first 8 that are canonical (no host bits), no wider than
  a /8, and wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
  (`client/daemon/daemon.go:782-801`; e.g. `192.168.0.0/13` fails). Then:
  - `self.mesh_ip4` outside those ranges is **not assigned**;
  - a peer's `mesh_ip4` / `mesh_ip6` outside them is left out of its allowed IPs, and a peer with
    no address left is **not a peer** (no WireGuard peer, no PQ exchange, no path selection);
  - each such address is named in the status error and logged once per set
    (`client/daemon/apply.go:254-273,344-356,481-490`).

  A client MUST apply the same checks: every address in a map becomes a route into the tunnel, and
  one outside the mesh would take traffic that was never the mesh's. A coordinator MUST send
  `mesh_ranges` that pass them and cover every address it assigns.
  **Interop note:** a map with no usable `mesh_ranges` — from a deployment whose `mesh_cidr` is
  not private or is wider than a /8 — leaves the client with **no address and no peers**. Keep
  `mesh_cidr` within private space.
- The mesh ranges themselves are routed to the tunnel (§5.4), not only per-peer host routes.
- **Interop note (IPv6):** the coordinator never assigns `mesh_ip6` (`04-netmap-and-policy.md`
  §1). The client shows `self.mesh_ip6` in `subspace status` (`mesh_ip6`) if a map carries one
  (`client/daemon/daemon.go:1581-1583`) but never assigns it to the interface (the only
  datapath use of `MeshIP6` is the peer AllowedIPs, `client/daemon/apply.go:345-353`), even though
  it installs `/128` routes to peers' `mesh_ip6`. Traffic a node sends to a peer's `mesh_ip6`
  therefore leaves with a non-mesh IPv6 source address and is dropped by the receiver's cryptokey
  routing check; and a node's inbound filter admits nothing new to any address but its
  `mesh_ip4`, so IPv6 sent *to* it is dropped as well. In practice **mesh IPv6 does not work in
  either direction**; mesh traffic is IPv4, and so is exit-node traffic (§12). A from-scratch
  client MUST NOT rely on IPv6 to or from an upstream node.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present, each only if it lies
in the mesh's ranges (§5.2) (`client/daemon/apply.go:344-353`). Nothing wider (no subnet routes),
except `0.0.0.0/0` on the one exit peer the user chose (§12.1). Kernel peers are configured with
*replace allowed IPs* (`client/datapath/kernel.go:536-537`).

Receive side (userspace device): a decrypted packet whose inner source is not in the sending peer's
allowed IPs is dropped (`client/wgdev/device.go:1565-1570`); the kernel does the same. Send side:
outgoing packets are routed to the peer whose allowed IPs contain the destination, single
addresses by exact match and anything else longest prefix first (`client/wgdev/device.go:821-834`).

A client MUST send mesh traffic to a peer with its own `mesh_ip4` as the inner IPv4 source and the
peer's `mesh_ip4` as the destination; anything else is dropped (traffic through an exit node is
the one exception, §12.3).

**No peer for a mesh address (v0.5.8, userspace device).** Because the whole mesh range is routed
into the tunnel, the OS hands the device packets for mesh addresses no peer has. Once the device
has been given its first peer set, it answers such a packet with an ICMP error written back to the
TUN, so the connection fails at once instead of timing out: IPv4 destination unreachable, **type 3
code 1** (host unreachable), quoting at most 548 bytes of the packet; IPv6 **type 1 code 3**
(address unreachable), quoting at most 1232 bytes. The error's source address is the packet's
destination. At most 10 a second in all (burst 10). No error is sent about an ICMP/ICMPv6 message
other than an echo request (for IPv6 also when it sits behind extension headers), a non-first
fragment, or a packet from or to an unspecified, loopback (IPv4 source), multicast or broadcast
address (`client/wgdev/icmp.go:15-125`, `client/wgdev/device.go:254-256,809-813`). The kernel
datapath refuses such packets itself (`ENOKEY`). This never reaches the wire. (While an exit node
is in use its `0.0.0.0/0` matches every IPv4 destination, so a packet for a mesh address no peer
has goes to the exit, which drops it, §12.)

### 5.4 Routes (local behavior; the "never in clear" rule is normative)

Routes through the mesh interface (`client/datapath/datapath.go:192-314`):

- one per allowed-IP prefix of every peer (`client/datapath/kernel.go:612`,
  `client/datapath/userspace.go:161-174`; the userspace datapath leaves out the exit peer's
  `0.0.0.0/0`, which is routed as below);
- one per mesh range (`SetMeshRanges`; `client/daemon/apply.go:274-279`,
  `client/datapath/kernel.go:628-635`, `client/datapath/userspace.go:176-183`);
- while an exit node is in use (userspace datapath only), `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and
  `8000::/1` (§12.2; `client/datapath/userspace.go:232-238,264-295`).

**Mesh routes are only ever added (v0.5.7).** Nothing removes a peer or mesh-range route before
the interface goes: not a peer leaving the map, not the lease running out, not quarantine. Traffic
for a mesh address the node has no peer for is dropped in the tunnel (kernel: `ENOKEY`; userspace:
the ICMP error of §5.3) instead of following the system's other routes. A client MUST keep the
mesh's ranges routed to its tunnel interface for as long as the interface exists, whatever the
state of its map, and MUST drop there what it has no peer for. (The exit routes are the only
routes the client removes while the interface stays: when the exit is turned off or becomes
unusable, §12.4.)

**Unreachable routes beneath the mesh ranges (Linux, v0.5.14).** The interface, and its routes,
go with the daemon: a daemon that exits, crashes or restarts leaves the mesh ranges to the
system's other routes (usually the default route, out in clear) until the next one has routed them
again. So on Linux, on both datapaths, each mesh range also gets a route of type **unreachable**
(`RTN_UNREACHABLE` = 7) with metric (`RTA_PRIORITY`) **2147483647** (2^31 − 1), in the main table,
protocol static, scope universe, through no interface; added with create|replace right after the
range's interface route (`client/datapath/datapath.go:256-289`, `client/datapath/kernel.go:234-243,350-352`,
`client/netlink/link.go:382-430`). It is never used while the interface's own route (metric 0) is
there, and it outlives the interface: packets to the range are then refused ("network
unreachable") instead of leaking. One that can't be added is logged once and tried again with the
next list; it is not a route error. Who removes them:

- a stop, restart or crash of the daemon, and the systemd unit's `service-stopped` (§11.3), leave
  them;
- `subspace down` and `subspace logout` remove the ones this process added
  (`client/daemon/daemon.go:1358,1366-1377,1383`, `client/datapath/datapath.go:219-254`);
- `subspace uninstall`, with the daemon gone, removes those to the ranges of the network map the
  node kept (verified against the pinned coordinator key; none if there is no such map), in the
  main table at that metric, and no other unreachable route (`client/cmd/subspace/install.go:251-262`,
  `client/daemon/daemon.go:803-822`, `client/datapath/leftovers.go:28-92`);
- otherwise a reboot, or `ip route del unreachable <range> metric 2147483647`.

macOS has no equivalent: there a mesh address follows the other routes while the daemon is down.
A replacement Linux client SHOULD do the same; this is local behavior and not visible on the wire.

A route that couldn't be added is remembered, retried with the next list and with the apply retry
of §5.1, and shown in status (`route_errors`; `client/datapath/datapath.go:130-158,316-335`,
`client/daemon/daemon.go:1440,1520-1525`; `12 §12.2.5`).

- Linux (both datapaths): main table (254), `RTPROT_STATIC`, scope **link** for IPv4 and universe
  for IPv6, unicast, output interface = mesh interface, no metric (`client/netlink/link.go:347-379`).
  Added with create|replace.
- macOS: `/sbin/route -q -n add -inet|-inet6 <prefix> -interface utunN`, removal (exit routes
  only) `/sbin/route -q -n delete … -interface utunN` (`client/datapath/darwin.go:116-130`).
- No default route (an exit node's two /1 routes cover it without replacing it), no policy
  routing, no fwmark.

### 5.5 Endpoints (initial)

A peer's endpoint candidates are the map's `peer.endpoints` after dropping what can't be an
underlay address: invalid entries, port 0, addresses with a zone, unspecified, multicast, loopback
and link-local addresses, **and any address inside the mesh's ranges** (it would loop into the
tunnel); IPv4-mapped addresses are unmapped and duplicates removed. Also dropped (v0.5.11):
addresses in the relay path prefix `fd73:7562:7370::/48` (the virtual addresses that
stand for a peer through a relay, §4.2; a peer listing one could have this node send its traffic
for that peer to another peer's relay path), `0.0.0.0/8` and `255.255.255.255`
(`client/daemon/daemon.go:824-856`; the path selector drops relay path addresses from candidates
too, `client/relaynet/paths.go:378-388`). A client MUST NOT use a candidate in the relay path
prefix as a peer's endpoint. (The master also drops such addresses from what nodes report,
`03-node-api.md`.) The resulting list is also what the userspace device takes as the peer's
expected handshake sources (§2.4). Path selection (`07-relay-protocol.md`) then orders them from
where this node is: the node tells the path selector
its local subnets and the addresses others see it at (`self.public_addr` and, on the userspace
datapath, the relay-observed mappings) (`client/daemon/apply.go:288-302,438-440`), and the selector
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
(`client/relaynet/paths.go:473-489`, `client/daemon/apply.go:441-444`). Path selection may change
it later via `SetEndpoint`; the path loop no longer runs every second but when there is something
to see (`07 §10.1 and §11.7`; `client/daemon/paths.go:16-56`).

`peer.endpoints` may include the peer's relay-observed NAT mapping (`04-netmap-and-policy.md`
§6.3); the client treats it like any other candidate.

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/kernel.go:542-549`, `client/wgdev/device.go:529-533`). This
keeps endpoints learned by roaming. The kernel datapath never sets an endpoint with a zone or an
unspecified address, and leaves an existing peer's endpoint alone while the device can't be read.

### 5.6 Persistent keepalive

Per peer (`client/daemon/apply.go:49-92,303-310,398-411`):

- **25 s** toward a peer if the node is "behind NAT" **and** the map lets that peer open
  connections to this node: an `inbound` rule names the peer (`peer`) or has one of the peer's
  mesh addresses among its `sources`;
- **25 s** toward the exit peer in use (§12.1) if the node is behind NAT, whatever the rules say:
  replies from the internet arrive unprompted through it;
- **0 (off)** otherwise.

"Behind NAT" is: none of the node's local candidate addresses (the first 8, default-route address
first) is both non-private and global unicast (`client/daemon/daemon.go:859-887`). It is worked out
at every apply, and again after a network change (§11.1). A peer this node only ever opens
connections to is reached when there is something to send.

Kernel peers always get the value set explicitly (`client/datapath/kernel.go:535-537`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed — and, on Linux, also keeps the kernel datapath (§8). Because the same
"behind NAT" test selects the userspace datapath on Linux, kernel-datapath peers normally have
keepalive off; only a Linux node behind NAT started with `-kernel` sends keepalives from the kernel.

---

## 6. Roaming (normative)

A client MUST send the response to a valid handshake initiation to the initiation's (unmapped)
source address, and MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake response (`client/wgdev/device.go:1411`),
- an authenticated transport packet (`client/wgdev/device.go:1534`),

except that a source which is a relay-path address counts only for the peer it stands for (§2.4).

**A valid initiation doesn't move the endpoint by itself (v0.5.14, userspace device).** Standard
WireGuard (the kernel module, wireguard-go) also takes an initiation's source as the peer's
endpoint at once. The userspace device answers there but takes the peer to be there — its
endpoint, and a source it is expected at under load (§2.4) — only once the session is confirmed
by the peer's first transport packet on it, coming from that same direct address
(`client/wgdev/device.go:1357-1368,1522-1534`). An initiation can be replayed by anyone who saw it,
and a restarted device has forgotten the timestamps that would refuse the replay; a replayed one
used to move the endpoint to the replayer. Both behaviors interoperate: the initiator sends
queued data or a keepalive right after the response (§8.1), which moves the endpoint. A client
SHOULD wait for the confirmation in the same way.

This is standard WireGuard roaming, and the client relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints and punched paths without touching sessions
(`client/relaynet/magicsock.go:27-32`, `client/relaynet/forwarder.go:17-22`). The kernel module does
the same natively.

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`client/daemon/daemon.go:677-687`). The PSK is
  **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until the PQ
  exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise psk2).
  Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes are retried
  every 5 s plus jitter (§2.4), and the queue is dropped after `RekeyAttemptTime` = 90 s
  (`client/wgdev/device.go:844-863,1642-1645`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange (§7.4 says who starts it).
- A client MUST NOT configure a zero PSK for a peer: an upstream peer never has one, so the
  handshake would simply fail. For the same reason a v0.5.x peer, which can't complete the keyx
  exchange (06 §10), never completes a WireGuard handshake with a v0.6.0-next node.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:616-660`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now, or 50 ms after the last initiation if one just went out (§2.4), if an endpoint is known | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:593-634` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/kernel.go:641-651`, `client/netlink/wireguard.go:322-327` |

The established WireGuard session is not torn down when a PSK is **replaced by a successor**; it
keeps running on its existing keys until the next handshake. `rekey=true` is passed on the PQ
**initiator** side (on the Ack, `client/pq/pq.go:1449`; the responder installs on the Conf with
`rekey=false`, `client/pq/pq.go:1330`), and for a peer that started over (§7.4); see
`06-suite-and-keyx.md` §7.

PSKs rotate every **30 s** (`pq.Rotate` = `keyx.Rotate`, `client/pq/pq.go:12-18,42`; 06 §7.1).
So on the userspace datapath a pair handshakes at every rotation, started by the side that
initiated the exchange, about every 30 s, and the 120 s timer rekey (§8.1) rarely comes due. On
the kernel datapath a new PSK waits for the kernel's own next handshake (every 120 s while
traffic flows), so most PSKs are installed and replaced without a session ever using them; the
session in use is always one agreed under a PSK at most about 120 s old, below the 150 s
fail-closed age (§7.3). **Interop note:** a peer MUST tolerate a handshake every ~30 s from a
userspace peer; standard WireGuard does (it is far above the 20 ms flood limit).

*(informative, v0.5.8)* A userspace session whose own 120 s rekey comes due within 2 s before the
peer's next PSK rotation (or up to 3 s after it was due) waits for the rotation's handshake until
3 s after that time, then goes ahead if none came, so the two don't handshake twice in a row
(`client/wgdev/device.go:219-224,1664-1682`).

### 7.3 Fail-closed

If no PQ exchange succeeds for **150 s** (`pq.MaxPSKAge` = `keyx.MaxAge`, `client/pq/pq.go:49`;
06 §7.1), or the peer's static KEM key (`mlkem_static_pubkey`, an sx1 KEM key, 06 §2.4) changes
in the map, the PQ manager installs a fresh **random** PSK (`06-suite-and-keyx.md` §7.4). New
handshakes then fail.

**The sessions go with the PSK (v0.5.8).** Right after installing that random PSK the client ends
every WireGuard session with the peer (`client/pq/pq.go:400-410,1475-1490`,
`client/daemon/wiring.go:350-359`):

- userspace: the peer's current, previous and unconfirmed sessions are retired and their keys
  overwritten; queued packets wait for the next handshake (`client/wgdev/device.go:568-580,636-652`);
- kernel: WireGuard's netlink interface has no such call, so the peer is removed and configured
  again as it was (allowed IPs, keepalive, the PSK it has now, the endpoint the kernel was sending
  to); its counters start over (`client/datapath/kernel.go:653-689`). If that fails the map is
  applied again at once.

A client MUST end a peer's sessions when it replaces the peer's PSK with a random one, and MUST
NOT keep a session completed by a handshake that was in flight at that moment (§2.4).

### 7.4 A peer that started over (v0.5.8)

A daemon holds its PSKs and sessions in memory, so a peer whose daemon restarted has neither, and
toward peers it may only answer it has no address to start the PQ exchange with. Therefore:

- Every session (tunnel start) of a client draws a random 8-byte token, sent as 16 hex characters
  in `instance` of each sync report (`client/daemon/daemon.go:562-569`, `client/daemon/sync.go:202-205`).
  The coordinator passes it, as `peers[].instance`, to the nodes that may open connections to that
  peer, and to the nodes that may use it as their exit node (`core/api/api.go:517`; `04 §5.4`;
  `master/coord/netmap.go:217-219`).
- A client remembers each peer's `instance` and `client_version` from the last map. When a later
  map carries a **different** `instance`, or a different `client_version`, for a peer it already
  knew, the peer started over (an update is a restart; a client that sends no token is recognised
  by its version changing). A value seen for the first time, or absent, says nothing
  (`client/daemon/apply.go:363-386`).
- For such a peer the client asks the PQ manager to replace the PSK now rather than at the next
  rotation (`pq.Manager.Renew`; `client/daemon/apply.go:469-480`, `06 §7.9`).
  When that PSK is installed, this side starts the WireGuard handshake whichever side made the
  PSK: `SetPSK` with `rekey=true`; on the kernel datapath, which can't be told to handshake, the
  peer's sessions are dropped (as in §7.3) (`client/daemon/daemon.go:616-649`).
- It then sends **one UDP datagram of one zero byte to the peer's `mesh_ip4`, port 9 (discard)**
  through the tunnel, so that there is a packet to handshake for
  (`client/daemon/daemon.go:650-675`). A receiving client needs no listener there: its inbound
  filter drops the datagram unless its policy admits the port; the handshake and the authenticated
  packet are what matter (the restarted peer learns where this node is).

A client SHOULD implement both halves: send `instance`, and re-key at once on a peer's change.
**Interop note:** a client that sends no `instance` keeps working, but after it restarts, a peer
that may only be answered by it learns nothing of the restart and keeps its old PSK; traffic flows
again only after the next PSK rotation between the two (within about 30 s, or 38 s when the side
without the lower key starts it; 06 §7). The master sends bare entries whether or not a node sends
a token (it runs with `-withhold-from-old-clients`, `04 §5.2`).

---

## 8. Datapath selection (per OS)

The choice is made once per tunnel start (`newSession`), from the host's addresses at that moment
(`client/daemon/wiring.go:164-190`, `client/daemon/daemon.go:1790-1807`):

| OS / flags | Rule | Source |
|---|---|---|
| any, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:132` |
| Linux, `subspace daemon -kernel` | **kernel** if the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/cmd/subspace/main.go:133`, `client/datapath/linux.go:15-33`, `client/datapath/kernel.go:63-79`, `client/netlink/client.go:163-192` |
| Linux, no flag, **behind NAT** (§5.6: no non-private global-unicast address among the first 8 local addresses) | **userspace** (logged with the reason) | `client/daemon/daemon.go:1803-1804` |
| Linux, no flag, not behind NAT | as with `-kernel` | `client/datapath/linux.go:26` |
| macOS | always userspace on utun (`-kernel` has no effect) | `client/datapath/darwin.go:20-33` |
| others | unsupported | `client/datapath/other.go` |

`-userspace` and `-kernel` together are refused (`client/cmd/subspace/main.go:151-153`). The probe
needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

Rationale (informative): kernel WireGuard owns its UDP port, so the daemon can neither send nor
answer punch probes from it, and a kernel node that fell back to a relay stayed relayed. `-kernel`
is meant for hosts behind a 1:1 NAT that everyone reaches directly (cloud elastic IPs), which the
address test classifies as "behind NAT".

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/sync.go:198`); the
coordinator stores anything other than `"kernel"`/`"userspace"` as empty
(`master/coord/nodeapi.go:467-474`). In **enrollment** (`EnrollStart.datapath`) the value is a
guess: `"kernel"` on Linux unless the rule above selects userspace (`-userspace`, or behind NAT
without `-kernel`), otherwise `"userspace"` (`client/daemon/daemon.go:1212-1215`).

**Exit nodes need the userspace datapath** on both sides (§12): a Linux node that is to use an exit
node, or to be one, runs `subspace daemon -userspace` (a host with a public address would
otherwise get the kernel datapath). The kernel datapath reports the exit as an error and goes on
without it. None of this changes the wire protocol between peers.

### 8.1 Userspace device timers (informative)

The userspace device (`client/wgdev`) has **no periodic tick**: one timer is set for the earliest
moment anything is due for any peer, and nothing wakes while nothing is
(`client/wgdev/device.go:1588-1736`). What is done when due:

- Retries an initiation `RekeyTimeout` (5 s) plus jitter (§2.4) after the last one while a
  handshake is in progress; gives up after `RekeyAttemptTime` (90 s) and drops queued packets.
- The initiator of a session rekeys when the session is ≥ 120 s old, with or without traffic
  (subject to the wait for a PSK rotation, §7.2), or after 2^60 messages. Only the initiator of a
  session rekeys on time.
- Sends a keepalive (empty transport message) 10 s after receiving **data** that nothing was sent
  since, and every `Keepalive` interval when persistent keepalive is on. A received keepalive is
  not data and is not answered (`client/wgdev/device.go:1536-1543,1654-1658`).
- After consuming a handshake response, sends queued packets or, if none, a keepalive so the
  responder can confirm the session (and take this node to be at that address, §6)
  (`client/wgdev/device.go:1415-1426`).
- A session past `RejectAfterTime` (180 s) is over in both directions and its keys are overwritten
  at once. Age is the larger
  of what the monotonic and the wall clock say (`wireguard.Elapsed`,
  `core/wireguard/noise.go:54-64`), so a session doesn't outlive a sleep; if the session in use
  ends that way while the monotonic clock makes it younger than 170 s, the device starts the
  handshake that replaces it instead of waiting for a packet to send
  (`client/wgdev/device.go:242-246,682-707,1493-1505`).
- Sends cookie replies (mac2 demanded) under load as in §2.4.
- A failed write counts as "sent" for the keepalive timers, as in the kernel and wireguard-go
  (`client/wgdev/device.go:326-330,884-890`).
- A read of the socket or the TUN that fails is retried after 10 ms, doubling to 1 s; after 8
  failures in a row the daemon is told and replaces the whole session (§11.2;
  `client/wgdev/device.go:284-291,759-785`).
- Not implemented (differs from wireguard-go, harmless for interop): the "no reply after
  KeepaliveTimeout + RekeyTimeout → new handshake" rule.

---

## 9. Packet filter position (normative placement, semantics in 04)

Inbound policy is enforced **at the destination**, on decrypted packets arriving from the mesh.
New connections are admitted only to the node's own mesh address, and connections a peer opened
are cut when the rules stop allowing them (`04-netmap-and-policy.md` §13.1). Outbound is not
restricted, with one exception: **a cut connection stays cut in both directions** — the node's own
packets on it are dropped too, so a server here can't go on streaming to a peer whose access was
revoked, and the node's next packet can't bring the connection back. An ICMP error is accepted
only as related to a connection, and only from the peer at that connection's far end; ICMP starts
a connection only with an echo request (the userspace filter, `client/filter/filter.go:466-480,548-556`;
the kernel table since v0.5.13/v0.5.14, below). An exit node passes its clients' internet traffic
in addition (§12.3).

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input), `output` (hook output) and `forward` (hook
  forward), priority **0**, policy accept (`client/netlink/nftables.go:250-349,848-1130`,
  `client/datapath/kernel.go:29-30,855-905`). `IF` is `subspace0`, `L` the mesh address, `E` the
  table's lease end:
  - sets: `peers4` (`ipv4_addr . ipv4_addr`, each current peer address paired with itself, so a
    lookup is an equality test) and `peers6` likewise; `newsrc4` / `newsrc6` (one address each,
    size 65536, `flags dynamic`) for the per-source limit; `lease` (an interval set of type
    time, one interval from the epoch to `E`);
  - `input`: `iifname IF jump mesh`; then, per local address,
    `iifname != IF iifname != "lo" ip daddr L counter drop` (§9.1);
  - `output`: `oifname IF meta time != @lease counter drop`;
    `oifname IF ct mark & 0x40000000 != 0 counter drop`;
  - `forward`: `iifname IF meta time != @lease counter drop`, the same for `oifname IF`;
    `iifname IF ct state established accept`; `iifname IF ct state related ip saddr . ct original
    ip saddr @peers4 accept` and the same with `ct original ip daddr` (ip6 likewise);
    `iifname IF counter drop` — nothing new is forwarded from the mesh;
  - chain `mesh`: `meta time != @lease counter drop`; `ct mark & 0x40000000 != 0 counter drop`;
    `ct state established accept`; per local address, `ct state related ip daddr L ip saddr . ct
    original ip saddr @peers4 accept` and the same with `ct original ip daddr`; `ct state related
    counter drop`; `ct state invalid drop`; `ct state new add @newsrc4 { ip saddr ct count over
    4096 } counter drop` (ip6 likewise); `ip daddr L jump allow`; `counter drop`;
  - chain `allow`: one accept rule per allowed (source set, protocol, ports), and for ICMP and
    ICMPv6 one per type that may start a connection: the echo request alone (type 8, or 128 for
    ICMPv6) (`client/netlink/nftables.go:212-248`).

  An ICMP error thus passes only from the far end of the connection it quotes — the connection's
  original source or destination, whichever is not this node — and, arriving at the node, only to
  its own address: conntrack by itself checks only that an error is addressed to the quoted
  packet's source, so any peer could end the node's connections to other peers (v0.5.14).
  **Connection limit:** each source address may hold 4096 connections through the interface; a
  new one beyond that is dropped, so one peer with one open port can't fill the host's conntrack
  table. The counts start over whenever the table is replaced (`client/datapath/kernel.go:333-352`).
  **Lease (v0.5.14):** the table passes nothing through the interface, either way, once the
  kernel's wall clock (`meta time`) is past `E`. The daemon sets `E` 10 minutes ahead
  (`DefaultLease`, `datapath.Options.Lease`) and renews it when less than 9 minutes are left, or
  more than 11 (the clock was set back), i.e. about every minute, by one transaction that deletes
  the old interval and adds the new one and changes nothing else (the connection counts stay)
  (`client/datapath/kernel.go:815-853`, `client/netlink/nftables.go:1185-1200`). Kernel WireGuard
  and this table outlive the daemon; a daemon that died and was not started again no longer leaves
  every peer reaching the node with its old keys and rules for good. A kernel that refuses `meta
  time` or `connlimit` (before 5.4) gets the table without the limit and the lease, which is logged
  (`client/datapath/kernel.go:771-807`). The table also lists the current peers' addresses, so it is
  applied again when they change (`client/datapath/kernel.go:604-626`).

  The table is replaced atomically, but only when it differs from what this process last
  installed **or** the kernel's nf_tables ruleset generation shows that anything was committed
  since (another program may have flushed the ruleset) (`client/datapath/kernel.go:758-807`,
  `client/netlink/nftables.go:1178-1183,1226-1238`). **The ruleset is also watched (v0.5.11)**:
  every 3 s, and whenever status is read, the datapath compares the generation with its last
  commit and, if anything was committed since (or its last attempt failed), applies its table
  again; while nothing was, it renews the lease when due. A table that was gone (`nft flush
  ruleset`, a reload of `nftables.service`) is logged as restored and counted; a failure to put it
  back is logged once and shows as `guard_error` (§9.1) (`client/datapath/kernel.go:326-449,474-488`).
  A client SHOULD notice its filter being removed and restore it promptly. Right after the
  interface is created and before any map, the table is applied with **no rules and no local
  address**, so nothing new is admitted until the first map (`client/datapath/kernel.go:384-388`).
  When the rules change — or a peer source appears that this process hasn't judged yet, e.g. after
  a daemon restart — conntrack entries of peer-opened connections to the mesh address that the
  rules don't allow are **marked** with bit 30 (`CutMark = 0x40000000`) over ctnetlink, and the
  table drops marked entries in both directions; if marking fails they are deleted instead
  (`client/datapath/kernel.go:695-756`, `client/netlink/conntrack.go:136-212`). The cut stays owed
  until it has been done.
  Note: a drop in another table (ufw, firewalld) still wins; host ports that Docker publishes
  via DNAT are **not** reachable over the mesh on this datapath (they traverse `forward`); and the
  conntrack mark bit 30 is taken by subspace on hosts that use connection marks themselves.
- **Userspace datapath:** a stateful filter inside the datapath. Inbound packets are checked
  **after decryption and after the cryptokey source check, before being written to the TUN**
  (`client/wgdev/device.go:1565-1574`, `client/datapath/userspace.go:78-85`). Outbound packets are
  judged and recorded **where they are read from the TUN**, before the device has them: a packet
  on a connection the rules cut is dropped there (v0.5.8) (`client/datapath/userspace.go:58-76`,
  `client/filter/outbound.go:5-21`). The datapath hands the mesh address to the filter on
  `SetAddress` (`client/datapath/userspace.go:142-150`); a new filter has no local address and no
  rules and drops everything inbound until both are set (`client/filter/filter.go:118-121,466-469`).
  On Linux this datapath also installs the guard-only form of the `subspace` table (§9.1). It has
  no lease and no per-source limit: the userspace filter's flow table bounds each peer itself,
  and its TUN goes with the process.
- **Connections survive a daemon restart on the userspace datapath.** On `Close`
  the filter's flow table is written to `<state dir>/flows.json` (mode 0600); the next daemon
  process reads and removes it when it opens the datapath, and takes it over if it is at most
  2 minutes old (`client/datapath/userspace.go:41-43,97-106,214-224`, `client/daemon/daemon.go:441-443`).
  Nothing is admitted on the file's word alone: flows the remote side opened pass nothing until
  the first rule set has judged them, flows to an address that is no longer local are dropped, and
  every flow keeps its expiry (`client/filter/filter.go:228-284`). An update re-executes the
  daemon, so without this every established connection into a userspace node would be cut. The
  kernel datapath needs no such file: conntrack outlives the daemon.

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending peer to filter.

### 9.1 The mesh address is reachable through the tunnel only (v0.5.6; macOS pf anchor v0.5.14)

The filter judges what arrives through the mesh interface. An OS that answers for a local address
on any interface (Linux does) would otherwise let a host on the same link as another interface
reach services on the mesh address with no policy applied. A client MUST keep its mesh address
unreachable from its other interfaces, or not expose services on it.

| Datapath | How | Not shielded when |
|---|---|---|
| Linux kernel | the `input` chain's drop rule above, part of the policy table | the table for the current address is not in place (`client/datapath/kernel.go:474-488`) |
| Linux userspace | table `subspace` in its guard-only form: just the `input` chain with that drop rule, applied when the address is set (needs nf_tables); since v0.5.14 watched like the kernel table: every 3 s and whenever status is read, put back if another program committed to the ruleset since, a removal logged as restored | the table couldn't be installed or put back; the address is set all the same (`client/datapath/kernel.go:83-208`) |
| macOS | a pf anchor (below), and the kernel's own check: it drops a packet that arrives on an interface other than the one holding its destination address | the anchor is not in place **and** IP forwarding is on (`net.inet.ip.forwarding` or `net.inet6.ip6.forwarding` ≠ 0: Internet Sharing, Docker, a virtual machine's shared network; XNU skips the check then) or `check_interface` = 0 (`client/datapath/darwin.go:162-196`) |

**macOS pf anchor** (`client/datapath/darwin_pf.go`). The guard is the anchor
**`com.apple/000.subspace`**, which the stock `/etc/pf.conf` evaluates through its
`anchor "com.apple/*"` line, so no system file is edited. pf evaluates the anchors under
`com.apple` in the order of their names and a matching `quick` rule ends the evaluation; the name
sorts before Apple's own (`200.AirDrop` and on), so no `pass quick` rule there can admit a packet
for the mesh address before the guard has seen it (`client/datapath/darwin_pf.go:19-27`). For each
mesh address `A` on the utun `IF` the anchor holds (`client/datapath/darwin_pf.go:50-66`):

```
pass in quick on lo0 inet from any to A no state
block drop in quick on ! IF inet from any to A
```

(`inet6` for an IPv6 address). It is loaded with
`/sbin/pfctl -a com.apple/000.subspace -f -` when the address is set, but only if the main
ruleset, as `pfctl -s rules` prints it, has a line of exactly three fields
`anchor "com.apple/*" all` (a restricted form would leave directions or interfaces unguarded);
otherwise the guard is "not in place" and pf is not touched (`client/datapath/darwin_pf.go:99-162`).
The daemon then takes a reference on pf being enabled (`pfctl -E`, the token parsed from
`Token : N` in the output and kept in `/var/run/subspace-pf.token`, mode 0600) and checks the
result: pf enabled (`pfctl -s info` says `Status: Enabled`), the main ruleset still evaluating the
anchor, the anchor holding a `block` rule containing `on ! IF ` and ending in each address
(`pfctl -a … -s rules`), and no interface but `lo0` and the utun marked `(skip)` in
`pfctl -s Interfaces -v` (`client/datapath/darwin_pf.go:164-233`). pfctl's queries are read from
standard output only: it writes notices such as "No ALTQ support in kernel" to standard error
(`client/datapath/darwin.go:62-66`). Every 10 s the check runs again and the anchor is loaded
again if anything is missing, with a new reference if pf was disabled (`pfctl -d` drops every
reference); a restore is logged and counted, and a guard that can't be installed is logged once
per distinct reason (`client/datapath/darwin_pf.go:78-97,247-283`). On close the anchor is emptied
(`pfctl -a … -F rules`) and the reference given back (`pfctl -X token`); a killed daemon's
reference (from the token file) is given back, and the anchor `com.apple/subspace` that pre-release
builds used is emptied, when the next datapath opens and by `RemoveLeftovers` (run by
`subspace uninstall`), which also empties `com.apple/000.subspace`
(`client/datapath/darwin_pf.go:285-325`, `client/datapath/leftovers_darwin.go:12-26`). Limits: a
rule the main ruleset evaluates before `anchor "com.apple/*"`, and `rdr pass`/`nat pass` rules, are
outside the guard's reach; a removed guard is missing for up to 10 s; connections pf already keeps
state for are not re-checked when the rules load.

While the address is not shielded the daemon says so in status (`guard_error`;
`client/daemon/daemon.go:1445,1526-1530`, `client/datapath/datapath.go:101-128`) and, on every
OS since v0.5.14, does not start the managed sshd on it and stops one that runs, unless the
operator accepted that with `subspace ssh server unguarded` (state `ssh_server_unguarded`). A
watch looks at the guard every 5 s and tells the sshd loop when it changes
(`client/daemon/daemon.go:970-1040,1128-1136`; `09-ssh.md`, `12-local-interfaces.md`).

---

## 10. OS DNS integration (local behavior; informative)

Mesh DNS is best effort: the tunnel works without it (`client/daemon/wiring.go:218-230`). The
stub resolver (`client/meshdns`, records from the NetMap — see `04-netmap-and-policy.md` §14) listens
at an address chosen by the DNS hook (`client/oshook/oshook.go:214-260`). Before any hook runs, the
client lowercases the domains, drops search domains that are not valid domain names, and
refuses a `mesh_domain` that is not one (`client/oshook/oshook.go:305-350`; rules in 04 §14.2).

| Host | Hook | Stub listen | Non-mesh queries |
|---|---|---|---|
| macOS | write `/etc/resolver/<mesh_domain>`: `nameserver 127.0.0.1` / `port 53530` / `timeout 2` | `127.0.0.1:53530` (+ `127.0.0.1:53` for all queries) | not sent to the stub, unless the map has `dns_upstreams` (v0.5.0): then every network service's DNS servers point at the stub (saved and restored) |
| Linux where lookups go through systemd-resolved (`resolvectl` present, and `/etc/resolv.conf` names `127.0.0.53`/`127.0.0.54` or nsswitch `hosts:` lists `resolve` before `dns`) | `resolvectl dns IF 127.77.0.53`; `resolvectl domain IF ~<mesh_domain> <search…>`; `resolvectl default-route IF false`; removal `resolvectl revert IF` | `127.77.0.53:53` (v0.5.14; was `127.0.0.1:53530`) | not sent to the stub, unless the map has `dns_upstreams`: then routing domain `~.` and `default-route true` |
| Linux otherwise (including systemd-resolved in "uplink" mode) | rewrite `/etc/resolv.conf` in place (through a symlink if it is one) with a first line `# Managed by subspace …`, `nameserver 127.77.0.53`, other lines kept, a merged `search` line; original saved to `<state>/resolv.conf.orig` and restored on down | `127.77.0.53:53` | forwarded by the stub: to `dns_upstreams` first when the map has them, then to the original nameservers (port 53) |

Both Linux methods listen on `127.77.0.53:53`, a loopback address of the stub's own on a
privileged port (`client/oshook/linux_dns.go:19-27,43-46,72-73,135-137`): a kernel datapath's
interface, and resolved's per-link settings with it, can outlive a daemon that died, and with an
unprivileged port any local user could then have answered the host's DNS. (resolved accepts any
loopback server but its own stubs.) `subspace doctor` warns when
`net.ipv4.ip_unprivileged_port_start` makes port 53 bindable by everyone (`client/cmd/subspace/tools.go:351-353`).

**macOS DNS watchdog (v0.5.14).** The macOS settings (`/etc/resolver/<mesh_domain>`, and with
`dns_upstreams` the network services' DNS servers) are files and preferences that outlive a daemon
that died, and macOS lets any user bind a port below 1024 on the wildcard address, so no port
choice keeps others from answering there. Before the daemon runs (after the check of §11.3), it
starts `subspace dns-watchdog <state dir>`, a process in a session of its own whose stdin is a
pipe only the daemon holds; when the daemon ends in any way, the pipe closes and the watchdog puts
the system's DNS back (`RestoreDNS`: resolver files removed, the services' servers restored) and
exits. It holds a lock file `dns-watchdog.lock` in the state directory while it runs, and a new
watchdog takes the lock before it reports ready, so a daemon that starts again sets up DNS only
after the previous watchdog is done; it waits up to 10 s for that and goes on (logging it) if it
takes longer (`client/oshook/dnswatch.go:22-80`, `client/cmd/subspace/main.go:168-195`). Linux has
no watchdog: the systemd unit's `service-stopped` (§11.3) restores DNS there.

The hook is (re)installed when what the map asks of it changes (`client/daemon/apply.go:525-538`).
The client doesn't poll whether a managed configuration was
overwritten: the hook reports when a file it depends on was written, and the client also looks
2 s, 5 s, 15 s and 45 s after the tunnel came up and every 5 minutes; overwrites in the first
minute are expected and not counted (`client/daemon/dns.go:12-31,66-97,153-181`). A stub address
that couldn't be listened on (UDP and TCP, or not at all) is tried again after 5 s, doubling up to
5 minutes (`client/daemon/dns.go:19-22,109-147`), and DNS settings left by an earlier process are
restored when the daemon starts, before it listens on its socket (`client/daemon/daemon.go:202-209`),
and again when a session starts (`client/daemon/wiring.go:219-222`).

**Failing closed keeps mesh names inside.** With the lease over or the node
quarantined, the stub keeps the mesh domain but has no records in it, and the short names the
search domains had made resolvable are answered NXDOMAIN by the stub instead of going to the
system's own resolvers (`client/daemon/apply.go:501-524`; `04 §14.4`).

The forwarding order, local-only names, the pause after unreachable fallbacks, the TCP
listener and crash recovery are specified in 04 §14.2–§14.3. While an exit node is in use the
stub's own forwarding sockets are not pinned (§12.2): queries to resolvers on the local network
keep their more specific routes, and any other resolver is reached through the exit.

---

## 11. Lifecycle (informative)

Bring-up order (`client/daemon/wiring.go:164-241`): choose the datapath (§8) → open it (interface,
port, MTU, empty filter or the flow table carried over, §9) → the managed sshd's manager → open
the PQ socket on port+1 and give it the WireGuard identity → relays and path selector → control
client (coordinator authenticated by the pinned mesh root, `03-node-api.md`) → DNS hook recovery
and stub → apply the cached NetMap (in its closed form if its lease is over: address, mesh ranges
and DNS only; `client/daemon/daemon.go:583-614`) → start the sync, maintenance (with the DNS
watch), path, sshd (with the guard watch of §9.1) and network-watch loops. Tear-down
(`client/daemon/daemon.go:516-555`): the exit routes and socket pinning (§12.4), relays,
forwarder, PQ, sshd, DNS hook, stub, then the datapath (kernel: delete link and table; userspace:
save the flow table; Linux: the unreachable routes of §5.4 stay). Nothing is applied once the
session is over (`client/daemon/apply.go:236-240`).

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

Either is followed by a **kick**, at most one per 5 s (`client/daemon/netwatch.go:152-200`):

0. while an exit node is in use, the daemon's sockets are pinned to the interface that now has the
   default route, if it changed (§12.2);
1. a new control client (own connections) and a sync at once, reporting the addresses as they are
   (a sync loop that is waiting out a failure that got no answer from the coordinator stops
   waiting; one the coordinator answered, e.g. with `Retry-After`, is waited out;
   `client/daemon/sync.go:234-272`, `03-node-api.md`);
2. the relays are registered again;
3. the map's lease is checked now (the node fails closed at once if the sleep outlasted it);
4. the search for direct paths starts over, and the map is applied again (NAT status, keepalives
   and candidate order depend on the machine's addresses);
5. PQ exchanges that had backed off are tried now and overdue rotations begin (`06-suite-and-keyx.md`);
6. WireGuard sessions that are over by the wall clock are ended and their keys overwritten
   (userspace; the kernel keeps its own time) (`client/wgdev/device.go:654-680`,
   `client/datapath/kernel.go:691-693`);
7. certificate renewal backoff is cleared and the maintenance, sshd and path loops look now.

A replacement client SHOULD do the equivalent; item 3 and the wall-clock rule of §5.1 are the
security-relevant part (a sleeping laptop must not wake with peers the coordinator revoked a day
ago). No wire format is involved.

### 11.2 A tunnel that fails (v0.5.8)

- A tunnel start that fails (port still held by the process being replaced, no utun for a moment,
  no network yet at boot) is tried again after a wait that doubles each time
  (`client/daemon/daemon.go:445-497`).
- When the device's socket or TUN, or the PQ socket, keeps failing, the session is taken down and
  a new one started: at once if the old one had lasted, otherwise with the growing wait
  (`client/daemon/wiring.go:109-159`).

### 11.3 Starting and stopping the daemon (v0.5.14)

- **One daemon per socket.** Before it touches anything (DNS, the socket, the macOS watchdog), a
  daemon that starts sends `status` to its CLI socket (default `/var/run/subspace.sock`) and waits
  up to 5 s for an answer. If another daemon answers, it refuses to start, with an error naming
  that daemon's version (if it looks like one), and **exits with status 3**; a socket file nobody
  answers on is no daemon (`client/daemon/socket.go:353-388`, `client/daemon/daemon.go:195-201`,
  `client/cmd/subspace/main.go:113-124,154-159`). A second daemon used to take over the first one's
  socket and fight it for the interface and the system's DNS.
- **The systemd unit** (written by `subspace install`, `client/cmd/subspace/install.go:26-62`) has
  `Restart=always`, `RestartSec=2`, `RestartPreventExitStatus=3` (a daemon refused for the reason
  above leaves the unit failed instead of restarting every 2 s), and
  `ExecStopPost=-/usr/local/bin/subspace service-stopped`. That hidden command runs once the daemon
  has stopped, whatever stopped it: unless a daemon still answers on the socket (one run by hand),
  it removes what a daemon killed without cleaning up leaves — the kernel WireGuard link
  `subspace0` (only a link of kind `wireguard`), the nftables tables `subspace` and
  `subspace_exit` — and restores the system's DNS; the unreachable routes of §5.4 stay, so nothing
  leaks before the restart. "-": a failure there neither fails the unit nor holds up the restart
  (`client/cmd/subspace/stopped.go:19-67`, `client/datapath/leftovers.go:28-92`). Under
  `Restart=always` it runs between the old process and the new one, which builds everything again.
- **macOS:** the DNS watchdog of §10 does the DNS part; the utun goes with the process, and the
  next start (or `RemoveLeftovers`) gives back a killed daemon's pf reference and empties stale
  anchors (§9.1).
- **`subspace down`** and **`subspace logout`** remove the unreachable routes this process added,
  then stop the session; **`subspace uninstall`** stops and removes the service, then removes the
  leftovers above and the unreachable routes beneath the kept map's ranges (§5.4).

None of this is visible to peers; a replacement client SHOULD keep a dead daemon's tunnel from
carrying traffic with stale keys and rules (the lease of §9 is the backstop when nothing runs).

---

## 12. Exit nodes (v0.6.0-next; optional for a client)

An exit node is a mesh node that forwards other nodes' internet traffic (IPv4 only) and NATs it
behind its own address. The master decides who may use which exit (`master node exit NODE USERS`;
`core/policy/policy.go:152-171`; data model in `13`), and says so in the map (`04`):

- in the **exit's** map, `self.exit: true` and `exit_clients`, the `mesh_ip4` of every node that
  may use it (`core/api/api.go:326-329,487-489`);
- in a **client's** map, the exit as a peer with `exit: true` (`core/api/api.go:541-544`), even
  when no policy rule connects the two (`may_open` may be false; the entry is then still full,
  §5.1); the exit's own address stays as closed to the client as the rules make it
  (`master/coord/netmap.go:175-221`).

Using an exit is the user's choice per node; it is never automatic. A client that doesn't
implement exit nodes configures the `exit: true` peer like any other peer and serves no one; the
rest of this section is what upstream does, for a client that implements it.

### 12.1 Choosing an exit and configuring the peer

- `subspace exit NAME` chooses one, `subspace exit off` none, `subspace exit` shows the choice
  (socket request `{"cmd":"exit","name":NAME}`, allowed to every CLI user; `""` or `"status"`
  only shows it; `12-local-interfaces.md`). `NAME` must be a valid label (`validate.Label`:
  lowercase letters, digits, inner hyphens, not reserved); the choice is saved in the state as
  `exit_node` (`""` for none) and the current map applied again at once
  (`client/daemon/exit.go:142-167`, `client/state/state.go:49-51`, `client/daemon/socket.go:112,312-317`).
- At each apply, the exit peer is the **first** entry of `peers[]`, among those that become peers
  at all (§5.1, §5.2), with `exit: true` and `name` equal to `exit_node`. Nothing is used while
  the lease is over or the node is quarantined (`client/daemon/apply.go:332-336,402-410`).
- That peer's allowed IPs get **`0.0.0.0/0`** after its mesh address(es) (§5.3), and it gets the
  25 s persistent keepalive when this node is behind NAT (§5.6), whatever the rules say, so that
  replies from the internet can reach a node behind NAT. No other peer gets anything wider than
  its host addresses.
- Inner packets to the internet carry this node's `mesh_ip4` as their source (the only address on
  the interface); replies come back from the exit with internet sources, which the exit peer's
  `0.0.0.0/0` admits through cryptokey routing, and are judged by this node's filter as replies to
  connections it opened (§9). An ICMP error from a router beyond the exit is not from the far end
  of the connection it quotes, and is dropped (§14).

### 12.2 Routes and the daemon's own sockets

Only a datapath that can route everything into the tunnel can use an exit: the **userspace**
datapath (Linux and macOS). With the kernel datapath, `exit_error` says "this datapath can't use
an exit node (it needs the userspace one)" and nothing changes (`client/daemon/exit.go:16-21,61-73`).

When the exit is to be used (`client/daemon/exit.go:74-107`):

1. **The physical interface** is found, the one with the IPv4 default route outside the tunnel
   (`client/bypass/bypass_darwin.go:30-71`, `client/bypass/bypass_linux.go:26-61`):
   - macOS: `/usr/sbin/netstat -rn -f inet`, the first `default` row whose `Netif` column is not
     the mesh interface, not `utun*` and not `lo*`, and names an interface that exists;
   - Linux: `/proc/net/route`, the rows with Destination and Mask `00000000`, not on the mesh
     interface, the one with the lowest Metric.

   None found: `exit_error` is the reason and the exit is not used.
2. **The daemon's own sockets are pinned to it** (`client/bypass/bypass.go:3-105`): on macOS with
   `IP_BOUND_IF` and `IPV6_BOUND_IF` set to the interface index (either may fail on a socket of the
   other family; one must succeed), on Linux with `SO_BINDTODEVICE` to its name. Without this, the
   routes of step 3 would send the tunnel's own traffic into the tunnel. Pinned are the long-lived
   UDP sockets, re-pinned whenever the interface changes — the userspace WireGuard socket, which
   also carries relay UDP, punches and echo requests (§4.2) (`client/datapath/userspace.go:112-115`),
   the PQ socket (`client/pq/pq.go:280`), and the relay manager's own UDP socket where there is
   one (`client/relaynet/relaynet.go:188-194`) — and every socket created while pinning is on: the
   control client's connections to the coordinator (`client/control/control.go:134-135`), the
   relays' TLS connections (`client/relaynet/relaynet.go:516`) and the probe that finds the
   default source address (`client/daemon/daemon.go:1778-1783`). Unpinning sets
   `IP_BOUND_IF`/`IPV6_BOUND_IF` to 0, or `SO_BINDTODEVICE` to `""`. A socket that can't be pinned
   is logged, not fatal. Not pinned: the DNS stub's forwarding sockets (§10), the restart nudge of
   §7.4 (it goes into the mesh) and the managed sshd.
3. **Routes** `0.0.0.0/1` and `128.0.0.0/1` go to the mesh interface, which together cover all of
   IPv4 without replacing the default route (step 1 keeps finding it), and `::/1` and `8000::/1`,
   so that IPv6, which no exit carries, goes into the tunnel too instead of leaving outside it
   (`client/datapath/userspace.go:232-238,264-295`). More specific routes keep winning: the local
   network's own subnets and the mesh ranges stay where they are. In the device, IPv4 then matches
   the exit peer's `0.0.0.0/0`; IPv6 matches no peer and is answered with ICMPv6 address
   unreachable (§5.3), so applications fall back to IPv4 at once: **IPv6 is dropped**, not leaked.
   An IPv4 route that can't be added is an error: the routes added are taken away and the exit is
   not used; an IPv6 route that can't be added is reported as an apply error (retried, §5.1) but
   the exit stays in use.
4. Then the session is **kicked** (§11.1): connections made before the change (to the coordinator,
   the relays) now lead nowhere and are made anew, pinned.

While in use, every apply looks for the default-route interface again and re-pins if it changed,
and so does every kick, first thing (a network change, a wake): the daemon's sockets follow the
machine to its new network (`client/daemon/exit.go:109-126`, `client/daemon/netwatch.go:158-160`).
Taking the exit out of use removes the four routes, unpins every socket and kicks again.

### 12.3 Serving as an exit node

When the map is live and has `self.exit: true`, the node serves the `exit_clients`
(`client/daemon/exit.go:40-59`). Only the **userspace datapath on Linux** can
(`client/datapath/userspace.go:227-262`): with the kernel datapath the apply fails with "serving
as an exit node: needs the userspace datapath", on macOS with "an exit node must be a Linux host";
either is an apply error (retried, shown in status) and nothing is forwarded. To serve
(`client/datapath/kernel.go:218-232`):

- **IP forwarding:** `1` is written to `/proc/sys/net/ipv4/ip_forward`. It is left on when the node
  stops serving (other software may rely on it).
- **Table `subspace_exit`** (an nftables `inet` table, replaced atomically; no other table is
  touched; `client/netlink/exit.go:5-84`), `IF` = the mesh interface:

  ```
  chain forward     { type filter hook forward priority 0; policy accept;
      iifname IF oifname IF counter drop
      iifname IF meta nfproto ipv6 counter drop
      oifname IF ct state established,related accept
      oifname IF counter drop }
  chain postrouting { type nat hook postrouting priority 100; policy accept;
      iifname IF meta nfproto ipv4 masquerade }
  ```

  so IPv4 from the tunnel goes out of the other interfaces, masqueraded, and only replies come
  back in. When `exit_clients` becomes empty the table is deleted.
- **The filter** (`client/filter/filter.go:151-200,455-465`): a decrypted packet (it has passed
  cryptokey routing, so its source is the sending peer's `mesh_ip4`) whose destination is not
  this node's address passes to the OS, and is counted, only if its source is one of
  `exit_clients` and its destination is a public IPv4 address: not in `0.0.0.0/8`, `10.0.0.0/8`,
  `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`,
  `192.168.0.0/16`, `198.18.0.0/15`, `224.0.0.0/3`, nor in the mesh ranges. Everything else is
  judged as in §9 (nothing new to anything but this node's own address). The OS's conntrack, not
  the filter, admits the replies; the device sends them to the client by its `mesh_ip4`.

**Interop note:** an exit's forwarding is subject to every other nftables/iptables table on the
host: a forward drop elsewhere (ufw, firewalld, Docker's `FORWARD` policy) wins. The table is not
deleted when the datapath closes (only when the node stops serving while running, by
`service-stopped` and by uninstall, §11.3); with the interface gone its rules match nothing.

### 12.4 When the exit is in use, and status

`subspace status` reports `exit` (the choice), `exit_active` (internet traffic goes through it
now), `exit_error` (why not, when chosen) and `exit_clients` (how many nodes this node serves)
(`client/daemon/daemon.go:1446-1452`, `client/daemon/exit.go:169-172`; `12-local-interfaces.md`).
The chosen exit is **not in use, with `exit_error` set**, when: the datapath is the kernel one;
the map has no qualifying peer ("the map has no exit node NAME for this node (master node exit)",
which is also what shows while the lease is over or the node is quarantined); no default-route
interface was found; or the IPv4 routes couldn't be added. **When the chosen exit is not usable,
internet traffic goes out directly, as without one** (`client/daemon/exit.go:35-39`): it is not a
kill switch. When the session closes (down, logout, a restart) the routes are removed and the
sockets unpinned (`client/daemon/exit.go:128-140`, `client/daemon/daemon.go:529`); the choice
stays in the state and applies again at the next start.

---

## 13. Docs vs code

- Note: `docs/spec.md` §2 (open question) leans toward PQ messages "on the same port, with its own
  message type"; the code uses a **separate port, wg_port + 1**, on both datapaths.
- Note: `docs/spec.md` §1a says the macOS daemon watches `PF_ROUTE` events and "rebinds its UDP
  socket" on sleep/wake. The daemon does watch the routing socket (macOS) and rtnetlink (Linux)
  and detects sleeps (§11.1), but it never rebinds the WireGuard or PQ socket: both stay bound to
  `[::]`; what it renews are the control client, the relay registrations, the path search and the
  PQ exchanges, and while an exit node is in use it re-pins its sockets to the new interface
  (§12.2).
- Note: `docs/spec.md` §2 says on failure "the tunnel keeps the last good PSK until it expires,
  then tears down", and that rotation is "aligned to WireGuard's rekey (120 s)". The code does not
  remove the peer or interface — it installs a random PSK after **150 s** without a successful
  exchange and ends the peer's sessions (§7.3) — and rotates every **30 s** (§7.2; 06 §11).
- Note: `docs/spec.md` §1a describes the Linux TUN fallback as used "when the `wireguard` module
  can't be loaded"; §2 adds the behind-NAT default. Both match the code (§8); the address test
  treats a host with only private addresses behind a 1:1 NAT (e.g. EC2 with an elastic IP) as
  behind NAT, hence the `-kernel` override.
- `docs/spec.md` §10 states MTU 1280, the event-driven timers, the keepalive rules, the two-pool
  handshake budgets (with the symmetric-NAT case), endpoint moves only on a confirmed session,
  the macOS pf anchor, the kernel table's connection limit and lease, `service-stopped`, the
  exit status 3, the unreachable routes and the `127.77.0.53:53` stub as §2.4, §3, §5.4, §5.6,
  §6, §8.1, §9, §9.1, §10 and §11.3 do; no difference was found.
- Note: exit nodes are not specified in `docs/spec.md`: §8 ("Candidate features") lists "Subnet
  routers / exit nodes: advertised routes need admin approval and are scope-checked by owner".
  The code has no advertised routes: the master names an exit and the users whose nodes may use
  it (`master node exit`), the user of a node chooses it, and only IPv4 is carried (§12).

## 14. Open questions

- The kernel interop script (`core/xref/interop/kernel.sh`) was not re-run for this document (the
  wireguard-go tests were, §2.2).
- The datapath choice is not revisited while the tunnel is up: a Linux host that gains or loses a
  public address keeps its datapath until the next tunnel start (a network change re-applies the
  map but does not reopen the datapath, §11.1).
- What a node's OS does with a decrypted inner packet larger than its own interface MTU (§3) is
  the OS's TUN behavior and was not tested for this document.
- Exit nodes, not tested for this document: whether path MTU discovery works through an exit
  (ICMP "fragmentation needed" from a router beyond the exit is dropped by the client's filter,
  §12.1; the exit's own TUN MTU of 1280 should make its kernel answer for that hop); whether
  `route add -inet6 ::/1 -interface utunN` succeeds on a utun with no IPv6 address (a failure is
  only reported, §12.2); and how `SO_BINDTODEVICE` behaves on a Linux host with policy routing
  (the default-route interface is chosen from the main table's `/proc/net/route` alone).
- An exit's `subspace_exit` table and `ip_forward=1` outlive the datapath on a clean close and on
  `subspace down` (§12.3); whether that is intended was not pinned down. Its rules match nothing
  while the interface is gone.
