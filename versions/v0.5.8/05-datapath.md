<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.5.8)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.5.8 **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath (including the NAT-driven choice on Linux), routes (for the mesh's address
ranges as well as for peers, never removed while the tunnel is up), packet-filter placement,
DNS integration, and (new in v0.5.8) what the client does when a peer restarts and when its own
host sleeps or changes network. The post-quantum PSK exchange that feeds the WireGuard PSK slot
is specified in `06-pq-psk.md`; relay paths, hole punching and path selection in
`07-relay-protocol.md`; inbound-rule semantics in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to the v0.5.8 source snapshot (tag `v0.5.8`, commit f90ed2f).

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.5.8 client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-pq-psk.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; a v0.5.8 peer uses
   a random placeholder, so no handshake can succeed before the exchange completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (v0.5.8 always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present) — standard cryptokey routing — §5.3.
6. Enforce inbound policy at the destination on decrypted traffic, admitting new connections only
   to its own mesh address (`04-netmap-and-policy.md` §13) — §9.
7. Roam: update a peer's endpoint to the source address of any authenticated handshake or
   transport message from it (standard WireGuard behavior) — §6. A peer this node may only
   answer comes **without endpoints** in a v0.5.8 map between two token-sending nodes
   (`04-netmap-and-policy.md`); its first handshake is the only way this node learns where it is.
8. Keep the mesh's address ranges and every address a peer has had routed to its mesh interface
   for as long as the tunnel is up, and drop there what no current peer has, so that a packet for
   a mesh address never follows the host's other routes (`04-netmap-and-policy.md` §10.2) — §5.4.
   This binds the node on its own host; it does not change what peers see on the wire.
9. **New in v0.5.8:** if it sends a session token (`instance`, `03-node-api.md`), act on the
   tokens of the peers it may open connections to: when one changes, or a peer's
   `client_version` changes, replace the PQ PSK with that peer at once, end the WireGuard
   sessions agreed under the old one, and make its own WireGuard handshake to the peer — §5.9.
   Between two token-sending nodes the coordinator trims the entry of the side that may only
   answer, which then has no address to start anything from; without this the pair has no
   tunnel until the next PSK rotation after either restarts.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics, the Linux datapath choice, timers) is local behavior; it is listed so a replacement
client behaves the same on the host, but it does not affect the wire. v0.5.8 changes nothing in
the WireGuard message formats, ports or keys. Its changes are: the tunnel **MTU** (1280, was 1420)
and transport padding capped at it (§2.1, §3); the userspace device's timers, cookie handling,
relay-address checks and ICMP answers for unknown destinations (§5.4, §6, §8.1); persistent
keepalive only toward peers that may open connections here (§5.6); map addresses held to the
mesh ranges (§5.2, §5.3); a datapath call to end a peer's sessions, used on a failed-closed PSK
and on a peer's restart, with the one-datagram handshake nudge (§5.8, §5.9, §7.3); WireGuard
datagram copies that move a relayed peer to a direct path (§4.2); the filter (§9); the DNS hook
(§10); and sleep / network-change handling and session restarts (§11).

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.5.8 implements the WireGuard protocol exactly as in the WireGuard whitepaper (rev. e2da747),
without extensions or modified constants:

| Item | Value | Source |
|---|---|---|
| Noise construction | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | `core/wireguard/noise.go:26` |
| Identifier | `WireGuard v1 zx2c4 Jason@zx2c4.com` | `core/wireguard/noise.go:27` |
| mac1 label / cookie label | `mac1----` / `cookie--` | `core/wireguard/noise.go:28-29` |
| Message types | 1 Initiation (148 B), 2 Response (92 B), 3 Cookie Reply (64 B), 4 Transport (≥ 32 B) | `core/wireguard/handshake.go:19-29` |
| Transport padding | plaintext padded to a multiple of 16 bytes, **but not past the tunnel MTU** (changed in v0.5.8) | `core/wireguard/keypair.go:110,127-143` |
| Replay window | 128 × 64-bit words ((128−1)·64 = 8128 packets) | `core/wireguard/keypair.go:209-215` |
| Initiation flood limit | ≥ 20 ms between accepted initiations per peer (`HandshakeInitiationRate = 1s/50`) | `core/wireguard/noise.go:51`, `core/wireguard/handshake.go:311` |
| Timestamp | TAI64N, must strictly increase per peer | `core/wireguard/handshake.go:242,307` |

**Padding (changed in v0.5.8).** `PaddedSize(n, mtu)` rounds `n` up to a multiple of 16 but
never past `mtu`; for a packet longer than the MTU, what lies beyond the last whole MTU is
rounded the same way. This is the rule of the Linux module and wireguard-go
(`core/wireguard/keypair.go:127-143`). Up to v0.5.7 the userspace device always rounded up to
16, so a full 1420-byte packet became a 1424-byte plaintext and, over an IPv6 underlay, a
1504-byte datagram. The receiver recovers the real length from the IP header either way, so any
padding interoperates; a client SHOULD apply the MTU cap so that a full packet fits the paths
of §3.

Timer constants (whitepaper §6.1) used by the userspace device (`core/wireguard/noise.go:33-52`):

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

**Ages count sleep (new in v0.5.8).** Every age of a session or a key is taken with
`wireguard.Elapsed(now, then)`, the larger of the monotonic and the wall-clock difference
(`core/wireguard/noise.go:54-64`). Go's monotonic clock stops while the machine sleeps; up to
v0.5.7 a session that was live when the lid closed looked as young after the wake as before.
A wall clock set forward makes a key look older (one early rekey); set back, it cannot make one
look younger than the monotonic clock says.

**Key hygiene (new in v0.5.8, informative).** A session's two transport keys are overwritten
when it expires, is replaced or its peer goes (`Keypair.Wipe`, `core/wireguard/keypair.go:70-81`);
sealing or opening with a wiped session fails. Handshake hashes and HMACs are computed on stack
values that are wiped (`core/wireguard/noise.go:74-136`), and pre-shared and private keys print
as `(preshared key)` / `(private key)` under every format verb and in structured logs
(`core/wireguard/keys.go:82-95`). None of this is visible on the wire.

### 2.2 Interoperability evidence (informative)

`core/xref` (a CI-only module, `core/xref/doc.go`; unchanged in v0.5.8) runs the v0.5.8 engine
against reference implementations:

- **wireguard-go** (`golang.zx2c4.com/wireguard`, `core/xref/go.mod`): handshake + ICMP echo in both
  directions, with and without a PSK, plus a negative control that a mismatched PSK does not
  complete a handshake (`core/xref/wireguardgo_test.go:85,97,137`). These tests pass on the
  snapshot (re-run for this document: `go test -run WireguardGo ./core/xref` → ok).
- **Linux kernel WireGuard** (`core/xref/interop/kernel.sh`, run in a privileged container by
  `core/xref/interop/docker.sh`): public-key derivation matches `wg pubkey`, both initiation
  directions with/without PSK, and the mismatched-PSK negative control. (Not re-run for this
  document.)

Consequently a client MAY use the Linux kernel module, wireguard-go, or any other conformant
WireGuard implementation as its datapath, as long as it can set per-peer PSKs at runtime and
end a peer's sessions (§5.8; the kernel datapath does that by removing and re-adding the peer).
The v0.5.8 Linux client itself uses the kernel module when it has a public address and the
module is available, and the userspace engine otherwise (§8).

### 2.3 Keys

- The node's WireGuard private key is a 32-byte X25519 scalar, clamped as usual
  (`core/wireguard/keys.go:46-49`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go:475`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:84-86`).
- **New in v0.3.0:** the same WireGuard key pair also keys two non-WireGuard MACs: the PQ Init
  authentication (`06-pq-psk.md`) and the punch-probe MAC (`07-relay-protocol.md`), both from the
  X25519 static-static secret of the two nodes' WireGuard keys (`client/pq/auth.go:125-130`,
  `core/relayproto/relayproto.go:641-650`, given the key at `client/daemon/wiring.go:179,207`).
  WireGuard itself is unaffected.

---

## 3. Interface (local behavior)

| Platform | Datapath | Interface name | Source |
|---|---|---|---|
| Linux, kernel WireGuard | kernel `wireguard` link | `subspace0` | `client/datapath/linux.go:12-14`, `client/datapath/kernel.go:178-207` |
| Linux, userspace (behind NAT, `-userspace`, or kernel unavailable) | TUN (`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`) | `subspace0` | `client/datapath/kernel.go:55-71`, `client/tun/tun_linux.go:27-48` |
| macOS | utun control socket | `utunN` (next free unit, chosen by the kernel) | `client/datapath/darwin.go:21-31`, `client/tun/tun_darwin.go` |
| other OS | — | unsupported: `datapath: unsupported platform` | `client/datapath/other.go:10` |

- On Linux kernel mode, if `subspace0` already exists (`EEXIST`, a leftover from an unclean exit)
  it is deleted and recreated (`client/datapath/kernel.go:179-188`). The link is configured with
  the private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/kernel.go:189-194`). **Changed in v0.5.8:** a kernel datapath that fails
  after that (the link won't come up, the table is refused) is removed and the userspace
  datapath is opened on the same netlink client; up to v0.5.7 it was handed a closed client and
  no tunnel came up at all (`client/datapath/kernel.go:49-71`).
- **MTU is 1280** on every platform (`wireguard.DefaultMTU`, `core/wireguard/noise.go:43-48`;
  set by `client/datapath/kernel.go:124-129` on Linux, both datapaths, and
  `client/datapath/darwin.go:84-86` on macOS; the userspace device pads to it,
  `client/daemon/wiring.go:85-87`), then the link is set up. **Changed in v0.5.8: up to
  v0.5.7 it was 1420.** By upstream's arithmetic 1280 + 32 (transport message) + 77 (relay Data
  frame) + 48 (IPv6 and UDP headers) = 1437 fits one datagram through a relay and over an IPv6
  or small-MTU underlay. Peers SHOULD use 1280. **Interop note:** relayed WireGuard datagrams
  are capped at 1500 bytes of payload (`relayproto.MaxPayload`, `core/relayproto/relayproto.go:93`,
  `07-relay-protocol.md` §3.7); a full 1280-byte packet is a 1312-byte transport message, and a
  full 1420-byte packet from a v0.5.7 peer a 1452-byte one: both fit. A client with an MTU
  above 1468 SHOULD NOT be used, because full-size packets sent through a relay are silently
  dropped as malformed. See §5.10 for what a 1420-byte v0.5.7 peer and a 1280-byte v0.5.8 peer
  do to each other.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:117-150`); since v0.5.8 the utun descriptor is
  close-on-exec, so programs the daemon starts no longer inherit it
  (`client/tun/tun_darwin.go:59-72`). This is local only.
- `Close` removes the interface (kernel: the link, then the nftables table; macOS: utun
  disappears with the socket, taking its routes) (`client/datapath/kernel.go:568-580`,
  `client/datapath/darwin.go:88-89`). **Changed in v0.5.6 (unchanged in v0.5.8):** the kernel
  datapath deletes the link before the table; up to v0.5.5 the table went first, which left
  the link up for a moment with no policy at all. The userspace datapath closes the device
  (which overwrites every session's keys), saves the filter's flows, and on Linux deletes its
  guard-only table (§9) (`client/datapath/userspace.go:189-199`,
  `client/datapath/kernel.go:131-136`). Conntrack entries are neither flushed nor unmarked on
  close. This is also the only moment a route goes: the routes of §5.4 are never deleted one
  by one, they disappear with the interface.

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:277` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:105`, `client/daemon/daemon.go:175-177` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/wiring.go:202` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket | `client/datapath/userspace.go:95`, `client/daemon/wiring.go:202`, `client/pq/pq.go:254,1010` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error). **Since v0.5.8** a
  failed start is tried again after 1 s, doubling up to 5 minutes, so a port still held by the
  process being replaced no longer leaves the node down (`client/daemon/daemon.go:414-468`).
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (up to 8 local addresses with the WireGuard port, default-route address
  first), `datapath` (`"kernel"` or `"userspace"`), `client_version`, (new in v0.5.8) its
  session token `instance` (§5.9), and — on the userspace datapath only — the relay-observed
  `mapped` addresses and `nat` classification (`client/daemon/sync.go:152-171`,
  `client/daemon/daemon.go:806-825`). Field definitions are in `03-node-api.md`.
- It also reports `observed`: for each current peer, the endpoint the datapath has for it,
  if that endpoint is valid, is not a relay virtual address and not loopback, and the
  peer's last WireGuard handshake is at most **15 minutes** old (`observedFor`,
  `client/daemon/daemon.go:1518-1549`), sorted by peer id and address so that an unchanged set
  is the same report. Changed in v0.5.7 (up to v0.5.6 the limit was 150 s); unchanged in v0.5.8.
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-pq-psk.md`). Do not use port 65535.
- A peer's PQ addresses are `(each usable address in peer.endpoints) : peer.pq_port`, where
  usable is the filter of §5.5, **followed by the peer's relay virtual address** (port 2); a peer
  with `pq_port == 0`, which is every peer this node may only answer in a trimmed v0.5.8 map, has
  the relay path only until its own messages show where it is (`pqEndpoints`,
  `client/daemon/apply.go:107-126,347-348`). **Changed in v0.5.8:** up to v0.5.7 the relay path
  was put first. The order of tries is `06-pq-psk.md`'s.
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). v0.5.8 does not open them itself (the nftables table only
  drops: traffic arriving *on the mesh interface*, connections leaving through it that the rules
  cut, and packets addressed to the mesh address on other interfaces, §9; it accepts nothing on
  another interface).

### 4.2 Socket sharing (informative, but determines what arrives on the WireGuard port)

- **Userspace datapath:** the WireGuard UDP socket is wrapped by `relaynet.Sock`
  (`client/daemon/wiring.go:178-184`, `client/relaynet/magicsock.go:27-32`). The same port also
  carries relay control frames, echo (STUN-like) requests and punch/punch-ack probes; datagrams that
  `relayproto.IsFrame` recognizes are diverted before WireGuard sees them
  (`client/relaynet/magicsock.go:201-214`). Relayed WireGuard datagrams are delivered to the device as
  if they came from a per-peer *virtual address* in `fd73:7562:7370::/48`, port 1
  (`client/relaynet/paths.go:77-86`) — or, for **15 s** after the path selector switched the peer to
  a punched direct address, from that address (`punchHold`, `DeliverFrom`,
  `client/relaynet/paths.go:27,998-1021`), so that WireGuard roaming does not move the peer back
  to the relay before the switch sticks. Writes to a virtual address go to the relay
  (`client/relaynet/magicsock.go:480-509`). Deliveries from keys that are not current peers are
  dropped (`client/relaynet/relaynet.go:1006`, `client/relaynet/paths.go:975-986`).
  **New in v0.5.8:** a datagram that arrives *from the network* with a virtual source address
  is dropped (`client/relaynet/magicsock.go:201-209`), and the device takes a packet from a
  virtual or punch-held address only for the one peer that address stands for (§6). Wire formats
  are in `07-relay-protocol.md`.
- **Datagram copies (new in v0.5.8, userspace datapath only).** While a peer is reached through
  a relay, each WireGuard datagram written to it is now and then *also* sent, unchanged, to one of
  the peer's direct candidates (its WireGuard port): for **1 s** per try, at 30 s, 1, 2, then
  5-minute spacing, each try taking the next candidate in turn
  (`client/relaynet/paths.go:916-971`, `client/relaynet/magicsock.go:494-501`). If the direct
  copy arrives first, the peer's WireGuard takes it, roams to that source and answers there; the
  relayed duplicate is then a replay and is dropped by the replay window, and this node roams when
  the answer arrives. If no copy arrives nothing happened. This is how a relayed peer whose own
  datapath cannot punch (kernel WireGuard) still moves to a direct path. A receiving client
  needs nothing beyond standard WireGuard: replay window and roaming (§6).
- **Kernel datapath:** the kernel owns the WireGuard socket. A relayed peer's kernel endpoint is a
  per-peer loopback socket `127.0.0.1:<ephemeral>` owned by the daemon (`relaynet.Forwarder`,
  `client/relaynet/forwarder.go:13-51`); deliveries from non-peers open no socket
  (`client/relaynet/forwarder.go:73-88`). There is no endpoint discovery and no punch answering on
  the WireGuard port in kernel mode — which is why Linux nodes behind NAT default to the userspace
  datapath (§8). An idle relayed peer's kernel endpoint is instead parked on a direct candidate
  now and then (`07-relay-protocol.md`).
- The PQ exchange always has its own socket on `wg_port + 1`, in both datapaths
  (`client/pq/pq.go:6-9`).

A from-scratch client MUST therefore be prepared for a v0.5.8 peer to send it, on its WireGuard
port, standard WireGuard messages (types 1–4), some of them duplicates of what the same peer sent
through a relay — relay/punch frames are sent only to relays and to peers' WireGuard ports during
hole punching (`07-relay-protocol.md` specifies those and how to answer a punch).

**Interop note (punching across versions):** since v0.3.0 punch probes and acks are authenticated
(MAC keyed from the two WireGuard keys) and a v0.5.8 node answers only authenticated probes from
current peers (`client/relaynet/magicsock.go:225-304`). **New in v0.5.8:** to a peer whose map
entry says v0.5.8 or later it sends the new `Punch2` form, and from such a peer it no longer
answers the old `Punch`; v0.5.7 peers keep the old form both ways (`07-relay-protocol.md`).
v0.2.x nodes send unauthenticated probes and do not understand either format, so hole punching
never succeeds between a v0.5.8 node and a v0.2.x node; they use plain direct candidates
(WireGuard handshakes) or relays.

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap the client accepts, and from the closed
map it applies when it fails closed (`client/daemon/apply.go:208-475`; maps older than the
current one are ignored, `04-netmap-and-policy.md` §10; the closed map, §10.2 there):

- If the map's lease is over or `quarantined` is true, **no peers** are configured: all WireGuard
  peers are removed and the PQ peers cleared (`client/daemon/apply.go:219-221,284`). The routes
  to the removed peers stay (§5.4). **Changed in v0.5.8:** a lease is over when the wall clock
  reaches `lease_expires` **or** when as much time as it had left on arrival has passed on the
  monotonic clock, whichever is first (`client/daemon/apply.go:183-198`); up to v0.5.7 only the
  wall clock counted, so a clock set back kept a lapsed lease alive. The closed map is applied
  when the lease runs out, at that deadline rather than on a 30 s tick
  (`client/daemon/maintain.go:76-140`, `client/daemon/apply.go:168-181`), and at once after a
  sleep or a network change (§11): it has no peers, and it keeps the node's address, the mesh
  ranges and the mesh domain (`closedMap`, `client/daemon/daemon.go:736-748`).
- Otherwise one WireGuard peer per entry of `peers[]` that has at least one mesh address inside
  the map's mesh ranges (§5.2), keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their cached PSKs
  (`client/daemon/apply.go:351-370`, `client/datapath/kernel.go:299-340`,
  `client/wgdev/device.go:437-452`); the userspace device overwrites their sessions' keys. Their
  routes are not removed (§5.4).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/kernel.go:249-259`, `client/wgdev/device.go:400-404`).
- **New in v0.5.8:** a map step that fails (address, ranges, peers, filter, DNS hook) is shown in
  status and applied again after 2 s, doubling up to 5 minutes (30 s while failed closed)
  (`client/daemon/apply.go:20-28,477-508`). On the kernel datapath a device that cannot be read
  is such a failure, and the peers this process configured are removed from its own record
  all the same, so a revoked peer no longer stays configured (`client/datapath/kernel.go:254-271,
  299-310`).

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).

### 5.2 Mesh addressing

- **New in v0.5.8: addresses are held to the mesh ranges.** The map's `mesh_ranges` are kept
  only if canonical, `/8` or narrower, and private (RFC 1918 or `fc00::/7`) from first address to
  last, at most 8 of them (`meshRanges`, `client/daemon/daemon.go:750-773`). The node's own
  `mesh_ip4` and each peer's `mesh_ip4`/`mesh_ip6` are used only if they lie inside a kept range;
  the others are ignored, logged once and named in status, and a peer left with no address is
  not configured at all (`client/daemon/apply.go:227-246,290-302,414-422`). **Interop note
  (coordinator up to v0.5.6):** such a coordinator sends no `mesh_ranges`, so a v0.5.8 client
  keeps no range, assigns no address and configures **no peers** from its maps; v0.5.7 still
  configured them (§5.4 note).
- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace; on the userspace datapath the
  same call then installs the guard-only nftables table for that address, §9)
  (`client/datapath/kernel.go:90-112`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:56-74`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/apply.go:236-246`). The previous address is not removed from
  the interface, but since v0.3.0 the inbound filter admits traffic only to the new address and
  cuts connections to the old one (`client/datapath/kernel.go:213-230`,
  `client/datapath/userspace.go:126-134`; §9).
- Routes: a host route per peer address and a route for each kept mesh range (§5.4). No route
  for a tranche prefix (`self.prefix4`) is installed.
- **Interop note (IPv6):** the coordinator still never assigns `mesh_ip6` (`04-netmap-and-policy.md`
  §1). v0.5.8 shows `self.mesh_ip6` in `subspace status` (`mesh_ip6`) if a map carries one
  (`client/daemon/daemon.go:1361-1363`) but still never assigns it to the interface (the only
  datapath use of `MeshIP6` is the peer AllowedIPs, `client/daemon/apply.go:290-299`), even though
  it installs `/128` routes to peers' `mesh_ip6` when those lie in an IPv6 mesh range. Traffic a
  v0.5.8 node sends to a peer's `mesh_ip6` therefore leaves with a non-mesh IPv6 source address and
  is dropped by the receiver's cryptokey routing check; and a v0.5.8 node's inbound filter admits
  nothing new to any address but its `mesh_ip4`, so IPv6 sent *to* it is dropped as well. In
  practice **mesh IPv6 does not work with v0.5.8 nodes in either direction**; mesh traffic is
  IPv4. A from-scratch client MUST NOT rely on IPv6 to or from a v0.5.8 node. A deployment's IPv6
  mesh range, if it has one, is routed to the mesh interface like the IPv4 one (§5.4), so a
  packet to an address in it that no peer has is dropped in the tunnel.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present and inside a mesh
range (`client/daemon/apply.go:290-299`). Nothing wider (no subnet routes, no exit node). Kernel
peers are configured with *replace allowed IPs* (`client/datapath/kernel.go:282-283`).

Receive side (userspace device): a decrypted packet whose inner source is not in the sending peer's
allowed IPs is dropped (`client/wgdev/device.go:1189-1194`); the kernel does the same. Send side:
outgoing packets are routed to the peer whose allowed IPs contain the destination: single
addresses by exact lookup, wider prefixes longest first (`client/wgdev/device.go:710-723`; the
lookup table changed in v0.5.8, the result did not).

A client MUST send mesh traffic to a v0.5.8 peer with its own `mesh_ip4` as the inner IPv4 source
and the peer's `mesh_ip4` as the destination; anything else is dropped.

### 5.4 Routes (local behavior)

The client adds routes through the mesh interface for two kinds of prefix
(`client/datapath/datapath.go:53-66,181-221`):

- **every allowed-IP prefix of every peer** (`mesh_ip4/32`, `mesh_ip6/128`), each time a
  peer set is applied (`SetPeers`; `client/datapath/kernel.go:351`,
  `client/datapath/userspace.go:145-154`);
- **every kept mesh range** (§5.2; `04-netmap-and-policy.md` §11.1), each time a map is applied,
  before its peers (`SetMeshRanges`; `client/daemon/apply.go:247-252`,
  `client/datapath/kernel.go:354-358`, `client/datapath/userspace.go:156-160`).

**Routes are never removed while the tunnel is up** (since v0.5.7). Both calls end in the same
helper, `routes.add`: for each wanted prefix that this datapath has not routed yet, add the
route and remember the prefix (`client/datapath/datapath.go:198-221`). Nothing removes a route:
not a peer leaving the map, not a map without peers (lease over, quarantine, the closed map),
not a later map with other ranges. The routes go when the interface goes (`Close`, §3): on
`down`, `logout`, daemon exit, a session restart (§11) and the re-execution after an update. Up
to v0.5.6 every `SetPeers` also deleted the routes of prefixes that no peer had any more, and
there were no routes for mesh ranges.

A route that cannot be added does not stop the others. The helper goes on, does not remember
the failed prefix, which is therefore tried again the next time it is wanted, and (**changed in
v0.5.8**) returns **every** failure, each a `RouteError` naming prefix, interface and cause, not
only the first. The datapath keeps the prefixes still not routed after the last call of each
kind (`FailedRoutes`, `client/datapath/datapath.go:125-153,223-242`), which status shows as
`route_errors` (`12-local-interfaces.md`), and the daemon applies the map again on its retry
schedule (§5.1) as `routing the mesh ranges to the tunnel` or `configuring the peers`
(`client/daemon/apply.go:247-252,394-396`).

Vector (`TestAddRoutes`, `client/datapath/routes_test.go:35-57`): wanted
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
  (`client/datapath/darwin.go:76-82`).
- No default route, no policy routing, no fwmark.

**A packet for a mesh address that no peer has.** With these routes the host hands the mesh
interface packets for addresses that lie in a mesh range, or were a peer's, but that no
current peer has among its allowed IPs. They end there:

| Datapath | What happens to the packet | Source |
|---|---|---|
| userspace (macOS utun, Linux TUN) | **changed in v0.5.8:** the device finds no peer and writes back to the TUN an ICMP destination unreachable (IPv4 type 3 code 1 *host unreachable*; IPv6 type 1 code 3 *address unreachable*), sourced from the unreachable address, quoting as much of the packet as fits in 576 (IPv4) / 1280 (IPv6) bytes; at most 10 a second, burst 10, for the whole device. No error is sent before the device's first peer set, nor about an ICMP error or any ICMP other than an echo request, a non-first fragment, or a packet to or from an unspecified, loopback, multicast or broadcast address. Nothing is sent to any peer. Up to v0.5.7 the packet was dropped silently and the sender waited out its own timeout | `client/wgdev/device.go:698-702`, `client/wgdev/icmp.go:7-125`, `client/wgdev/device.go:205-207` |
| kernel (Linux) | the WireGuard module refuses it; in the source's words, "the kernel refuses packets to an address no peer has (ENOKEY)" | `client/datapath/kernel.go:354-358` |

Either way nothing leaves the host. A client MUST NOT forward such a packet to a peer or to
another interface (`04-netmap-and-policy.md` §10.2). The node's own mesh address is a local
address of the interface and is not concerned.

**Interop note (coordinator up to v0.5.6):** its maps have no `mesh_ranges`. A v0.5.7 client
then added routes for its peers only; a v0.5.8 client accepts no peer address from such a map
at all (§5.2). A v0.5.8 client needs a v0.5.7 or later coordinator.

### 5.5 Endpoints (initial)

For each peer the daemon hands its candidates to the path selector and takes the initial
endpoint from it (`client/daemon/apply.go:334-335,372-377`); path selection
(`07-relay-protocol.md`) may then change it via `SetEndpoint` whenever the path loop looks (§11).

Before anything else the peer's `endpoints` are reduced to the usable ones (since v0.5.7;
`usableEndpoints`, `client/daemon/daemon.go:775-795`): an entry is dropped if it has an IPv6 zone
or port 0, if its address is unspecified, multicast, loopback or link-local, or if it lies inside
one of the kept mesh ranges; IPv4-mapped addresses are unmapped and duplicates dropped. The exact
rule, its order and vectors are in `04-netmap-and-policy.md` §12.5.

**Changed in v0.5.8: candidate order.** The daemon's `pickEndpoint` is gone. The path selector
orders the usable candidates by where this node is — its subnets, and the addresses others see
it at (the map's `self.public_addr` and, on the userspace datapath, the relays' mappings)
(`client/daemon/apply.go:261-275`, `Local.arrange`, `client/relaynet/paths.go:394-452`):

1. Private (RFC 1918, ULA, `100.64.0.0/10`) candidates that lie on one of this node's subnets,
   when the peer is behind the same NAT (one of its candidates is an address others see this
   node at) or this node knows no public address of its own; then private candidates on another
   subnet when behind the same NAT.
2. Public candidates in the map's order; IPv6 ones only if this node has a global, non-private
   IPv6 address (or the address is on one of its subnets).
3. Private candidates on one of this node's subnets while the peer is *not* behind the same NAT
   (likely someone else's network with the same numbers), last.

Loopback, link-local, unspecified and multicast candidates are left out. The walk is the first
**4** of that order, except that a whole address family is never left out (the last place goes
to the best of the missing family); up to **8** are punched toward
(`client/relaynet/paths.go:21-27,353-375,454-466`). The configured endpoint is
`paths.Initial(peer)`: the current path endpoint if one was chosen, else the first walk
candidate, else the peer's relay endpoint (virtual address / loopback forwarder)
(`client/relaynet/paths.go:471-487`).

`peer.endpoints` may include the peer's relay-observed NAT mapping (`04-netmap-and-policy.md`
§6.3); the client treats it like any other candidate. A peer left with no usable candidate
— which, in a v0.5.8 map between two token-sending nodes, is every peer this node may only
answer — is reached through a relay until its own handshake roams the endpoint (§6).

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/kernel.go:288-295`, `client/wgdev/device.go:419-423`). This
keeps endpoints learned by roaming. **New in v0.5.8 (kernel):** while the device cannot be read,
a peer this process configured keeps the endpoint it has (`client/datapath/kernel.go:290-292`).

**Endpoints not given to the kernel (kernel datapath; since v0.5.7).** Even when the rule
above would set it, the kernel datapath leaves an endpoint out of the peer's configuration
if its address has a zone or is the unspecified address: the peer is created or updated
without an endpoint (`client/datapath/kernel.go:293-295`). The daemon's netlink layer
refuses a device configuration in which any peer has such an endpoint, before anything is
sent to the kernel (`netlink: invalid endpoint …`, `client/netlink/wireguard.go:161-167,294-298`).
The same test is not made in `SetEndpoint`, where the netlink layer's refusal fails that one call
(`client/datapath/kernel.go:244-247`).

### 5.6 Persistent keepalive (changed in v0.5.8)

Per peer (`client/daemon/apply.go:276-283,341-345`):

- **25 s** (`natKeepalive`, `client/daemon/apply.go:49-51`) if this node is "behind NAT" **and**
  the map lets that peer open connections to this node: an inbound rule names the peer's node id
  or has one of its mesh addresses among its sources (`opensHere`,
  `client/daemon/apply.go:62-92`);
- **0 (off)** otherwise.

"Behind NAT" is: none of the node's local candidate addresses (the first 8, default-route address
first) is both non-private and global unicast (`behindNAT`, `client/daemon/daemon.go:796-805`).
It is worked out again on every apply, including the one after a network change (§11).
**Up to v0.5.7** every peer of a node behind NAT got 25 s, whether it could open connections
here or not; by upstream's account every peer got a packet every 25 seconds.

Kernel peers always get the value set explicitly (`client/datapath/kernel.go:281-283`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed — and, on Linux, also keeps the kernel datapath (§8). Because the same
"behind NAT" test selects the userspace datapath on Linux, kernel-datapath peers normally have
keepalive off; only a Linux node behind NAT started with `-kernel` sends keepalives from the kernel.

**Interop note:** a peer that may *not* open connections to a v0.5.8 node behind NAT gets no
persistent keepalive from it; that node's NAT mapping toward the peer stays open only while
traffic flows. This is harmless because such a peer is answered, never called.

### 5.7 Kernel datapath: a peer update that fails (since v0.5.7; `client/datapath/kernel.go:260-352`)

On the kernel datapath a peer set is applied as one netlink device configuration: an entry
for every peer of the map (PSK, keepalive, replace-allowed-IPs, and the endpoint when §5.5
gives one) and a removal for every peer that is no longer in the map — **since v0.5.8** both
every peer the device reports and every peer this process configured and has not seen removed.
When that call fails:

1. The error of the batch is kept.
2. Every entry of the batch, updates and removals alike, is applied again **one by one**,
   each in a device configuration of its own. An entry that fails is logged at warning
   level (`configure peer`, with `peer`, `remove` and `err`) and skipped; the others take
   effect.
3. Whether or not the batch failed, the peers' allowed-IP prefixes are recorded as mesh
   sources for the inbound policy (§9; `04-netmap-and-policy.md` §13.3) and their routes are
   added (§5.4), also for a peer whose entry failed.
4. `SetPeers` returns (**changed in v0.5.8**) all of: the error reading the device, the batch's
   error, and every route error. The daemon shows it as `configuring the peers` and applies the
   map again on its retry schedule (§5.1; `client/daemon/apply.go:394-396`).

Up to v0.5.6 the call returned at the batch's error: no peer was added, updated or removed and
no route was touched.

**Interop note:** the cause upstream names is a peer endpoint with an IPv6 zone
(`[fe80::1%eth0]:41820`, `[2001:db8::1%eth0]:41820`). The daemon's netlink layer refuses a
configuration that contains one (§5.5), and a coordinator up to v0.5.6 passes a zoned
address from a node's report on to its peers (`04-netmap-and-policy.md` §6.1). By the
source's account one such candidate "froze the peer configuration of every kernel node that
got it" (upstream finding #30). Since v0.5.7 the coordinator drops such addresses from reports,
the client drops them from the maps it receives (`04-netmap-and-policy.md` §12.5), and the
kernel datapath leaves such an endpoint out and no longer lets one failing entry stop the rest.
The userspace datapath has no batch: it sets its peers in one in-process call that cannot fail
(`client/datapath/userspace.go:145-154`).

### 5.8 The datapath interface (informative; changed in v0.5.8)

Both datapaths are driven through one Go interface (`Datapath`,
`client/datapath/datapath.go:42-95`). It is internal to the client; it is listed because
v0.5.8 added calls to it, and a replacement client needs the same division of work to meet
§5.4, §5.9 and §7.3.

| Call | Contract in v0.5.8 | Change |
|---|---|---|
| `Kind`, `Interface`, `Port` | `"kernel"` or `"userspace"`; OS interface name; WireGuard UDP port | — |
| `SetAddress(ip)` | assign the node's mesh address; inbound mesh traffic is admitted only to it | — |
| `SetPeers(peers)` | replace the peer set and **add** the routes to it; routes are never removed before `Close`; a peer the datapath cannot configure does not keep the others from changing; the error names everything that went wrong (device unreadable, peer refused, each route) | v0.5.8: all errors, not the first; v0.5.7: routes only added; up to v0.5.6 routes of vanished prefixes were deleted |
| `SetMeshRanges(ranges)` | route the mesh's address ranges to the interface until `Close`; a range that can't be routed is an error to show (`RouteError`) | new in v0.5.7 |
| `SetEndpoint(peer, ep)` | point one peer at an endpoint without touching its sessions | — |
| `SetPSK(peer, psk, rekey)` | rotate one peer's PSK (§7.2) | — |
| `DropSessions(peer)` | end every session with the peer now; a peer that isn't configured is no error | **new in v0.5.8** |
| `DropStaleSessions()` | end the sessions older than `RejectAfterTime` by the wall clock; returns how many | **new in v0.5.8** |
| `SetInbound(rules)` | replace the inbound rules; cut what they no longer allow (§9) | — |
| `Stats()` | per-peer endpoint, last handshake, byte counters | (counters now used by path selection, §11) |
| `Close()` | remove the interface, with it the routes, and the filter | — |

Optional interfaces (new in v0.5.8): `GuardErr()` says whether the mesh address is shielded from
the host's other interfaces (§9), and `FailedRoutes()` lists the prefixes not routed
(`client/datapath/datapath.go:97-153`).

Per map, the daemon calls them in this order (`client/daemon/apply.go:236-252,394-412`):
`SetAddress` (only when the address changed and lies in a mesh range), `SetMeshRanges` (only when
the map has at least one kept range), `SetPeers`, `SetInbound`, then the PQ peers and, for each
peer that started over, the immediate PSK renewal (§5.9). An error from any of them is shown and
the rest of the map is still applied; the map is applied again on the retry schedule (§5.1).

| | userspace (`userspace.go`) | kernel (`kernel.go`) |
|---|---|---|
| `SetPeers` | hand the peer list to the device, then add routes for all allowed IPs | configure the device in one batch, entry by entry if that fails (§5.7), record the prefixes as mesh sources, then add routes for all allowed IPs |
| `SetMeshRanges` | add the routes to the TUN; "the device drops what it has no peer for" (and answers with ICMP, §5.4) | add the routes to the WireGuard link; "the kernel refuses packets to an address no peer has (ENOKEY)" |
| `DropSessions` | the device retires the peer's session indexes and overwrites their keys; queued packets wait for the next handshake (`client/wgdev/device.go:525-541`) | WireGuard's netlink interface has no such call: the peer is **removed and configured again** with its allowed IPs, keepalive, current PSK and the endpoint the kernel had for it; its counters start over (`client/datapath/kernel.go:374-410`) |
| `DropStaleSessions` | expire by both clocks; a session that only the wall clock ended is replaced by a handshake at once (`client/wgdev/device.go:543-596`) | nothing: the kernel's own timers count time asleep (`client/datapath/kernel.go:412-414`) |
| route bookkeeping | a set of prefixes already routed, per datapath instance, only ever added to, plus the last failures per kind (`routes`) | the same |
| adding a route | Linux: rtnetlink as for the kernel datapath; macOS: `/sbin/route … add` | rtnetlink `RTM_NEWROUTE` with create and replace (§5.4) |

### 5.9 A peer that started over (new in v0.5.8)

A daemon that starts its tunnel over (restart, update, session restart after a failure, §11)
holds no PQ PSK and no WireGuard session any more, and toward peers it may only answer a trimmed
map gives it no address to start an exchange from (`04-netmap-and-policy.md`). The peer on the
other side does it instead (`client/daemon/apply.go:305-328,401-412`,
`client/daemon/daemon.go:584-645`):

1. **Detection.** For each peer of a live map, the daemon remembers the peer's `instance` token
   and its `client_version`. The peer *started over* when either changes from one non-empty
   value to another between two maps. A token or version seen for the first time says nothing
   (this node's own session may be the new one); a peer that leaves the map is forgotten, so its
   token is new again if it returns. Only peers this node may open connections to come with a
   token; a v0.5.7 peer sends none and is recognized only when its version changes, i.e. when it
   is updated.
2. **PSK.** The PQ manager is told to renew the PSK with that peer at once (`pq.Manager.Renew`,
   `client/pq/pq.go:438-447`; `06-pq-psk.md`) instead of at the next rotation, up to two minutes
   away.
3. **Handshake.** When that new PSK is installed, this node starts the WireGuard handshake,
   whichever side ran the exchange: `SetPSK` with `rekey` forced on (§7.2).
4. **Kernel datapath only:** the session the kernel holds is dead on the peer's side, and the
   kernel would go on sending into it until its own rekey; it is ended with `DropSessions`
   (§5.8). If that fails the map is applied again at once.
5. **Nudge.** Then one UDP datagram with the single byte `0x00` is sent from this host's normal
   socket to the **peer's `mesh_ip4`, UDP port 9 (discard)**, with a 1 s write deadline
   (`nudgePeer`, `client/daemon/daemon.go:630-645`). It goes through the tunnel, so on the
   kernel datapath it is the packet that makes the kernel handshake (the kernel cannot be told
   to). It carries nothing: by upstream's account nothing listens on that port, and the peer's
   filter drops it unless its policy admits UDP 9. Its purpose is the handshake and the
   authenticated packet, from which the restarted peer learns where this node is.

What the restarted node sees on the wire: a PQ Init from the peer, then a WireGuard initiation,
then (once the session is up) one transport packet carrying a 1-byte UDP datagram to its mesh
address port 9 from the peer's mesh address. A client receiving it MUST treat it as ordinary
mesh traffic (filter it like any other inbound packet).

A from-scratch client that sends `instance` MUST do steps 1–3 for its peers, and SHOULD do 4–5
where its datapath keeps a session the peer has lost; one that sends no token gets full map
entries and starts its own exchanges, as v0.5.7 does (`03-node-api.md`).

### 5.10 Mixed MTUs (interop note; new in v0.5.8)

A v0.5.7 node's tunnel MTU is 1420, a v0.5.8 node's 1280. Nothing on the WireGuard wire states
an MTU, and each side's transport messages are valid for the other. TCP connections between
them negotiate their MSS from each side's interface MTU, so neither side sends a TCP segment
larger than the other advertised. A UDP or ICMP packet of 1281–1420 bytes sent by the v0.5.7 side
arrives at the v0.5.8 side as a decrypted packet larger than its interface MTU; whether the OS
accepts it from the TUN was not observed for this document. In the other direction nothing
exceeds 1280. Through a relay both sizes fit (§3).

---

## 6. Roaming (normative)

A client MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake initiation from that peer (the response is sent there)
  (`client/wgdev/device.go:999`),
- a valid handshake response (`client/wgdev/device.go:1042`),
- an authenticated transport packet (`client/wgdev/device.go:1158`).

This is standard WireGuard roaming, and v0.5.8 relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints, punched paths and the datagram copies of §4.2 without
touching sessions (`client/relaynet/magicsock.go:27-32`, `client/relaynet/forwarder.go:13-18`).
The kernel module does the same natively.

**Relay addresses are one peer's (new in v0.5.8, userspace datapath).** A relay names the
sender of what it delivers, and the device would take a session's packet from whatever address
it came from. So a packet whose source is a relay virtual address, or a direct address currently
held for a relayed peer (§4.2), is accepted, and moves the endpoint, only for the peer that
address stands for: a response or transport packet for another peer's session index is dropped,
and an initiation from such an address is looked up only against that peer's key
(`fromPeer`, `client/wgdev/device.go:898-909,929-936,960-963,1015,1106`;
`client/daemon/wiring.go:55-78`). Up to v0.5.7 a relay could point one peer's endpoint at
another peer's relay address. Kernel WireGuard has no such check; on that datapath each relayed
peer has its own loopback socket (§4.2).

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`pskFor`, `client/daemon/daemon.go:647-657`). The
  PSK is **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until
  the PQ exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise
  psk2). Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes
  are retried every 5 s plus jitter (§8.1), and the queue is dropped after `RekeyAttemptTime` =
  90 s (`client/wgdev/device.go:164,733-752,1266-1268`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange (which, since v0.5.8, the peers that may open connections to it start at
  once, §5.9).
- A client MUST NOT configure a zero PSK for a v0.5.8 peer: the v0.5.8 peer never has one, so the
  handshake would simply fail.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:584-628`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now — **since v0.5.8** not within **50 ms** of the last initiation to that peer (a responder takes no two initiations less than 20 ms apart): the forced handshake then starts 50 ms after that initiation, unless a session under the new PSK was made meanwhile | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:482-523,188-191` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored; the PSK is also kept for `DropSessions` | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/kernel.go:362-372`, `client/netlink/wireguard.go:322-327` |

The established WireGuard session is not torn down when the PSK changes; it keeps running on its
existing keys until the next handshake. `rekey=true` is passed on the PQ **initiator** side (on
the Ack; see `06-pq-psk.md`) and, **since v0.5.8**, for a peer that started over, on either side
(§5.9), which on the kernel datapath also drops the peer's sessions and sends the nudge.

**Rekey held for a rotation (new in v0.5.8, userspace):** a timer-driven rekey of the current
session that comes due within 2 s before the peer's PSK rotation, or up to 3 s after it was due,
waits for the rotation's handshake until 3 s after the rotation time and goes ahead if none came
(`client/wgdev/device.go:170-175,1283-1306`; `RotationDue`, `client/daemon/wiring.go:97-104`).
Up to v0.5.7 a node could handshake twice within a second, once for the rekey and once for the
new PSK.

### 7.3 Fail-closed

If no PQ exchange succeeds for 10 minutes (`pq.MaxPSKAge`, `client/pq/pq.go:46`), or the peer's
static ML-KEM key changes in the map, the PQ manager installs a fresh **random** PSK
(`06-pq-psk.md`). New handshakes then fail. **Changed in v0.5.8:** the daemon then ends the
peer's WireGuard sessions at once (`DropSessions`, §5.8; `client/daemon/wiring.go:344-353`); if
that fails the map is applied again at once. Up to v0.5.7 the current session ran on for up to
`RejectAfterTime` (180 s) from its creation. A handshake that was completing while the sessions
were dropped installs nothing (`client/wgdev/device.go:471-480,988-993,1031-1037`).

---

## 8. Datapath selection (per OS)

The choice is made once per tunnel start (`newSession`), from the host's addresses at that moment
(`client/daemon/wiring.go:169-176`, `client/daemon/daemon.go:1562-1579`):

| OS / flags | Rule | Source |
|---|---|---|
| any, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:106` |
| Linux, `subspace daemon -kernel` | **kernel** if the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/cmd/subspace/main.go:107`, `client/datapath/linux.go:11-28`, `client/datapath/kernel.go:55-71`, `client/netlink/client.go:163-192` |
| Linux, no flag, **behind NAT** (§5.6: no non-private global-unicast address among the first 8 local addresses) | **userspace** (since v0.3.3; logged with the reason) | `client/daemon/daemon.go:1575-1576` |
| Linux, no flag, not behind NAT | as with `-kernel` | `client/datapath/linux.go:22` |
| macOS | always userspace on utun (`-kernel` has no effect) | `client/datapath/darwin.go:19-31` |
| others | unsupported | `client/datapath/other.go` |

`-userspace` and `-kernel` together are refused (`client/cmd/subspace/main.go:125-127`). The probe
needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

Rationale (informative): kernel WireGuard owns its UDP port, so the daemon can neither send nor
answer punch probes from it, and a kernel node that fell back to a relay stayed relayed (since
v0.5.8 the datagram copies a userspace peer sends (§4.2) and idle parking can still move it).
`-kernel` is meant for hosts behind a 1:1 NAT that everyone reaches directly (cloud elastic IPs),
which the address test classifies as "behind NAT".

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/sync.go:159-160`);
the coordinator stores anything other than `"kernel"`/`"userspace"` as empty
(`server/coord/nodeapi.go:417-424`). In **enrollment** (`EnrollStart.datapath`) the value is a
guess: `"kernel"` on Linux unless the rule above selects userspace (`-userspace`, or behind NAT
without `-kernel`), otherwise `"userspace"` (`useUserspace`, `client/daemon/daemon.go:1562-1579`).

**Interop note (mixed versions):** v0.2.x Linux nodes use the kernel datapath whenever it is
available, behind NAT or not, and cannot answer punch probes; nodes from v0.3.3 on behind NAT
switch to userspace (visible as a `datapath` change in sync). None of this changes the wire
protocol between peers. v0.5.8 did not change the choice; a network change (§11) does not
revisit it either.

### 8.1 Userspace device timers (informative; changed in v0.5.8)

The userspace device (`client/wgdev`) **no longer runs a periodic tick** (up to v0.5.7: every
250 ms, with or without peers). Every event that makes something due arms one timer for the
earliest deadline of any peer — an initiation sent (its retry), a session made (its rekey and its
end), data received (the keepalive owed), the peer set changed — and the timer pass then does what
is due and arms the next deadline, never less than 20 ms after the last pass
(`client/wgdev/device.go:140-146,166-169,1210-1360`). With no peer nothing wakes.

- **Handshake retry:** every `RekeyTimeout` (5 s) **plus a random part** below 334 ms that
  doubles with each retry of the same handshake, up to 8× (2.67 s), as in the kernel and
  wireguard-go; gives up after `RekeyAttemptTime` (90 s) and drops queued packets
  (`client/wgdev/device.go:177-187,788-832,1266-1270`). **Changed in v0.5.8:** up to v0.5.7 there
  was no jitter, and two nodes whose initiations crossed could retry at the same moment and cross
  again until they gave up.
- **Rekey:** the initiator of a session rekeys when it is ≥ 120 s old, from the timer (held for
  a PSK rotation, §7.2), or after 2^60 messages. Sending rekeys by age only if the timer is late
  (≥ 126 s; e.g. a timer set before a sleep) (`client/wgdev/device.go:753-762,1283-1309`). Only
  the initiator of a session rekeys on time.
- **Passive keepalive:** an empty transport message is sent **10 s after data arrived that
  nothing has been sent since**. **Changed in v0.5.8:** a received keepalive is not data and owes
  no keepalive (`client/wgdev/device.go:1160-1166,1278-1282`); up to v0.5.7 two nodes could
  answer each other's keepalives for as long as the session lived.
- **Persistent keepalive:** when the peer's interval (§5.6) has passed since anything was last
  sent to it (`client/wgdev/device.go:1280-1282`).
- After consuming a handshake response, sends queued packets or, if none, a keepalive so the
  responder can confirm the session (`client/wgdev/device.go:1026-1055`).
- **Session end (changed in v0.5.8):** a session is unusable at 180 s by **either** clock
  (`wireguard.Elapsed`, §2.1) and is then ended in both directions and its keys overwritten;
  up to v0.5.7 keypairs were unusable after 180 s and kept until 540 s. If only the wall clock
  ended the session in use (a sleep, or a clock step; the monotonic clock is more than 10 s
  short of 180 s), a new handshake starts at once instead of waiting for a packet to send
  (`client/wgdev/device.go:193-197,571-596,1120-1133,1271-1275`). After a wake the daemon also
  calls `DropStaleSessions` (§11).
- **Cookies (changed in v0.5.8):** cookie replies (mac2 demanded) are sent when more than 64
  initiations **with a valid mac1** arrive within one second; up to v0.5.7 any datagram whose
  first byte was 1 counted, so a flood of one-byte datagrams put a node in cookie mode
  (`client/wgdev/device.go:919-958,1403-1420`). A cookie reply to this node's initiation is
  answered by resending **the same initiation** with a valid mac2 at once, once per initiation
  (a new initiation would give up the state the response needs; a forged reply then costs one
  datagram) (`client/wgdev/device.go:1057-1088`, `core/wireguard/handshake.go:568-593`).
- **Answers through a relay (new in v0.5.8):** handshake responses and cookie replies that go to
  a relay address are limited per peer to a burst of 3, then one a second; cookie replies to a
  relay address no peer is named for share one such bucket (`client/wgdev/device.go:199-204,
  911-917,940-953,977-979`). The relay's daily cap is charged for them.
- **Read failures (new in v0.5.8):** a failed read of the socket or the TUN is retried after a
  pause from 10 ms doubling to 1 s; after 8 failures in a row the device tells the daemon, which
  takes the session down and starts a new one (§11) (`client/wgdev/device.go:209-216,648-674`;
  `client/relaynet/magicsock.go:155-199` for the shared socket). Up to v0.5.7 a socket that failed
  for good was retried at once, spinning a core, and the tunnel stayed "up" carrying nothing.
- Not implemented (differs from wireguard-go, harmless for interop): the "no reply after
  KeepaliveTimeout + RekeyTimeout → new handshake" rule and rekey jitter.

**Fixed in v0.5.2 (userspace datapath only):** up to v0.5.1 the device kept its
session-index table under the device lock, and retiring an index with a peer locked could
deadlock against a reader of the peer statistics. v0.5.2 gave the index table its own lock;
in v0.5.8 the lock order is device, then peer, then the index table or the timer, both leaves
(`client/wgdev/device.go:118-138`). Nothing on the wire changed, and kernel-datapath nodes were
never affected.

---

## 9. Packet filter position (normative placement, semantics in 04)

Inbound policy is enforced **at the destination**, on decrypted packets arriving from the mesh, and
only for that direction; outbound is not restricted, except that what the node itself sends on a
connection it has cut is dropped (kernel datapath since v0.5.6, **userspace datapath since
v0.5.8**). Since v0.3.0 new connections are admitted only to the node's own mesh address, and
connections a peer opened are cut when the rules stop allowing them (`04-netmap-and-policy.md`
§13.1). When the node fails closed it applies an empty rule list (`04-netmap-and-policy.md`
§10.2), which admits nothing new and cuts what peers had opened.

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input), `output` (hook output) and `forward` (hook
  forward), priority **0**, policy accept. `input`:
  `iifname "subspace0" jump mesh`, then
  `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop`: the mesh address
  answers only on the mesh interface and to the host itself. `output`:
  `oifname "subspace0" ct mark & 0x40000000 != 0x00000000 counter drop`. `forward`: from
  `subspace0`, only `ct state established,related accept`, then `counter drop` — nothing new
  is forwarded from the mesh. Chain `mesh`:
  `ct mark & 0x40000000 != 0x00000000 counter drop`, then
  `ct state established,related accept`, `ct state invalid drop`,
  `ip daddr <mesh_ip4> jump allow`, `counter drop`; chain `allow`: one accept rule per allowed
  (source set, protocol, ports) — ICMP/ICMPv6 of any type is accepted from every rule's sources
  (`client/netlink/nftables.go:177-235,607-775`, `client/datapath/kernel.go:510-554`; the
  rules as `nft` prints them are in `04-netmap-and-policy.md` §13.3). The table is replaced
  atomically (`client/netlink/nftables.go:796-810`). **Changed in v0.5.8:** it is replaced only
  when its contents change or the ruleset generation shows that another program committed to any
  table since this process's own commit; up to v0.5.7 every map and every address change replaced
  it (`client/datapath/kernel.go:479-508`, `client/netlink/nftables.go:818-859`). Right after
  the interface is created and before any map, the table is applied with **no rules and no local
  address**, so nothing new is admitted until the first map (`client/datapath/kernel.go:201-205`).
  When the rules change, or (**new in v0.5.8**) a peer source appears that this process has not
  judged yet (conntrack may hold its connections from before a restart), the conntrack entries
  of peer-opened connections the rules don't allow are **marked** over ctnetlink (mark bit 30,
  `0x40000000`), and the two mark rules above drop their packets in both directions for as long
  as the entries live (`client/datapath/kernel.go:416-477`, `client/netlink/conntrack.go:164-212`);
  a cut that failed is owed until it succeeds. If marking fails the entries are deleted instead,
  as v0.3.0 – v0.5.5 always did (`client/netlink/conntrack.go:133-162`); a deleted entry comes back
  with the node's own next packet on the connection (`04-netmap-and-policy.md` §13.1 rule 6, §13.3).
  Note: a drop in another table (ufw, firewalld) still wins; and host ports that Docker publishes
  via DNAT are **not** reachable over the mesh on this datapath (they traverse `forward`).
- **Userspace datapath:** a stateful filter inside the device. Inbound packets are checked **after
  decryption and after the cryptokey source check, before being written to the TUN**
  (`client/wgdev/device.go:1189-1198`, `client/datapath/userspace.go:66-73`). **Changed in
  v0.5.8:** outbound packets are judged where the device reads them from the TUN: a packet on a
  tuple whose peer-opened connection the rules stopped allowing (a revoked flow) is recorded and
  then **dropped**, so a server here no longer keeps streaming to a peer whose connection was cut
  (`client/datapath/userspace.go:46-64`, `client/filter/outbound.go:6-21`); up to v0.5.7 the
  device only recorded outbound packets. **Also changed in v0.5.8 (TCP lifetimes):** a TCP flow
  that has seen packets both ways lives **24 h** past this node's last packet (was 15 min), an
  unanswered one 15 min, and once a FIN was seen **30 s** after each packet this node still sends;
  the remote side alone still cannot extend a flow (`client/filter/filter.go:47-60,328-340`; rules
  in `04-netmap-and-policy.md` §13.2). The datapath hands the mesh address to the filter on
  `SetAddress` (`client/datapath/userspace.go:126-134`); a new filter has no local address and no
  rules: it drops everything inbound until the address is set, and admits nothing new until the
  rules are set too (`client/filter/filter.go:104-107,388-394`).
  The rules themselves are never compiled to nftables on this datapath. **Since v0.5.6
  (Linux only):** when the mesh address is set, the datapath installs an nftables table
  `subspace` that holds one base chain, `input`, with the single rule
  `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop`, because the
  filter sees only what arrives through the TUN while Linux would answer for the address on
  any interface; the table is deleted when the datapath closes. This is best effort: if it
  cannot be installed the daemon logs a warning and runs without it
  (`client/datapath/kernel.go:75-136`; `04-netmap-and-policy.md` §13.1 rule 9, §13.3). macOS
  installs none. **New in v0.5.8:** the datapath reports whether the mesh address is shielded
  (`GuardErr`, `client/datapath/datapath.go:97-123`): on Linux userspace, whether that table is
  in place; on the kernel datapath, whether the policy table for the current address is; on
  macOS, whether IP forwarding is off and `check_interface` is on for each family with an
  address (`client/datapath/darwin.go:91-122`). Status shows it as `guard_error`, and on Linux
  the managed sshd is not started while it is set (`12-local-interfaces.md`).
  **Since v0.5.4:** when the datapath is opened, the filter takes over the flow table the previous
  daemon process saved in `<state>/flows.json`, if it is at most 2 minutes old, and the table is
  saved again when the datapath closes, so a daemon restart no longer cuts established connections
  (`client/datapath/userspace.go:30-32,85-94,189-199`); flows a peer opened pass nothing until the
  rules have judged them (`04-netmap-and-policy.md` §13.4). **Changed in v0.5.8:** a saved flow
  carries `est` (seen both ways), and a flow that expires later than a v0.5.7 daemon would accept
  is saved with the latest expiry that daemon takes and the real one in `until`, so a rollback to
  v0.5.7 does not cut established connections (`client/filter/filter.go:139-215`). Also since
  v0.5.4, the filter admits ICMP only as the answer to what this node sent
  (`04-netmap-and-policy.md` §13.2).

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending v0.5.8 peer to filter.

---

## 10. OS DNS integration (local behavior; informative)

Mesh DNS is best effort: the tunnel works without it (`client/daemon/wiring.go:217-229`). The
stub resolver (`client/meshdns`, records from the NetMap — see `04-netmap-and-policy.md` §14) listens
at an address chosen by the DNS hook (`client/oshook/oshook.go:192-245`). Before any hook runs, the
client lowercases the domains, drops search domains that are not valid domain names, and
refuses a `mesh_domain` that is not one (`client/oshook/oshook.go:285-336`; rules in 04 §14.2).
**Changed in v0.5.8:** the stub listens on **UDP and TCP** at each address, or not at all; no hook
is installed for an address it could not bind both on, and an address it could not bind is tried
again from 5 s doubling to 5 minutes (`client/daemon/dns.go:13-23,53-150`). Fallback resolvers
from the map that are loopback, unspecified, multicast, zoned, port 0, or inside a mesh range
are ignored (`fallbackResolvers`, `client/daemon/daemon.go:664-689`).

| Host | Hook | Stub listen | Non-mesh queries |
|---|---|---|---|
| macOS | write `/etc/resolver/<mesh_domain>`: `# Managed by subspace…` / `nameserver 127.0.0.1` / `port 53530` / `timeout 2` | `127.0.0.1:53530` (+ `127.0.0.1:53` for all queries) | not sent to the stub, unless the map has `dns_upstreams`: then every enabled network service's DNS servers point at the stub (saved and restored; since v0.5.8 only services not already pointing at it are set, a service that no longer exists is dropped from the saved state, and one changed by someone else since is left alone) |
| Linux where lookups go through systemd-resolved (`resolvectl` present, and `/etc/resolv.conf` names `127.0.0.53`/`127.0.0.54` or nsswitch `hosts:` lists `resolve` before `dns`) | `resolvectl dns IF 127.0.0.1:53530`; `resolvectl domain IF [~.] ~<mesh_domain> <search…>`; `resolvectl default-route IF true|false`; removal `resolvectl revert IF` | `127.0.0.1:53530` | not sent to the stub, unless the map has `dns_upstreams`: then routing domain `~.` and `default-route true` |
| Linux otherwise (including systemd-resolved in "uplink" mode) | replace `/etc/resolv.conf` (atomically where the system allows, in place otherwise; through a symlink, the file it leads to is replaced) with a first line `# Managed by subspace …`, `nameserver 127.77.0.53`, other lines kept, a merged `search` line; original saved to `<state>/resolv.conf.orig` (on disk before anything changes) and restored on down | `127.77.0.53:53` | forwarded by the stub: to `dns_upstreams` first when the map has them, then to the original nameservers (port 53) |

Sources: `client/oshook/darwin_dns.go:120-172,346-440`, `client/oshook/linux_dns.go:56-90,133-188`.
OS tools run by absolute path or from the system directories, never through `PATH`
(`client/oshook/oshook.go:77-101`).

The hook is (re)installed when `mesh_domain`, `search_domains` or the kept `dns_upstreams` change
(`client/daemon/apply.go:432-461`, `client/daemon/daemon.go:659-662`). **Changed in v0.5.8:**
it is checked for having been overwritten when the hook reports a change of the files it depends
on (a file watch on `resolv.conf`, the resolver file and, while all queries are taken, macOS's
network preferences), at 2, 5, 15 and 45 s after the tunnel came up, and every **5 minutes**;
up to v0.5.7 every 2 s. Overwrites in the first minute are logged as expected, later ones as a
warning; the hook is re-applied either way (`client/daemon/dns.go:13-31,150-181`,
`client/oshook/watch.go:29-121`). **New in v0.5.8:** a daemon that starts, `subspace down`
with no tunnel, and `subspace uninstall` restore the system's DNS left pointing at a stub by a
daemon that died (`RestoreDNS`, `client/oshook/oshook.go:242-268`, `client/daemon/daemon.go:193,
1154-1165`; each hook's `Recover` at session start, `client/daemon/wiring.go:218-221`).

**Failing closed.** When the map being applied has a lease that is over (the closed map of
`04-netmap-and-policy.md` §10.2), the stub is given the mesh domain and no records
(`client/daemon/apply.go:423-446`): every name in the mesh domain answers NXDOMAIN and is not
forwarded. **New in v0.5.8:** so do the short names that the last live map's search domains made
resolvable (`SetClosedNames`), which would otherwise go, as bare names, to the system's
resolvers. The hook stays installed, because the closed map keeps `mesh_domain`, `search_domains`
and `dns_upstreams`. This also holds from the start of a session whose cached map has expired or
names ML-KEM keys not stored with it: the closed map made from it installs the hook before the
first sync (`client/daemon/daemon.go:550-582`).

The forwarding order (since v0.5.8 raced: the next resolver is asked when one fails or after
250 ms, a list gets its timeout once), local-only names, the 30 s pause after unreachable
fallbacks, the TCP listener, the limits on queries in progress and crash recovery are specified
in 04 §14.2–§14.3.

---

## 11. Lifecycle (informative)

Bring-up order (`newSession`, `client/daemon/wiring.go:164-240`): choose the datapath (§8) → open
it (interface, port, MTU, and a filter that is empty or, on the userspace datapath, holds the flows
the previous daemon process saved, §9) → open the PQ socket on port+1 and give it the WireGuard
identity → relays and the path selector, then the PQ manager's wiring (relay sends, relay
addresses, the fail-closed `DropSessions`, §7.3) → control client (coordinator authenticated by
the pinned mesh root, `03-node-api.md`) → DNS hook recovery and stub → apply the cached NetMap if
it verifies: as it is while its lease is valid, and as the closed map made from it when its lease
is over (`client/daemon/daemon.go:550-582`; `04-netmap-and-policy.md` §10.2) → start the sync,
maintenance (with the DNS watch), path, sshd and (new in v0.5.8) network-watch loops. Each tunnel
start makes a new random 8-byte session token (`instance`, hex) that the sync reports
(`client/daemon/daemon.go:525-538`; §5.9).

Tear-down (`session.close`, `client/daemon/daemon.go:487-523`): relays, forwarder, PQ, sshd, DNS
hook, stub, then the datapath (kernel: delete the link, then the table; userspace: close the
device, which overwrites every session's keys, write the filter's flows to `<state>/flows.json`,
which `down` and `logout` then remove (`client/daemon/daemon.go:1154-1188`), and on Linux delete
the guard-only table). The routes of §5.4 go with the interface. **Changed in v0.5.8:** a map
that arrives, or a retry that comes due, after `close` has begun configures nothing
(`client/daemon/apply.go:209-213`).

**Restarts of the tunnel (new in v0.5.8).** A start that fails is tried again after 1 s, doubling
up to 5 minutes (`client/daemon/daemon.go:414-468`). A session whose device or shared socket keeps
failing to read (§8.1), or whose PQ socket does, is taken down and replaced: at once if it had
lasted, otherwise on the same growing wait (`client/daemon/wiring.go:109-159`). Each new session
is a restart to the peers (§5.9).

**Sleep and network change (new in v0.5.8).** The daemon watches for two things that nothing else
in it notices in time (`client/daemon/netwatch.go:11-197`):

- a **sleep**: the wall clock ran **10 s or more** ahead of the monotonic clock between two looks;
- a **network change**: the host's addresses (those it reports as candidates) or the source
  address of its default route differ from before. The kernel announces changes on a routing
  socket on macOS (`client/daemon/netwatch_darwin.go:11-67`) and rtnetlink groups for links,
  IPv4/IPv6 addresses and IPv4 routes on Linux (`client/daemon/netwatch_linux.go:19-55`); a burst
  is looked at when the kernel has been quiet for 1 s, or 5 s after its first announcement.
  Without announcements, and to catch a sleep after which none come, the daemon looks once a
  minute.

Either is followed, at most once every 5 s, by a **kick** (`client/daemon/netwatch.go:149-197`):
a new control client and a sync at once; relays registered again; the lease checked by the wall
clock (failing closed now if the sleep outlasted it, §5.1); the direct-path search started over
(`client/relaynet/paths.go:335-351`); the map applied again, which re-decides "behind NAT", the
persistent keepalives and the candidate order (§5.5, §5.6); PQ exchanges that had backed off
retried and those due during the sleep begun (`06-pq-psk.md`); WireGuard sessions over by the
wall clock ended (`DropStaleSessions`, §5.8); certificate renewal reconsidered; and the path
loop looking closely for a while. The datapath, its UDP socket and port are **not** reopened, and
the datapath choice (§8) is not revisited.

**Path loop (changed in v0.5.8).** The loop that feeds the datapath's per-peer state to the path
selector (`07-relay-protocol.md`) and applies the endpoints it asks for no longer looks every
second. It looks every 1 s while data passes and for 15 s after, 3.05 s after a handshake was
begun, every 1 s for 3 s after a round of punch probes and while a direct address is on trial,
at once after a map, a kick or a wake, and otherwise every 30 s (every 5 s on the kernel datapath,
where the daemon sees nothing as it happens); not at all while there are no peers. Traffic is
judged from the datapath's byte counters between looks (`client/daemon/paths.go:16-56,119-179`).

---

## 12. Docs vs code

- Note: `docs/spec.md` §2 (open question) leans toward PQ messages "on the same port, with its own
  message type"; v0.5.8 uses a **separate port, wg_port + 1**, on both datapaths.
- Note: `docs/spec.md` §1a says the daemon "watches route-socket (`PF_ROUTE`) events and
  rebinds its UDP socket, refreshes endpoints and re-runs the PQ exchange as needed". Since
  v0.5.8 the macOS daemon does watch a routing socket (and rtnetlink on Linux) and notices
  sleeps by the clocks (§11), but it **never rebinds** the WireGuard or PQ socket: it renews
  the control connection, re-registers with the relays, restarts the path search, retries due
  PQ exchanges and drops stale sessions. `docs/spec.md` §10 describes the code correctly. (Up to
  v0.5.7 no route-socket code existed at all.)
- Note: `docs/spec.md` §2 says on failure "the tunnel keeps the last good PSK until it expires,
  then tears down"; v0.5.8 does not remove the peer or interface — it installs a random PSK after
  10 minutes without a successful exchange and, since v0.5.8, ends the peer's current sessions at
  once (§7.3; `06-pq-psk.md`).
- Note: `docs/spec.md` §1a describes the Linux TUN fallback as used "when the `wireguard` module
  can't be loaded"; §2 (updated) adds the behind-NAT default. Both match the code (§8); the address
  test treats a host with only private addresses behind a 1:1 NAT (e.g. EC2 with an elastic IP) as
  behind NAT, hence the `-kernel` override.
- Note: `docs/spec.md` §1a's platform table and §4 give Linux on the TUN fallback a "userspace
  filter" and nftables to kernel WireGuard only. Since v0.5.6 the userspace datapath on Linux
  also installs an nftables table, for the one guard rule of §9; the conntrack mark and the
  `output` chain of the kernel datapath are not in `docs/spec.md` §4 either.
- Note: `docs/spec.md` §0 says routes to peers are never removed "before `subspace down`"; in
  the code they go whenever the datapath closes, which is also on `logout`, when the daemon
  exits, when a session is restarted (§11) and when it re-executes after an update (§3, §5.4).
  Acceptance check 10 of `docs/spec.md` §1a ("`subspace down` and uninstall leave no routes …
  behind") still holds: the routes go with the interface.
- Note: the `Datapath` interface's comment says a peer "the datapath can't configure
  doesn't keep the others from changing" for `SetPeers` in general
  (`client/datapath/datapath.go:53-60`); only the kernel datapath has a per-peer path
  (§5.7), the userspace device's peer update cannot fail.
- Note: `docs/spec.md` §10 says "A packet for a mesh address no peer has is answered with an ICMP
  host or address unreachable (up to 10 a second)". That is the userspace datapath only
  (§5.4), and not before the device's first peer set; the kernel datapath relies on the module.
- Note: `docs/spec.md` §10 says the peer that sees a restart sends the handshake nudge "when the
  new PSK is installed". In the code the nudge is sent on both datapaths, while the session drop
  before it is done only on the kernel datapath (§5.9); and a peer's restart is recognized from a
  changed `instance` *or* a changed `client_version`.

## 13. Open questions

- How v0.1.x clients configure their datapath is not visible in this snapshot; this document only
  describes this release. `pq_port = wg_port + 1` in v0.1.4 was verified against tag `v0.1.4`
  (`client/daemon/daemon.go` there, outside the snapshot); its WireGuard implementation was not
  re-checked.
- The kernel interop script (`core/xref/interop/kernel.sh`) was not re-run for this document.
- The datapath choice is not revisited while the tunnel is up: a Linux host that gains or loses a
  public address keeps its datapath until the next tunnel start, even across a network change
  (§11).
- What the sender of a packet sees when the Linux WireGuard module has no peer for the
  destination (§5.4) is taken from upstream's comment (`ENOKEY`); whether the module also returns
  an ICMP error, as the userspace device now does, was not observed for this document, nor was
  what macOS `route add` does when the host already has a route for a mesh range (on Linux the
  route is replaced, §5.4).
- Whether macOS utun and Linux TUN accept a decrypted packet larger than the interface MTU (a
  1281–1420-byte packet from a v0.5.7 peer, §5.10) was not observed.
- The routes of §5.4 use the host's ordinary longest-prefix routing. A more specific route
  that the host has for part of a mesh range (another interface inside `mesh_cidr`) is not
  touched by v0.5.8; whether traffic to such addresses is meant to stay out of the tunnel is
  not stated upstream.
