<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.5.6)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.5.6 **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath (including the NAT-driven choice on Linux), routes, packet-filter placement and
DNS integration. The post-quantum PSK exchange that feeds the WireGuard PSK slot is specified in
`06-pq-psk.md`; relay paths, hole punching and path selection in `07-relay-protocol.md`;
inbound-rule semantics in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to the v0.5.6 source snapshot (commit 8f16cec).

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.5.6 client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-pq-psk.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; a v0.5.6 peer uses
   a random placeholder, so no handshake can succeed before the exchange completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (v0.5.6 always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present) — standard cryptokey routing — §5.3.
6. Enforce inbound policy at the destination on decrypted traffic, admitting new connections only
   to its own mesh address (`04-netmap-and-policy.md` §13) — §9.
7. Roam: update a peer's endpoint to the source address of any authenticated handshake or
   transport message from it (standard WireGuard behavior) — §6.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics, the Linux datapath choice) is local behavior; it is listed so a replacement client
behaves the same on the host, but it does not affect the wire.

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.5.6 implements the WireGuard protocol exactly as in the WireGuard whitepaper (rev. e2da747),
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

`core/xref` (a CI-only module, `core/xref/doc.go`) runs the v0.5.6 engine against reference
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
v0.5.6 Linux client itself uses the kernel module when it has a public address and the module is
available, and the userspace engine otherwise (§8).

### 2.3 Keys

- The node's WireGuard private key is a 32-byte X25519 scalar, clamped as usual
  (`core/wireguard/keys.go:45-51`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go:326`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:84-86`).
- **New in v0.3.0:** the same WireGuard key pair also keys two non-WireGuard MACs: the PQ Init
  authentication (`06-pq-psk.md`) and the punch-probe MAC (`07-relay-protocol.md`), both from the
  X25519 static-static secret of the two nodes' WireGuard keys (`client/daemon/daemon.go:265,286-291`).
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
  it is deleted and recreated (`client/datapath/linux.go:122-131`). The link is configured with the
  private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/linux.go:132-137`).
- **MTU is 1420** on every platform (`client/datapath/linux.go:87`, `client/datapath/darwin.go:60`),
  then the link is set up. Peers SHOULD use 1420 as well (it is the WireGuard default for
  IPv4/IPv6 underlay with 80 bytes of overhead); a different MTU still interoperates but may
  fragment. **Interop note:** relayed WireGuard datagrams are capped at 1500 bytes of payload
  (`relayproto.MaxPayload`, `07-relay-protocol.md` §3.7); a 1420-byte inner packet becomes a
  1452-byte WireGuard transport message, which fits. A client with an MTU above 1468 SHOULD NOT be
  used, because full-size packets sent through a relay are silently dropped as malformed.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:89-115`). This is local only.
- `Close` removes the interface (kernel: the link, then the nftables table; macOS: utun
  disappears with the socket, taking its routes) (`client/datapath/linux.go:364-371`,
  `client/datapath/darwin.go:62-63`). **Changed in v0.5.6:** the kernel datapath deletes the
  link before the table; up to v0.5.5 the table went first, which left the link up for a
  moment with no policy at all. The userspace datapath on Linux deletes its guard-only table
  (§9) after the TUN is closed (`client/datapath/userspace.go:163-173`,
  `client/datapath/linux.go:93-98`). Conntrack entries are neither flushed nor unmarked on
  close.

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:86` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:103`, `client/daemon/daemon.go:108-110` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/daemon.go:283` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket | `client/datapath/userspace.go:68`, `client/daemon/daemon.go:283`, `client/pq/pq.go:151,411` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error).
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (up to 8 local addresses with the WireGuard port, default-route address
  first), `datapath` (`"kernel"` or `"userspace"`), `client_version`, and — on the userspace datapath
  only — the relay-observed `mapped` addresses and `nat` classification
  (`client/daemon/daemon.go:381-385,594-612`). Field definitions are in `03-node-api.md`.
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-pq-psk.md` §6.3, §7.2). Do not use port 65535.
- A peer's PQ address is `(each address in peer.endpoints) : peer.pq_port`; a peer with
  `pq_port == 0` gets no direct PQ address (`client/daemon/daemon.go:583-588`).
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). v0.5.6 does not open them itself (the nftables table only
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
  (`client/relaynet/paths.go:27-36`) — or, for **15 s** after the path selector switched the peer to
  a punched direct address, from that address (`punchHold`, `client/relaynet/paths.go:24,267-288`),
  so that WireGuard roaming does not move the peer back to the relay before the switch sticks.
  Writes to a virtual address go to the relay (`client/relaynet/magicsock.go:221-240`).
  Deliveries from keys that are not current peers are dropped (`client/relaynet/paths.go:255-265`).
  Wire formats are in `07-relay-protocol.md`.
- **Kernel datapath:** the kernel owns the WireGuard socket. A relayed peer's kernel endpoint is a
  per-peer loopback socket `127.0.0.1:<ephemeral>` owned by the daemon (`relaynet.Forwarder`,
  `client/relaynet/forwarder.go:13-51`); deliveries from non-peers open no socket
  (`client/relaynet/forwarder.go:73-79`). There is no endpoint discovery and no punch answering on
  the WireGuard port in kernel mode — which is why Linux nodes behind NAT default to the userspace
  datapath (§8).
- The PQ exchange always has its own socket on `wg_port + 1`, in both datapaths
  (`client/pq/pq.go:6-9`).

A from-scratch client MUST therefore be prepared for a v0.5.6 peer to send it, on its WireGuard
port, only standard WireGuard messages (types 1–4) — relay/punch frames are sent only to relays and
to peers' WireGuard ports during hole punching (`07-relay-protocol.md` specifies those and how to
answer a punch).

**Interop note (punching across versions):** since v0.3.0 punch probes and acks are authenticated
(MAC keyed from the two WireGuard keys) and a v0.5.6 node answers only authenticated probes from
current peers (`client/relaynet/magicsock.go:106-148`). v0.2.x nodes send unauthenticated probes
and do not understand the new format, so hole punching never succeeds between a v0.5.6 node and a
v0.2.x node; they use plain direct candidates (WireGuard handshakes) or relays.

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap the client accepts (`client/daemon/daemon.go:544-637`;
maps older than the current one are ignored, `04-netmap-and-policy.md` §10):

- If the map's lease has expired (`now ≥ lease_expires`) or `quarantined` is true, **no peers** are
  configured (all WireGuard peers and their routes removed; PQ peers cleared)
  (`client/daemon/daemon.go:568,515`). A periodic check (every 30 s) re-applies an empty map when the
  lease expires without renewal (`client/daemon/daemon.go:798-809`).
- Otherwise one WireGuard peer per entry of `peers[]`, keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their routes and cached PSKs
  (`client/daemon/daemon.go:592-596`, `client/datapath/linux.go:210-214`, `client/wgdev/device.go:189-204`).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/linux.go:180-205`, `client/wgdev/device.go:166-168`).

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).

### 5.2 Mesh addressing

- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace; on the userspace datapath the
  same call then installs the guard-only nftables table for that address, new in v0.5.6, §9)
  (`client/datapath/linux.go:61-76`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:36-42`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/daemon.go:550-556`). The previous address is not removed from
  the interface, but since v0.3.0 the inbound filter admits traffic only to the new address and
  cuts connections to the old one (`client/datapath/linux.go:156-173`,
  `client/datapath/userspace.go:95-103`; §9).
- No route for the tranche or mesh prefix is installed; only per-peer host routes (§5.4).
- **Interop note (IPv6):** the coordinator still never assigns `mesh_ip6` (`04-netmap-and-policy.md`
  §1). v0.5.6 shows `self.mesh_ip6` in `subspace status` (`mesh_ip6`) if a map carries one
  (`client/daemon/daemon.go:1136-1138`) but still never assigns it to the interface (the only
  datapath use of `MeshIP6` is the peer AllowedIPs, `client/daemon/daemon.go:573-576`), even though
  it installs `/128` routes to peers' `mesh_ip6`. Traffic a v0.5.6 node sends to a peer's
  `mesh_ip6` therefore leaves with a non-mesh IPv6 source address and is dropped by the receiver's
  cryptokey routing check; and since v0.3.0 a v0.5.6 node's inbound filter admits nothing new to any
  address but its `mesh_ip4`, so IPv6 sent *to* it is dropped as well. In practice **mesh IPv6 does
  not work with v0.5.6 nodes in either direction**; mesh traffic is IPv4. A from-scratch client
  MUST NOT rely on IPv6 to or from a v0.5.6 node.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present
(`client/daemon/daemon.go:573-576`). Nothing wider (no subnet routes, no exit node). Kernel peers
are configured with *replace allowed IPs* (`client/datapath/linux.go:200-201`).

Receive side (userspace device): a decrypted packet whose inner source is not in the sending peer's
allowed IPs is dropped (`client/wgdev/device.go:575-580`); the kernel does the same. Send side:
outgoing packets are routed to the peer whose allowed IPs contain the destination, longest prefix
first (`client/wgdev/device.go:285-299`).

A client MUST send mesh traffic to a v0.5.6 peer with its own `mesh_ip4` as the inner IPv4 source
and the peer's `mesh_ip4` as the destination; anything else is dropped.

### 5.4 Routes (local behavior)

One route per allowed-IP prefix through the mesh interface; removed when the prefix disappears
(`client/datapath/linux.go:225-240`, `client/datapath/userspace.go:123-143`):

- Linux (both datapaths): main table (254), `RTPROT_STATIC`, scope **link** for IPv4 and universe
  for IPv6, unicast, output interface = mesh interface, no metric (`client/netlink/link.go:346-378`).
  Added with create|replace.
- macOS: `/sbin/route -q -n add -inet|-inet6 <prefix> -interface utunN`
  (`client/datapath/darwin.go:44-58`).
- No default route, no policy routing, no fwmark.

### 5.5 Endpoints (initial)

For each peer the daemon computes an initial endpoint (`client/daemon/daemon.go:578-579,511-514`),
then path selection (`07-relay-protocol.md`) may change it every second via `SetEndpoint`:

1. `pickEndpoint(peer.endpoints, self.public_addr, local prefixes)` (`client/daemon/daemon.go:654-686`):
   - If `self.public_addr` is valid and equals the address of one of the peer's candidates (same
     NAT), pick the peer's first private (RFC 1918 / ULA) candidate that lies in one of this host's
     local subnets; else its first private candidate.
   - Otherwise the first candidate that is neither private nor loopback.
   - Otherwise the first candidate; otherwise none.
2. The candidate list given to path selection is `[best] + peer.endpoints`, deduplicated and cut to
   the first 4 (`client/relaynet/paths.go:118-144`).
3. The configured endpoint is `paths.Initial(peer)`: the current path endpoint if one was chosen,
   else the first candidate, else the peer's relay endpoint (virtual address / loopback forwarder)
   (`client/relaynet/paths.go:156-171`).

`peer.endpoints` may now include the peer's relay-observed NAT mapping (`04-netmap-and-policy.md`
§6.3); the client treats it like any other candidate.

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/linux.go:202-204`, `client/wgdev/device.go:181-185`). This
keeps endpoints learned by roaming.

### 5.6 Persistent keepalive

A single value for all peers (`client/daemon/daemon.go:562-567`):

- **25 s** if the node is "behind NAT", defined as: none of its local candidate addresses (the first
  8, default-route address first) is both non-private and global unicast
  (`client/daemon/daemon.go:690-718`);
- **0 (off)** otherwise.

Kernel peers always get the value set explicitly (`client/datapath/linux.go:199-200`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed — and, on Linux, also keeps the kernel datapath (§8). Because the same
"behind NAT" test now selects the userspace datapath on Linux, kernel-datapath peers normally have
keepalive off; only a Linux node behind NAT started with `-kernel` sends keepalives from the kernel.

---

## 6. Roaming (normative)

A client MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake initiation from that peer (the response is sent there)
  (`client/wgdev/device.go:482-485`),
- a valid handshake response (`client/wgdev/device.go:508`),
- an authenticated transport packet (`client/wgdev/device.go:558`).

This is standard WireGuard roaming, and v0.5.6 relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints and punched paths without touching sessions
(`client/relaynet/magicsock.go:17-22`, `client/relaynet/forwarder.go:13-18`). The kernel module does
the same natively.

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`client/daemon/daemon.go:359-369`). The PSK is
  **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until the PQ
  exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise psk2).
  Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes are retried
  every 5 s, and the queue is dropped after `RekeyAttemptTime` = 90 s
  (`client/wgdev/device.go:309-321,612-619`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange.
- A client MUST NOT configure a zero PSK for a v0.5.6 peer: the v0.5.6 peer never has one, so the
  handshake would simply fail.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:350-357`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now (`initiate(force=true)`, if an endpoint is known) | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:207-225` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/linux.go:244-248`, `client/netlink/wireguard.go:322-327` |

The established WireGuard session is not torn down when the PSK changes; it keeps running on its
existing keys until the next handshake. `rekey=true` is passed only on the PQ **initiator** side
(on the Ack); see `06-pq-psk.md` §7.

### 7.3 Fail-closed

If no PQ exchange succeeds for 10 minutes (`pq.MaxPSKAge`, `client/pq/pq.go:41`), or the peer's
static ML-KEM key changes in the map, the PQ manager installs a fresh **random** PSK
(`06-pq-psk.md` §7.4). New handshakes then fail; the current session dies at the latest after
`RejectAfterTime` (180 s) from its creation.

---

## 8. Datapath selection (per OS)

The choice is made once per tunnel start (`newSession`), from the host's addresses at that moment
(`client/daemon/daemon.go:258-262,1342-1359`):

| OS / flags | Rule | Source |
|---|---|---|
| any, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:104` |
| Linux, `subspace daemon -kernel` | **kernel** if the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/cmd/subspace/main.go:105`, `client/datapath/linux.go:26-46`, `client/netlink/client.go:163-192` |
| Linux, no flag, **behind NAT** (§5.6: no non-private global-unicast address among the first 8 local addresses) | **userspace** (new in v0.3.3; logged with the reason) | `client/daemon/daemon.go:1479-1480` |
| Linux, no flag, not behind NAT | as with `-kernel` | `client/datapath/linux.go:38-45` |
| macOS | always userspace on utun (`-kernel` has no effect) | `client/datapath/darwin.go:14-22` |
| others | unsupported | `client/datapath/other.go` |

`-userspace` and `-kernel` together are refused (`client/cmd/subspace/main.go:115-117`). The probe
needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

Rationale (informative): kernel WireGuard owns its UDP port, so the daemon can neither send nor
answer punch probes from it, and a kernel node that fell back to a relay stayed relayed. `-kernel`
is meant for hosts behind a 1:1 NAT that everyone reaches directly (cloud elastic IPs), which the
address test classifies as "behind NAT".

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/daemon.go:382`); the
coordinator stores anything other than `"kernel"`/`"userspace"` as empty
(`server/coord/nodeapi.go:284-291`). In **enrollment** (`EnrollStart.datapath`) the value is a
guess: `"kernel"` on Linux unless the rule above selects userspace (`-userspace`, or behind NAT
without `-kernel`), otherwise `"userspace"` (`client/daemon/daemon.go:908-911`).

**Interop note (mixed versions):** v0.2.x Linux nodes use the kernel datapath whenever it is
available, behind NAT or not, and cannot answer punch probes; v0.5.6 nodes behind NAT switch to
userspace after upgrading (visible as a `datapath` change in sync). None of this changes the wire
protocol between peers.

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
opened are cut when the rules stop allowing them (`04-netmap-and-policy.md` §13.1).

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input), `output` (hook output, **new in v0.5.6**)
  and `forward` (hook forward), priority **0**, policy accept. `input`:
  `iifname "subspace0" jump mesh`, then (**new in v0.5.6**)
  `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop`: the mesh address
  answers only on the mesh interface and to the host itself. `output` (**new in v0.5.6**):
  `oifname "subspace0" ct mark & 0x40000000 != 0x00000000 counter drop`. `forward`: from
  `subspace0`, only `ct state established,related accept`, then `counter drop` — nothing new
  is forwarded from the mesh. Chain `mesh`: (**new in v0.5.6**)
  `ct mark & 0x40000000 != 0x00000000 counter drop`, then
  `ct state established,related accept`, `ct state invalid drop`,
  `ip daddr <mesh_ip4> jump allow`, `counter drop`; chain `allow`: one accept rule per allowed
  (source set, protocol, ports) — ICMP/ICMPv6 of any type is accepted from every rule's sources
  (`client/netlink/nftables.go:177-235,607-775`, `client/datapath/linux.go:305-350`; the
  rules as `nft` prints them are in `04-netmap-and-policy.md` §13.3). The table is
  replaced atomically on every map and on every mesh address change
  (`client/netlink/nftables.go:794-804`, `client/datapath/linux.go:156-173,250-267`). Right after
  the interface is created and before any map, the table is applied with **no rules and no local
  address**, so nothing new is admitted until the first map (`client/datapath/linux.go:144-148`).
  When the rules change, the conntrack entries of peer-opened connections the new rules don't
  allow are **marked** over ctnetlink (mark bit 30, `0x40000000`), and the two mark rules
  above drop their packets in both directions for as long as the entries live (**changed in
  v0.5.6**; `client/datapath/linux.go:269-303`, `client/netlink/conntrack.go:164-212`). If
  marking fails the entries are deleted instead, as v0.3.0 – v0.5.5 always did
  (`client/netlink/conntrack.go:133-162`); a deleted entry comes back with the node's own
  next packet on the connection, which is why v0.5.6 marks
  (`04-netmap-and-policy.md` §13.1 rule 6, §13.3).
  Note: a drop in another table (ufw, firewalld) still wins; and host ports that Docker publishes
  via DNAT are **not** reachable over the mesh on this datapath (they traverse `forward`).
- **Userspace datapath:** a stateful filter hook inside the device: outbound packets (TUN → peer)
  are recorded; inbound packets are checked **after decryption and after the cryptokey source check,
  before being written to the TUN** (`client/wgdev/device.go:575-584`,
  `client/datapath/userspace.go:52,61-67`). The datapath hands the mesh address to the filter on
  `SetAddress` (`client/datapath/userspace.go:95-103`); a new filter has no local address and no
  rules: it drops everything inbound until the address is set, and admits nothing new until the
  rules are set too (`client/filter/filter.go:88-91,345-348`).
  The rules themselves are never compiled to nftables on this datapath. **New in v0.5.6
  (Linux only):** when the mesh address is set, the datapath installs an nftables table
  `subspace` that holds one base chain, `input`, with the single rule
  `iifname != "subspace0" iifname != "lo" ip daddr <mesh_ip4> counter drop`, because the
  filter sees only what arrives through the TUN while Linux would answer for the address on
  any interface; the table is deleted when the datapath closes. This is best effort: if it
  cannot be installed the daemon logs a warning and runs without it
  (`client/datapath/linux.go:45,50-76,93-98`; `04-netmap-and-policy.md` §13.1 rule 9, §13.3).
  Up to v0.5.5 this datapath installed no table, and on macOS it still installs none.
  **New in v0.5.4:** when the datapath is
  opened, the filter takes over the flow table the previous daemon process saved in
  `<state>/flows.json`, if it is at most 2 minutes old, and the table is saved again when the
  datapath closes, so a daemon restart no longer cuts established connections
  (`client/datapath/userspace.go:33-35,52-60,163-173`); the same two conditions apply to the
  flows taken over, and those a peer opened pass nothing until the rules have judged them
  (`04-netmap-and-policy.md` §13.4). Also since v0.5.4, the filter admits ICMP only as the
  answer to what this node sent (`04-netmap-and-policy.md` §13.2). v0.5.4 did not change the
  kernel datapath.

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending v0.5.6 peer to filter.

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

The hook is (re)installed when `mesh_domain` or `search_domains` change, and every **2 s** the client
checks that a managed `resolv.conf` hasn't been overwritten and re-applies it; overwrites in the first
minute after the tunnel comes up are expected and not counted (`client/daemon/daemon.go:621-636,1423-1464`).
The forwarding order, local-only names, the 30 s pause after unreachable fallbacks, the TCP
listener and crash recovery are specified in 04 §14.2–§14.3.
(v0.2.1 checked every 30 s and treated a `resolv.conf` symlink into `/run/systemd/resolve/` as
"resolved active".)

---

## 11. Lifecycle (informative)

Bring-up order (`client/daemon/daemon.go:251-330`): choose the datapath (§8) → open it (interface,
port, MTU, and a filter that is empty or, on the userspace datapath since v0.5.4, holds the flows
the previous daemon process saved, §9) → open the PQ socket on port+1 and give it the WireGuard
identity → relays
→ control client (coordinator authenticated by the pinned mesh root, `03-node-api.md`) → DNS
stub/hook → apply the cached NetMap if its lease is still valid → start sync/maintenance (with the
2 s DNS watch)/path/sshd loops. Tear-down (`client/daemon/daemon.go:230-249`): relays, forwarder, PQ,
sshd, DNS hook, then the datapath (kernel: delete the link, then the table, in this order
since v0.5.6; userspace, since v0.5.4: write
the filter's flows to `<state>/flows.json`, which `down` and `logout` then remove,
`client/daemon/daemon.go:989-1009`, and on Linux, since v0.5.6, delete the guard-only table).

---

## 12. Docs vs code

- Note: `docs/spec.md` §2 (open question) leans toward PQ messages "on the same port, with its own
  message type"; v0.5.6 uses a **separate port, wg_port + 1**, on both datapaths.
- Note: `docs/spec.md` §1a says the macOS daemon watches `PF_ROUTE` events and rebinds its socket on
  sleep/wake; no such code exists in v0.5.6 (no route-socket use in `client/`).
- Note: `docs/spec.md` §2 says on failure "the tunnel keeps the last good PSK until it expires,
  then tears down"; v0.5.6 does not remove the peer or interface — it installs a random PSK after
  10 minutes without a successful exchange (`06-pq-psk.md` §7.4).
- Note: `docs/spec.md` §1a describes the Linux TUN fallback as used "when the `wireguard` module
  can't be loaded"; §2 (updated) adds the behind-NAT default. Both match the code (§8); the address
  test treats a host with only private addresses behind a 1:1 NAT (e.g. EC2 with an elastic IP) as
  behind NAT, hence the `-kernel` override.
- Note: `docs/spec.md` §1a's platform table and §4 give Linux on the TUN fallback a "userspace
  filter" and nftables to kernel WireGuard only. Since v0.5.6 the userspace datapath on Linux
  also installs an nftables table, for the one guard rule of §9; the conntrack mark and the
  `output` chain of the kernel datapath are not in `docs/spec.md` either (it was not changed
  in v0.5.6).

## 13. Open questions

- How v0.1.x clients configure their datapath is not visible in this snapshot; this document only
  describes this release. `pq_port = wg_port + 1` in v0.1.4 was verified against tag `v0.1.4`
  (`client/daemon/daemon.go` there, outside the snapshot); its WireGuard implementation was not
  re-checked.
- The kernel interop script (`core/xref/interop/kernel.sh`) was not re-run for this document.
- The datapath choice is not revisited while the tunnel is up: a Linux host that gains or loses a
  public address keeps its datapath until the next tunnel start.
