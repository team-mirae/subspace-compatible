<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.2.1)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.2.1 **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath, routes, packet-filter placement and DNS integration. The post-quantum PSK
exchange that feeds the WireGuard PSK slot is specified in `06-pq-psk.md`; relay paths and path
selection in `07-relay-protocol.md`; inbound-rule semantics in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to the v0.2.1 source snapshot (commit 0193685).

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.2.1 client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-pq-psk.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; a v0.2.1 peer uses
   a random placeholder, so no handshake can succeed before the exchange completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (v0.2.1 always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present) — standard cryptokey routing — §5.3.
6. Enforce inbound policy at the destination on decrypted traffic (`04-netmap-and-policy.md`) — §9.
7. Roam: update a peer's endpoint to the source address of any authenticated handshake or
   transport message from it (standard WireGuard behavior) — §6.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics) is local behavior; it is listed so a replacement client behaves the same on the host,
but it does not affect the wire.

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.2.1 implements the WireGuard protocol exactly as in the WireGuard whitepaper (rev. e2da747),
without extensions or modified constants:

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

`core/xref` (a CI-only module, `core/xref/doc.go`) runs the v0.2.1 engine against reference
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
v0.2.1 Linux client itself uses the kernel module when available (§8).

### 2.3 Keys

- The node's WireGuard private key is a 32-byte X25519 scalar, clamped as usual
  (`core/wireguard/keys.go:45-51`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:84-86`).

---

## 3. Interface (local behavior)

| Platform | Datapath | Interface name | Source |
|---|---|---|---|
| Linux, kernel WireGuard | kernel `wireguard` link | `subspace0` | `client/datapath/linux.go:25-27` |
| Linux, userspace fallback | TUN (`/dev/net/tun`, `IFF_TUN|IFF_NO_PI`) | `subspace0` | `client/datapath/linux.go:42`, `client/tun/tun_linux.go:14-37` |
| macOS | utun control socket | `utunN` (next free unit, chosen by the kernel) | `client/datapath/darwin.go:16-21`, `client/tun/tun_darwin.go` |
| other OS | — | unsupported: `datapath: unsupported platform` | `client/datapath/other.go:10` |

- On Linux kernel mode, if `subspace0` already exists (`EEXIST`, a leftover from an unclean exit)
  it is deleted and recreated (`client/datapath/linux.go:87-96`). The link is created with the
  private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/linux.go:97-102`).
- **MTU is 1420** on every platform (`client/datapath/linux.go:66`, `client/datapath/darwin.go:60`),
  then the link is set up. Peers SHOULD use 1420 as well (it is the WireGuard default for
  IPv4/IPv6 underlay with 80 bytes of overhead); a different MTU still interoperates but may
  fragment. **Interop note:** relayed WireGuard datagrams are capped at 1500 bytes of payload
  (`relayproto.MaxPayload`, `07-relay-protocol.md` §3.7); a 1420-byte inner packet becomes a
  1452-byte WireGuard transport message, which fits. A client with an MTU above 1468 SHOULD NOT be
  used, because full-size packets sent through a relay are silently dropped as malformed.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:89-115`). This is local only.
- `Close` removes the interface (kernel: link + nftables table; macOS: utun disappears with the
  socket, taking its routes) (`client/datapath/linux.go:246-251`, `client/datapath/darwin.go:62-63`).

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:79` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:96`, `client/daemon/daemon.go:85-87` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/daemon.go:234` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket | `client/datapath/userspace.go:53`, `client/daemon/daemon.go:234`, `client/pq/pq.go:387` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error).
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (local addresses with the WireGuard port), `datapath` (`"kernel"` or
  `"userspace"`), and `client_version` (`client/daemon/daemon.go:320-321`). Field definitions are in
  `03-node-api.md`.
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-pq-psk.md` §6.3, §7.2). Do not use port 65535.
- A peer's PQ address is `(each address in peer.endpoints) : peer.pq_port`; a peer with
  `pq_port == 0` gets no direct PQ address (`client/daemon/daemon.go:426-431`).
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). v0.2.1 does not open them itself (the nftables table only
  filters traffic arriving *on the mesh interface*, §9).

### 4.2 Socket sharing (informative, but determines what arrives on the WireGuard port)

- **Userspace datapath:** the WireGuard UDP socket is wrapped by `relaynet.Sock`
  (`client/daemon/daemon.go:214-218`, `client/relaynet/magicsock.go:16-21`). The same port also
  carries relay control frames, echo (STUN-like) requests and punch/punch-ack probes; datagrams that
  `relayproto.IsFrame` recognizes are diverted before WireGuard sees them
  (`client/relaynet/magicsock.go:77-91`). Relayed WireGuard datagrams are delivered to the device as
  if they came from a per-peer *virtual address* in `fd73:7562:7370::/48`, port 1
  (`client/relaynet/paths.go:26-35`), and writes to a virtual address go to the relay
  (`client/relaynet/magicsock.go:172-189`). Wire formats are in `07-relay-protocol.md`.
- **Kernel datapath:** the kernel owns the WireGuard socket. A relayed peer's kernel endpoint is a
  per-peer loopback socket `127.0.0.1:<ephemeral>` owned by the daemon (`relaynet.Forwarder`,
  `client/relaynet/forwarder.go:13-50`); there is no endpoint discovery on the WireGuard port in
  kernel mode.
- The PQ exchange always has its own socket on `wg_port + 1`, in both datapaths
  (`client/pq/pq.go:6-9`).

A from-scratch client MUST therefore be prepared for a v0.2.1 peer to send it, on its WireGuard
port, only standard WireGuard messages (types 1–4) — relay/punch frames are sent only to relays and
to peers' WireGuard ports during hole punching (`07-relay-protocol.md` specifies those and how to
answer a punch).

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap (`client/daemon/daemon.go:387-467`):

- If the map's lease has expired (`now ≥ lease_expires`) or `quarantined` is true, **no peers** are
  configured (all WireGuard peers and their routes removed; PQ peers cleared)
  (`client/daemon/daemon.go:411,449`). A periodic check (every 30 s) re-applies an empty map when the
  lease expires without renewal (`client/daemon/daemon.go:632-642`).
- Otherwise one WireGuard peer per entry of `peers[]`, keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their routes and cached PSKs
  (`client/daemon/daemon.go:439-443`, `client/datapath/linux.go:157-161`, `client/wgdev/device.go:183-196`).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/linux.go:127-131`, `client/wgdev/device.go:160-162`).

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).

### 5.2 Mesh addressing

- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace) (`client/datapath/linux.go:49-55`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:36-42`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/daemon.go:393-399`). The previous address is not removed.
- No route for the tranche or mesh prefix is installed; only per-peer host routes (§5.4).
- **Interop note (IPv6):** v0.2.1 never assigns `self.mesh_ip6` to the interface (the only use of
  `MeshIP6` in the client is the peer AllowedIPs, `client/daemon/daemon.go:416-419`), even though it
  installs `/128` routes to peers' `mesh_ip6`. Traffic a v0.2.1 node sends to a peer's `mesh_ip6`
  therefore leaves with a non-mesh IPv6 source address and is dropped by the receiver's cryptokey
  routing check. In practice **mesh IPv6 does not work between v0.2.1 nodes**; mesh traffic is IPv4.
  A from-scratch client SHOULD assign `mesh_ip6/128` if it wants IPv6 to work with peers that do,
  but MUST NOT rely on reaching a v0.2.1 node over IPv6 *from* that node's side.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present
(`client/daemon/daemon.go:416-419`). Nothing wider (no subnet routes, no exit node). Kernel peers
are configured with *replace allowed IPs* (`client/datapath/linux.go:147-148`).

Receive side (userspace device): a decrypted packet whose inner source is not in the sending peer's
allowed IPs is dropped (`client/wgdev/device.go:566-571`); the kernel does the same. Send side:
outgoing packets are routed to the peer whose allowed IPs contain the destination, longest prefix
first (`client/wgdev/device.go:277-291`).

A client MUST send mesh traffic to a v0.2.1 peer with its own `mesh_ip4` as the inner IPv4 source;
anything else is dropped.

### 5.4 Routes (local behavior)

One route per allowed-IP prefix through the mesh interface; removed when the prefix disappears
(`client/datapath/linux.go:167-182`, `client/datapath/userspace.go:100-120`):

- Linux (both datapaths): main table (254), `RTPROT_STATIC`, scope **link** for IPv4 and universe
  for IPv6, unicast, output interface = mesh interface, no metric (`client/netlink/link.go:346-378`).
  Added with create|replace.
- macOS: `/sbin/route -q -n add -inet|-inet6 <prefix> -interface utunN`
  (`client/datapath/darwin.go:44-58`).
- No default route, no policy routing, no fwmark.

### 5.5 Endpoints (initial)

For each peer the daemon computes an initial endpoint (`client/daemon/daemon.go:420-423,445-448`),
then path selection (`07-relay-protocol.md`) may change it every second via `SetEndpoint`:

1. `pickEndpoint(peer.endpoints, self.public_addr, local prefixes)` (`client/daemon/daemon.go:488-519`):
   - If `self.public_addr` is valid and equals the address of one of the peer's candidates (same
     NAT), pick the peer's first private (RFC 1918 / ULA) candidate that lies in one of this host's
     local subnets; else its first private candidate.
   - Otherwise the first candidate that is neither private nor loopback.
   - Otherwise the first candidate; otherwise none.
2. The candidate list given to path selection is `[best] + peer.endpoints`.
3. The configured endpoint is `paths.Initial(peer)`: the current path endpoint if one was chosen,
   else the first candidate, else the peer's relay endpoint (virtual address / loopback forwarder).

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/linux.go:149-151`, `client/wgdev/device.go:175-179`). This
keeps endpoints learned by roaming.

### 5.6 Persistent keepalive

A single value for all peers (`client/daemon/daemon.go:404-410`):

- **25 s** if the node is "behind NAT", defined as: none of its local candidate addresses is both
  non-private and global unicast (`client/daemon/daemon.go:523-532`);
- **0 (off)** otherwise.

Kernel peers always get the value set explicitly (`client/datapath/linux.go:146-147`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed.

---

## 6. Roaming (normative)

A client MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake initiation from that peer (the response is sent there)
  (`client/wgdev/device.go:473-476`),
- a valid handshake response (`client/wgdev/device.go:499`),
- an authenticated transport packet (`client/wgdev/device.go:549`).

This is standard WireGuard roaming, and v0.2.1 relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints and punched paths without touching sessions
(`client/relaynet/magicsock.go:16-21`, `client/relaynet/forwarder.go:13-18`). The kernel module does
the same natively.

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`client/daemon/daemon.go:298-307`). The PSK is
  **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until the PQ
  exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise psk2).
  Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes are retried
  every 5 s, and the queue is dropped after `RekeyAttemptTime` = 90 s
  (`client/wgdev/device.go:301-313,603-610`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange.
- A client MUST NOT configure a zero PSK for a v0.2.1 peer: the v0.2.1 peer never has one, so the
  handshake would simply fail.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:289-296`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now (`initiate(force=true)`, if an endpoint is known) | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:199-217` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/linux.go:186-190`, `client/netlink/wireguard.go:322-327` |

The established WireGuard session is not torn down when the PSK changes; it keeps running on its
existing keys until the next handshake. `rekey=true` is passed only on the PQ **initiator** side
(on the Ack in v2, on the Resp in v1); see `06-pq-psk.md` §7.

### 7.3 Fail-closed

If no PQ exchange succeeds for 10 minutes, or the peer's static ML-KEM key changes in the map, the
PQ manager installs a fresh **random** PSK (`06-pq-psk.md` §7.4). New handshakes then fail; the
current session dies at the latest after `RejectAfterTime` (180 s) from its creation.

---

## 8. Datapath selection (per OS)

| OS | Rule | Source |
|---|---|---|
| Linux | **kernel** if not `-userspace` and the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/datapath/linux.go:24-43`, `client/netlink/client.go:163-192` |
| Linux, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:97` |
| macOS | always userspace on utun | `client/datapath/darwin.go:14-22` |
| others | unsupported | `client/datapath/other.go` |

The probe needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/daemon.go:321`). In
**enrollment** (`EnrollStart.datapath`) the value is a guess: `"kernel"` on Linux unless
`-userspace`, otherwise `"userspace"` (`client/daemon/daemon.go:720-726`).

### 8.1 Userspace device timers (informative)

The userspace device (`client/wgdev`) runs a 250 ms tick (`client/wgdev/device.go:79,580-636`):

- Retries an initiation every `RekeyTimeout` (5 s, no jitter) while a handshake is in progress;
  gives up after `RekeyAttemptTime` (90 s) and drops queued packets.
- Initiator rekeys when its current keypair is ≥ 120 s old (on send and on tick) or after
  2^60 messages. Only the initiator of a session rekeys on time.
- Sends a keepalive (empty transport message) after receiving data but sending nothing for 10 s,
  and every `Keepalive` interval when persistent keepalive is on.
- After consuming a handshake response, sends queued packets or, if none, a keepalive so the
  responder can confirm the session (`client/wgdev/device.go:504-509`).
- Keypairs are unusable after 180 s and are dropped after 540 s (3 × `RejectAfterTime`).
- Sends cookie replies (mac2 demanded) when more than 64 initiations arrive within one second
  (`client/wgdev/device.go:679-695`).
- Not implemented (differs from wireguard-go, harmless for interop): the "no reply after
  KeepaliveTimeout + RekeyTimeout → new handshake" rule and rekey jitter.

---

## 9. Packet filter position (normative placement, semantics in 04)

Inbound policy is enforced **at the destination**, on decrypted packets arriving from the mesh, and
only for that direction; outbound is not restricted (only recorded for connection tracking).

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input) and `forward` (hook forward), priority **0**,
  policy accept, each with one rule `iifname "subspace0" jump mesh`; chain `mesh`:
  `ct state established,related accept`, `ct state invalid drop`, one accept rule per allowed
  (source set, protocol, ports) — ICMP/ICMPv6 of any type is accepted from every rule's sources —
  then `counter drop` (`client/netlink/nftables.go:172-193`, `client/datapath/linux.go:192-232`).
  The table is replaced atomically on every map (`client/netlink/nftables.go:659-664`). Right after
  the interface is created and before any map, the table is applied with **no rules**, so nothing
  new is admitted until the first map (`client/datapath/linux.go:108-112`). Note: a drop in another
  table (ufw, firewalld) still wins.
- **Userspace datapath:** a stateful filter hook inside the device: outbound packets (TUN → peer)
  are recorded; inbound packets are checked **after decryption and after the cryptokey source check,
  before being written to the TUN** (`client/wgdev/device.go:566-575`,
  `client/datapath/userspace.go:45-52`). A new filter has no rules (drops new inbound) until the
  first map.

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending v0.2.1 peer to filter.

---

## 10. OS DNS integration (local behavior; informative)

Mesh DNS is best effort: the tunnel works without it (`client/daemon/daemon.go:252-258`). The
stub resolver (`client/meshdns`, records from the NetMap — see `04-netmap-and-policy.md`) listens
at an address chosen by the DNS hook (`client/oshook/oshook.go:152-315`):

| Host | Hook | Stub listen | Non-mesh queries |
|---|---|---|---|
| macOS | write `/etc/resolver/<mesh_domain>`: `nameserver 127.0.0.1` / `port 53530` / `timeout 2` | `127.0.0.1:53530` | not sent to the stub |
| Linux with systemd-resolved active (`resolvectl` present and `/etc/resolv.conf` links into `/run/systemd/resolve/` or mentions `127.0.0.53`) | `resolvectl dns IF 127.0.0.1:53530`; `resolvectl domain IF ~<mesh_domain> <search…>`; `resolvectl default-route IF false`; removal `resolvectl revert IF` | `127.0.0.1:53530` | not sent to the stub |
| Linux otherwise | rewrite `/etc/resolv.conf` with a first line `# Managed by subspace …`, `nameserver 127.77.0.53`, other lines kept, a merged `search` line; original saved to `<state>/resolv.conf.orig` and restored on down | `127.77.0.53:53` | forwarded by the stub to the original nameservers (port 53) |

The hook is (re)installed when `mesh_domain` or `search_domains` change, and every 30 s it checks
that a managed `resolv.conf` hasn't been overwritten (`client/daemon/daemon.go:1176-1195`).

---

## 11. Lifecycle (informative)

Bring-up order (`client/daemon/daemon.go:207-272`): open datapath (interface, port, MTU, empty
filter) → open PQ socket on port+1 → relays → control client → DNS stub/hook → apply the cached
NetMap if its lease is still valid → start sync/maintenance/path loops. Tear-down
(`client/daemon/daemon.go:186-205`): relays, forwarder, PQ, sshd, DNS hook, then the datapath
(kernel: delete table and link).

---

## 12. Docs vs code

- Note: `docs/spec.md` §2 (open question) leans toward PQ messages "on the same port, with its own
  message type"; v0.2.1 uses a **separate port, wg_port + 1**, on both datapaths.
- Note: `docs/spec.md` §1a says the macOS daemon watches `PF_ROUTE` events and rebinds its socket on
  sleep/wake; no such code exists in v0.2.1 (no route-socket use in `client/`).
- Note: `docs/spec.md` §2 says on failure "the tunnel keeps the last good PSK until it expires,
  then tears down"; v0.2.1 does not remove the peer or interface — it installs a random PSK after
  10 minutes without a successful exchange (`06-pq-psk.md` §7.4).

## 13. Open questions

- How v0.1.x clients configure their datapath is not visible in this snapshot; this document only
  describes this release. `pq_port = wg_port + 1` in v0.1.4 was verified against tag `v0.1.4`
  (`client/daemon/daemon.go` there, outside the snapshot); its WireGuard implementation was not
  re-checked.
- The kernel interop script (`core/xref/interop/kernel.sh`) was not re-run for this document.
