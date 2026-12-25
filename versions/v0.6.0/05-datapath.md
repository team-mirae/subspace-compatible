<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 05 — Datapath: WireGuard usage and OS integration (subspace v0.6.0)

Copyright (c) 2026, Mirae Research.

This document specifies how a v0.6.0 **client** (`subspace` daemon) uses WireGuard: protocol,
interface, addressing, ports, peers, endpoints, keepalive, roaming, pre-shared keys, kernel vs
userspace datapath (including the NAT-driven choice on Linux), routes, packet-filter placement,
DNS integration, the daemon's lifecycle on its host, and exit nodes (§12). The post-quantum PSK
exchange (keyx, suite sx1) that feeds the WireGuard PSK slot is specified in
`06-suite-and-keyx.md`; relay paths, hole punching and path selection in `07-relay-protocol.md`;
inbound-rule semantics and the map fields in `04-netmap-and-policy.md`.

Citations are `path:LINE` relative to commit `3724ec6` (tag `v0.6.0`, branch `main`).

**Changes in v0.6.0 in this chapter** (upstream `v0.5.22..v0.6.0`, 10 commits; README §4). WireGuard's message formats,
constants, timers and load checks are unchanged, and so are the ports, the MTU, the routes and what a node reports. On
the node itself:

- the userspace device makes a peer's **initiations one at a time** (§2.4);
- a WireGuard handshake whose PSK was agreed through a relay **begins at the relay** (§7.2; [07 §11.8](07-relay-protocol.md));
- the kernel datapath **lets a connection go on** that the rules had cut and allow again, and cuts those of an address that
  passed to another peer (§9; [04 §13.3](04-netmap-and-policy.md)).

**Changes in v0.5.22 in this chapter** (upstream `v0.5.21..v0.5.22`, 11 commits; README §4).
WireGuard's message formats, constants, timers and load checks are unchanged, and so are the ports,
the MTU, the routes and what a node reports. What changed is on one host each time, and a node with it
works with one without:

- **timestamps of initiations that are ahead of the receiver's time** are remembered one by one from
  10 s on, up to 256 for each peer, instead of as a span from 2 minutes on (§2.5; the rule shared with the
  other dated messages is [06 §7.14](06-suite-and-keyx.md)); how a sender dates them is as it was;
- a peer of the **kernel datapath** whose handshakes stop while its key exchanges complete is configured
  again, so that the kernel forgets its last timestamp (§7.5, new);
- the **userspace filter lets no IPv4 fragment in**, the first one included (§9);
- the **kernel datapath's table**: a TCP connection toward the mesh begins with a SYN; only a connection's
  first packet is held to the limit of 4096, and the counts stay when the table is made again; what the
  kernel took up while the table was gone is forgotten; and a table another program removed is put back at
  once up to three times in 3 s (§9; [04 §13.3](04-netmap-and-policy.md));
- **an exit node** also bounds how fast one client opens connections, and says in its status where its
  kernel can't do that (`exit_serve_warning`) (§12.3, §12.4; security-relevant);
- a **node held to its exit** stays held on Linux while its daemon restarts, for a minute at most
  (§12.2, §12.5; security-relevant).

**Changes in v0.5.21 in this chapter** (upstream `v0.5.20..v0.5.21`, 8 commits; README §4).
WireGuard's message formats, constants, timers and load checks are unchanged, and so are the ports,
the routes and what a node reports. What changed is on one host each time, and a node with it works
with one without:

- **the timestamps of WireGuard initiations** (§2.5, new): on the userspace datapath they are taken
  from the mesh's time (03 §5.10), never go back and never wrap around; and a node that receives
  initiations counts timestamps far ahead of its own time apart from the others (changed in v0.5.22);
- the state of **an initiation nobody answered is forgotten**, and only the session of the
  initiation in flight is kept (§2.4);
- **an exit node** lets each client have at most 4096 connections open, or a quarter of what the
  host's conntrack table holds if that is less, and no client's UDP packet leaves from the ports of
  the node's own WireGuard and key-exchange sockets (§12.3; security-relevant).

**Changes in v0.5.20 in this chapter** (upstream `v0.5.19..v0.5.20`, 8 commits; README §4). Nothing in this chapter changed.

**Changes in v0.5.19 in this chapter** (upstream `v0.5.18..v0.5.19`; README §4). WireGuard itself is
unchanged: message formats, timers, the MTU, keepalives, routes and allowed IPs are those of
v0.5.18. What changed around it:

- a peer may send **key-exchange frames to this node's WireGuard port**, if the node says it takes
  them there (`pq-wg-port`), and a relay may deliver in a shorter form (`compact-deliver`); the
  order in which a datagram on that port is told apart is in §4.2;
- on Linux the **guard of the mesh address sits before the host's own NAT** as well, so a port the
  host publishes on the mesh address is no way past it (§9.1; security-relevant), and the tables
  are **watched by the kernel's announcements** instead of every 3 s or 250 ms (§9, §9.1, §12.3);
- the daemon learns of a lost guard from the datapath, on macOS too, and no longer asks every 5 s
  (§9.1);
- on Linux the userspace datapath and the relay move UDP datagrams several at a time (§4.3). Nothing
  on the wire tells it.

**Changes in v0.5.18 in this chapter** (upstream `v0.5.17..v0.5.18`, 65 commits). The WireGuard wire formats are unchanged. A peer whose keys changed under its node id is not configured (§1 item 26; [04 §10.2](04-netmap-and-policy.md)). The datapath never installs an all-zero PSK (§7.1). The kernel datapath's table cuts flushed connections in its forward chain and cuts again after a gap ([04 §13.3](04-netmap-and-policy.md)). Exit nodes: the chosen exit is kept by node id (§12.1); while internet traffic is routed into the tunnel a packet filter holds it there — the nftables table `subspace_out` and a mark on the daemon's sockets on Linux, rules in the pf anchor on macOS (§12.2); the exit's table drops what conntrack calls invalid and, where the role turned forwarding on, forwards nothing between the host's other interfaces (§12.3); `exit_warning` has a new text (§12.2, §12.4). On Linux the daemon makes itself undumpable at start (§11.3).

**Changes in v0.5.17 in this chapter** (upstream `v0.5.16..v0.5.17`, six commits). Session ages no longer jump with a wall clock set forward where a boot clock is read (§1 item 14, §8.1; [06 §7.1](06-suite-and-keyx.md)). The Punch2 version rule counts build versions (§4.2).

**Changes since v0.6.0-next in this chapter.** The WireGuard wire formats are unchanged. First
released in v0.5.15:

- exit nodes, on the node that uses one: the exit peer's allowed IPs are IPv4 **without** the
  mesh ranges and the other ranges an exit never forwards to, never `0.0.0.0/0`, and only on a
  datapath that can use an exit (§5.3, §12.1); the kernel datapath never makes a route of prefix
  length 0 from a peer's allowed IPs (§5.4, §12.2); a chosen exit that is unavailable now **holds
  the node's internet traffic back** instead of letting it out directly, unless it was chosen
  with `--fallback` (§12.4, §12.5); a choice that can't be put into effect is refused (§12.1); a
  Linux node whose traffic is held to an exit uses the userspace datapath (§8); names are looked
  up through the tunnel only while traffic is held (§12.6); an IPv6 exit route that can't be
  added is a warning, no longer a reason not to use the exit (§12.2); and `midway` is a reserved
  label, so `subspace exit midway` is refused (§12.1);
- exit nodes, on the exit: the filter also refuses the host's own addresses and packets with IP
  options, the `subspace_exit` table forwards for the listed clients only and has an input
  chain, the table is watched and nothing is forwarded while it is missing, and IPv4 forwarding
  is put back as it was found (§12.3);
- the userspace device takes a packet from a peer only if that peer is the longest-prefix match
  for the packet's source (§5.3), and applies a load check to handshake **responses** (§2.4);
- the userspace filter drops packets the host forwards into the tunnel from an address that is
  not the node's own, and keeps a flow only toward an address a peer holds or carries (§9).

New in v0.5.16:

- a peer reached through a relay is asked, through the relay, to probe this node's addresses (a
  *punch call*, `07-relay-protocol.md`); of the addresses that answer a probe the best one
  becomes the endpoint, addresses on a point-to-point subnet first, and the endpoint moves as
  soon as the answer arrives (§5.5, §5.7). The frame arrives on the relayed WireGuard channel
  (§4.2).

Everything else in this chapter is as in v0.6.0-next.

v0.6.0 is a release of the redesigned network ("next") and has no compatibility with nodes of
the network before it (v0.5.14 and earlier): the WireGuard layer itself is unchanged, but no such
peer can complete the PSK exchange (06 §10), so no handshake with one ever succeeds (§7.1). Where
this chapter says "since v0.5.x" or "(v0.5.x)" with a number up to 14 it names when a rule
entered the code; the rule is what `3724ec6` does.

---

## 1. Summary of interop requirements (normative)

A from-scratch client that wants to exchange traffic with a v0.6.0 client MUST:

1. Speak **unmodified standard WireGuard** (Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s, identifier
   `WireGuard v1 zx2c4 Jason@zx2c4.com`, message types 1–4, mac1/mac2/cookie) — §2.
2. Use its own WireGuard X25519 key pair whose public key is the one registered with the
   coordinator (`wg_pubkey`), and configure each NetMap peer by its `wg_pubkey` — §5.
3. Set the WireGuard **pre-shared key** of every peer to the PSK produced by the PQ exchange
   (`06-suite-and-keyx.md`). Until that exchange succeeds, the PSK MUST NOT be all-zero; an
   upstream peer uses a random placeholder, so no handshake can succeed before the exchange
   completes — §7.
4. Listen for WireGuard on UDP port `wg_port` and for the PQ exchange on UDP `pq_port`
   (upstream always uses `pq_port = wg_port + 1`), and report both in `/api/v1/node/sync`
   (`03-node-api.md`) — §4.
5. Accept inner packets from a peer only if the inner source address is within that peer's
   allowed IPs (`mesh_ip4/32`, plus `mesh_ip6/128` when present; plus, for the exit peer in use,
   IPv4 outside the mesh ranges and the ranges no exit forwards to, §12), and only if no other
   peer's allowed IPs match that address with a longer prefix — standard cryptokey routing —
   §5.3.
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
    since v0.5.8), also where the host's own NAT would rewrite the destination before the filter
    sees it (v0.5.19) — §9.1.
12. Take a datagram that arrived through a relay only for the peer the relay path stands for, and
    never accept a datagram from the network whose source is a relay-path address (v0.5.8) — §2.4.
13. Count only initiations with a valid mac1 towards "under load", and answer a cookie reply by
    re-sending the same initiation with mac2, not a new one (v0.5.8) — §2.4.
14. Judge the age of sessions, PSKs and the map's lease so that a sleep doesn't extend them
    (v0.5.8) and, where the system has a clock that counts sleep and can't be set, so that a wall
    clock set forward doesn't end them early (v0.5.17) — §11.1; 06 §7.1.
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
22. Never give a peer allowed IPs that reach into the mesh ranges beyond its own mesh address,
    the exit peer included: no `0.0.0.0/0` (v0.5.15) — §5.3, §12.1.
23. Never hand a relay-protocol frame that a relay delivered on the WireGuard channel to the
    WireGuard engine; a client whose `client_version` is placed at or after v0.5.16 (00 §9.2) is
    sent punch calls there (v0.5.16) — §4.2. Nor, on its WireGuard port, a key-exchange frame (first two bytes `SQ`)
    or a compact Deliver (first byte 0x80 to 0x8f). A client that never announced that it takes them
    has no use for either and drops it (v0.5.19) — §4.2.
24. Send into the tunnel only packets whose source is the node's own mesh address (an exit
    node's forwarded replies to its clients are the one exception) (v0.5.15, SHOULD) — §9.
25. Under load from failing handshake responses, demand a valid mac2 of a response as of an
    initiation (v0.5.15, SHOULD) — §2.4.
26. Leave out of the configured peers every peer whose WireGuard key or static KEM key is not
    the one its node id was first seen with, and admit nothing from it (v0.5.18) — 04 §10.2.
27. If it implements exit nodes: use as the exit only the node its user chose, by node id (v0.5.18)
    — §12.1; and while internet traffic is routed into the tunnel, keep it there against more
    specific routes the network hands the host (v0.5.18, SHOULD), and where it can't, tell the user
    so (SHOULD) — §12.2; and keep a node held to its exit held while its own daemon restarts, for a time
    that ends by itself (v0.5.22, SHOULD) — §12.5. If it serves as an exit itself: bound the connections
    one client may hold open, let no client's packet leave from a port of its own WireGuard or
    key-exchange socket (v0.5.21, SHOULD), and bound how fast one client opens connections (v0.5.22,
    SHOULD) — §12.3.
28. If it runs its own WireGuard engine: make the timestamp of every initiation to a peer later than
    the last one, also after its clock was set back, and take it from the mesh's time (v0.5.21,
    SHOULD); remember a peer's timestamps that are more than 10 s ahead of its own time one by one,
    apart from the latest of the others (v0.5.22, SHOULD) — §2.5; and wipe the state of an initiation
    that was not answered in time (v0.5.21, SHOULD) — §2.4.
29. If its WireGuard engine takes timestamps strictly in order, as kernel WireGuard and wireguard-go do:
    configure a peer anew whose handshakes stop while its key exchanges go on completing (v0.5.22,
    SHOULD) — §7.5.
30. Let no IPv4 fragment in through a filter that judges packets by their ports without putting them
    together first, the first fragment included (v0.5.22, SHOULD); and if its filter goes by the host's
    connection tracking, let a TCP connection toward the mesh begin with a SYN only, and forget what the
    host took up while the filter was not in place (v0.5.22, SHOULD) — §9.

Exit nodes (§12) are optional for a client. A client that doesn't implement them configures a
peer that carries `exit: true` like any other peer and ignores `self.exit` and `exit_clients`.

Everything else in this document (interface naming, MTU value, DNS hooks, route installation
mechanics, the Linux datapath choice, the daemon's lifecycle) is local behavior; it is listed so a
replacement client behaves the same on the host, but it does not affect the wire.

---

## 2. WireGuard protocol conformance (normative)

### 2.1 Protocol identity

v0.6.0 implements the WireGuard protocol as in the WireGuard whitepaper (rev. e2da747), without
extensions or modified constants. `core/wireguard` is unchanged in protocol from v0.5.12 to
`3724ec6`. v0.5.17 added only `MAC1Key`, which path selection uses to tell initiations apart
(07 §11.7), and the boot-clock reading of `Elapsed` (06 §7.1); v0.5.19 only an age test that gives
the same answer without a lock (`Passed`, `core/wireguard/noise.go:96-114`) and a look at the boot
clock just before a session's creation time is taken (`core/wireguard/handshake.go:491,548`);
v0.5.21 the rules of §2.5 for the timestamp of an initiation, whose encoding is the same, and the
wiping of more of what a handshake leaves in memory; v0.5.22 only which of a peer's timestamps a
receiver takes (§2.5). Earlier changes left the wire format as it was:
transport padding stops at the MTU (below), key material is kept on the stack and wiped, sessions
can be wiped, and helpers were added for the cookie handling of §2.4. The suite sx1 (06 §2) does
not touch WireGuard: it only makes the PSK.

| Item | Value | Source |
|---|---|---|
| Noise construction | `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` | `core/wireguard/noise.go:26` |
| Identifier | `WireGuard v1 zx2c4 Jason@zx2c4.com` | `core/wireguard/noise.go:27` |
| mac1 label / cookie label | `mac1----` / `cookie--` | `core/wireguard/noise.go:28-29` |
| Message types | 1 Initiation (148 B), 2 Response (92 B), 3 Cookie Reply (64 B), 4 Transport (≥ 32 B) | `core/wireguard/handshake.go:20-30` |
| Transport padding | plaintext padded to a multiple of 16 bytes, but never past the tunnel MTU (v0.5.8; the rule of the Linux and Go implementations) | `core/wireguard/keypair.go:127-142` |
| Replay window | 128 × 64-bit words ((128−1)·64 = 8128 packets) | `core/wireguard/keypair.go:212-215` |
| Initiation flood limit | ≥ 20 ms between accepted initiations per peer (`HandshakeInitiationRate = 1s/50`) | `core/wireguard/noise.go:51`, `core/wireguard/handshake.go:347` |
| Timestamp | TAI64N, nanoseconds rounded down to a multiple of 2^24; must strictly increase per peer (§2.5) | `core/wireguard/noise.go:208-253`, `core/wireguard/handshake.go:235-245,341-351` |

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
of 16 (the device doesn't: `client/wgdev/device.go:1866-1882`).

### 2.2 Interoperability evidence (informative)

`core/xref` (a CI-only module, `core/xref/doc.go`, unchanged since v0.5.0) runs the engine against
reference implementations:

- **wireguard-go** (`golang.zx2c4.com/wireguard`, `core/xref/go.mod`): handshake + ICMP echo in both
  directions, with and without a PSK, plus a negative control that a mismatched PSK does not
  complete a handshake (`core/xref/wireguardgo_test.go:85,97,137`); and, since v0.5.15, that
  wireguard-go keeps the cookie from a cookie reply sent in answer to its handshake
  **response** and puts a valid mac2 on its response to the next initiation, which then
  completes the handshake (`core/xref/wireguardgo_test.go:145-195`; the load check on responses
  of §2.4 relies on it). These tests pass at `3724ec6` (re-run for this document, on darwin/arm64:
  `go test -run WireguardGo .` in `core/xref` → ok).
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
  (`core/wireguard/keys.go:47-50`); the public key is the RFC 7748 X25519 base-point product.
  Key generation and persistence are client-local (see `12-local-interfaces.md` for state files).
- On the wire to the coordinator the public key is carried as JSON `[]byte` (standard base64 with
  padding) in `wg_pubkey` (`core/api/api.go:558`, Peer). A peer's key MUST be 32 bytes.
- A client MUST NOT use an all-zero private key (`core/wireguard/handshake.go:90-92`).
- The same WireGuard key pair also keys two non-WireGuard MACs: the PQ Init
  authentication (`06-suite-and-keyx.md` §3.4) and the punch-probe MAC (`07-relay-protocol.md`), both from the
  X25519 static-static secret of the two nodes' WireGuard keys (`client/daemon/wiring.go:190,219`).
  WireGuard itself is unaffected.
- *(informative, v0.5.8)* Private and pre-shared keys print as `(private key)` / `(preshared key)`
  under every `fmt` verb and in `log/slog` (`core/wireguard/keys.go:83-96`). A replacement client
  SHOULD likewise never log a PSK.

### 2.4 Handshake handling in the userspace device (v0.5.8)

These rules are what a v0.6.0 node does with handshake messages. They stay within the
WireGuard protocol; a from-scratch client that runs its own WireGuard engine MUST implement the
ones marked MUST to be as robust as upstream, and every client must tolerate a peer that behaves
this way.

**A client on an engine it does not control** (the Linux kernel module, an unmodified
wireguard-go, a platform's own WireGuard) can implement neither these rules nor the confirmation
rule of §6: the engine shows it no mac2 result, no confirmed session and no endpoint decision.
None of them is required of such a client, and none is needed for interoperation: they bound the
work a node does for senders it can't verify and decide when it believes a peer has moved, and a
peer can't tell which engine is on the other side. Upstream itself is in this position on its
kernel datapath, which runs the kernel's WireGuard as it is (§8); the rules here are those of its
userspace device only. What such a client still owes its peers is ordinary WireGuard behavior
that an upstream peer relies on: after a handshake it initiated completes it MUST send queued
data or a keepalive at once (standard engines do), because an upstream userspace peer moves the
endpoint only on that first transport packet (§6); and it MUST keep the PSK rules of §7, which
live outside the engine. Anything it can do in front of the engine (dropping repeated
initiations before they reach it, for example) is its own choice.

- **What counts as load.** An initiation is looked at only if its mac1 is valid for this node's
  public key; anything else is dropped before it is counted. More than 64 such initiations within
  one second put the device under load, and it then demands a valid mac2 (cookie reply otherwise)
  (`client/wgdev/device.go:1334-1375,1884-1901`, `core/wireguard/handshake.go:599-614`). A client
  MUST NOT count messages without a valid mac1.
- **Initiations with a valid mac2 are budgeted under load, in two pools (v0.5.11; reworked in
  v0.5.13 and v0.5.14).** A valid mac2 proves the source address, not an honest sender. While
  under load, an initiation that passed the mac2 check is worked on only if its source has a
  token (`client/wgdev/device.go:259-280,1109-1279,1376-1380`):
  - *(v0.6.0; the device's own initiations)* Two reasons to handshake may meet, a packet that wants a session and a new
    PSK. The device makes one initiation at a time for each peer and notes it as the one in flight before it makes
    another (`client/wgdev/device.go:981-1008`). Before, two made at once could leave the wrong one noted, and the response to
    neither was taken. An implementation that keeps the state of one initiation per peer MUST do the same.
  - *Sources a peer is expected at* are charged to that peer. A relay-path address (§4.2) is
    charged to the peer it stands for (relay addresses that stand for no current peer share one
    budget). A direct source counts as expected when its **address and port** (IPv4-mapped
    addresses unmapped) equal the peer's current endpoint, one of the peer's map candidates (its
    `endpoints` after the filtering of §5.5, given to the device as `PeerConfig.Candidates`,
    `client/daemon/apply.go:485-488`), or one of the last **4** direct addresses its **confirmed**
    handshakes came from (§6; `client/wgdev/device.go:353-367,1511-1518,1626-1635`). Each peer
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
    (`client/wgdev/device.go:383-407`).

  **Interop note (symmetric NAT):** a peer behind a symmetric NAT that reaches this node from a
  port its map entry doesn't name is limited as a stranger until a handshake from that port is
  confirmed (its first transport packet arrives); from then on the port is among its last 4
  handshake sources and keeps counting as the peer's even after its endpoint moves on. On the
  initiating side the source of a valid response is learned at once (`client/wgdev/device.go:1515-1518`).
  Outside an initiation flood none of this is visible: an honest peer sends an initiation every
  few seconds at most and never meets these limits. A client SHOULD bound DH work per source in a
  similar way, and SHOULD keep its peers' known addresses apart from strangers' so that a flood
  from many addresses can't lock peers out of handshakes.
- **Responses are load-checked too (v0.5.15).** A handshake response costs its receiver two DH
  operations before it can be told from one that is not the peer's. The device works on a
  response only if its receiver index names the peer's initiation in flight and its mac1 is
  valid for this node's public key; anything else is dropped uncounted, as it would be refused
  further on. A response that passes those two checks and then **fails** the handshake is
  counted; more than 64 such failures within one second put *responses* under load (the same
  threshold and window as for initiations, counted apart from them, so neither kind changes how
  the other is treated). Responses that complete a handshake are never counted, however many: a
  node with many peers gets as many at once when it starts. While responses are under load, a
  response needs a valid mac2 — one without draws a cookie reply bound to its source address
  (through a relay, within the pacing below) and is dropped — and one with a valid mac2 takes a
  token from the same per-source budgets as an initiation (the two pools above)
  (`client/wgdev/device.go:1444-1494,1903-1923`). **Interop note:** this is within WireGuard: a
  cookie reply answers a response as it answers an initiation, and the responder that gets one
  keeps the cookie for its next handshake message to this node. Nothing is sent again at once;
  the handshake completes when this node retries its initiation (5 s, below) and the peer's
  next response carries mac2. A peer that never fills in mac2 on a response can't complete a
  handshake with an upstream userspace node while that node's responses are under load;
  standard engines do fill it in. Outside a flood of forged responses none of this is visible. A client that runs its own engine SHOULD bound the DH work for responses in the same
  way.
- **Repeated initiations are dropped (v0.5.11).** An initiation identical to one already worked on
  from the same source address and port (same mac1, which covers the whole message before it) is
  dropped without the DH work, loaded or not; the device remembers the last 4096. The initiation
  re-sent with a mac2 after a cookie reply is not affected, because one that drew a cookie reply
  was never worked on and so is not remembered (`client/wgdev/device.go:1281-1303,1381-1383`).
  Such a repeat could only fail (stale timestamp) or be refused as a replay; a client MAY do the
  same.
- **Handshake messages don't hold up transport data (v0.5.11).** Initiations and responses of
  the right sizes go to a queue of 1024 served by a goroutine of their own; a message that finds
  the queue full is dropped, as a lost datagram would be. Cookie replies and transport data stay
  on the socket reader (`client/wgdev/device.go:1052-1096`). Before, a flood of initiations delayed
  every peer's packets. Not observable on the wire except as handshake messages dropped under
  overload, which WireGuard's retries cover.
- **Answering a cookie reply.** On a valid cookie reply to the initiation in flight, the device
  sends **that same initiation again at once with mac2 filled in**, once per initiation; a second
  cookie reply waits for the retry timer (`client/wgdev/device.go:1544-1564`,
  `core/wireguard/handshake.go:727-743`). It does not create a new initiation: the response to
  either copy completes the handshake, so a forged cookie reply (anyone who saw the initiation and
  knows the responder's public key can make one) costs one datagram and cannot stop the handshake.
  A client MUST NOT abandon the handshake state of an initiation because a cookie reply arrived.
  **Interop note:** the responder sees the re-sent initiation as a replay of the first (same
  timestamp) if it already consumed the first; that is expected and harmless.
- **Retries.** An initiation is retried `RekeyTimeout` (5 s) plus a random time after the last
  one. The random part is below 334 ms for the first retry and doubles with each further retry of
  the same handshake, up to three doublings (below 2.672 s)
  (`client/wgdev/device.go:236-237,949-1008`). This separates two nodes whose initiations crossed
  (each drops its own handshake for the other's).
- **A new PSK's handshake keeps its distance.** `SetPSK(rekey=true)` starts a handshake at once
  unless an initiation went to the peer less than 50 ms ago (a responder refuses two within
  20 ms); then it starts when the 50 ms have passed, unless a session was made meanwhile
  (`client/wgdev/device.go:241,629-657`).
- **Relay paths name one peer.** A datagram whose source is a relay-path address (a peer's virtual
  address, or a punched address that relayed datagrams are being labelled with for the moment,
  §4.2) is accepted — as an initiation, a response or transport data — only for the peer that
  address stands for; the endpoint is moved only then
  (`client/wgdev/device.go:1318-1324,1345-1351,1386-1395,1450,1582`, `client/daemon/wiring.go:63-83`).
  A relay names the sender of what it delivers, and must not be able to move one peer's endpoint
  to another peer's relay path. Datagrams that arrive **on the socket** with a virtual source
  address are dropped (`client/relaynet/magicsock.go:299-301`). A client that represents relay
  paths as endpoints MUST apply the same rule.
- **Answers through a relay are paced.** Handshake responses and cookie replies that go back
  through a relay are limited per peer to a burst of 3, then one a second
  (`client/wgdev/device.go:253-254,1328-1332,1355-1375,1403-1405`); an initiation from a relay path that
  stands for no current peer is dropped unanswered. Direct answers are not limited beyond
  WireGuard's own rules.
- **Sessions made across a drop are discarded.** A handshake that was in progress when the peer's
  sessions were dropped (§7.3) installs nothing: its session, agreed under the PSK that ended, is
  wiped (`client/wgdev/device.go:605-614,1414-1419,1502-1510`).
- **Only the initiation in flight makes a session (v0.5.21).** There is one initiation in flight per
  peer, the last one made. If a new one is made while the response to the one before is being worked
  on (the handshake for a new PSK is started by another part of the client), the session of the old
  one is wiped, its index retired, and the new initiation stays as it is, waiting for its own
  response (`client/wgdev/device.go:1496-1510`; test `TestSessionOfAReplacedInitiationIsNotKept`). A
  client whose engine makes initiations and takes responses at the same time SHOULD do likewise: a
  session whose index it has given up takes no packets, and the peer would send on it until the next
  handshake.
- **An unanswered initiation is forgotten (v0.5.21).** What a response is checked against (the
  ephemeral key, the chaining key, the hash and the session index) is kept until the next initiation
  takes its place. The last one of a handshake that is not tried again has as long to be answered as
  the others: `RekeyTimeout` plus its random part, above, so under 7.7 s. Then its index is retired
  and the state overwritten, as at once when the peer is removed or the device closed; a response
  that comes after that is dropped like one that was never asked for
  (`client/wgdev/device.go:506-513,564-574,594-603,1744-1748,1814-1816`,
  `core/wireguard/handshake.go:555-576`; test `TestUnansweredInitiationIsForgotten`). A client that
  runs its own engine SHOULD do the same. A peer answers an initiation at once or not at all, so no
  handshake is lost by it.

### 2.5 Initiation timestamps (userspace device; new in v0.5.21, changed in v0.5.22)

An initiation carries a TAI64N timestamp, sealed for the responder, and a responder takes it only if
the timestamp is later than any it took from that peer before (WireGuard whitepaper §5.1). The field
is as it was: 12 bytes, big-endian, `2^62 + 10 + Unix seconds` and the nanoseconds rounded down to a
multiple of 2^24 (about 17 ms). New is where the time comes from, and what each end does about a
clock that was wrong. A peer sees nothing of it but the values in that field, and nothing tells it
which rules the other end has: **every combination interoperates**, a client that dates its
initiations by its system's clock included, as standard WireGuard does. Source:
`core/wireguard/handshake.go:78-81,235-245,341-436`, `core/wireguard/noise.go:208-253`,
`core/ahead/ahead.go:3-88`; tests in `core/wireguard/timestamp_test.go`,
`core/wireguard/ahead_test.go` and `TestOptionsDate` (`client/wgdev/date_test.go`).

**The clock.** Initiations are dated by, and a peer's held against, the mesh's time as the node
knows it (03 §5.10; `client/daemon/wiring.go:89`, `client/wgdev/device.go:102-104,449`). Ages (of
sessions, of the handshake, the 20 ms between two initiations) are counted as before (§8.1), not by
it.

**Sending** (SHOULD, for a client that makes its own initiations). Per peer, in memory:

```
ts = tai64n(own time)
if ts <= sent:   ts = sent + 2^24 ns        # where that makes 10^9 ns or more: the next second, 0 ns
if none is left after sent: send nothing    # the last second TAI64 has is 2^63 - 1
sent = ts                                   # 0 at the start
```

So the timestamps to a peer only grow, however far ahead the clock had been and however long ago:
there is no going back as with the times of punches (07 §10.1), because a responder that keeps to
the whitepaper alone takes timestamps strictly in order and has no rule for a clock that was wrong.
A time TAI64N has no label for is written as the first or the last one there is; it never wraps
around to the other end. Upstream keeps `sent` for as long as the peer is configured and the daemon
runs, and writes it nowhere. After a restart, a responder without the rule below (kernel WireGuard,
wireguard-go, an upstream node up to v0.5.20, or one of v0.5.21 where the timestamp was at most 2
minutes ahead) that has taken a later timestamp refuses this node's initiations until this node's time
has passed that one, or until it has forgotten the timestamp: an
upstream node on the kernel datapath does so after a little over 3 minutes from v0.5.22 on (§7.5). The
initiations it sends itself are not affected.

**Receiving** (for a client with its own engine: that a timestamp not later than the latest is
refused is a MUST, and WireGuard's own rule; the rest is a SHOULD). The rule is the one of
[06 §7.14](06-suite-and-keyx.md) with the particulars of this message. When the whole message has been
authenticated, with `now` = the node's own time (above):

```
latest = 0;  stand_in = false;  ahead = {}              # per peer, at the start; ahead: at most 256, 06 §7.14

take(ts):
    limit = tai64n(now + 2 min)
    if latest > tai64n(now + 2 min 10 s):                     # own time had been ahead, and was put right
        if not stand_in:  add latest to ahead
        latest = limit;  stand_in = true
    remove from ahead all that are <= tai64n(now);  p = the latest of them       # their time has come
    if there was one and p > latest:  latest = p;  stand_in = false

    if ts <= latest or ts is in ahead:                            refuse
    if ts > limit and ts <= the latest in ahead:                  refuse
    if the last initiation taken from this peer was less than 20 ms ago:  refuse       # as before (§2.1)

    if ts <= tai64n(now + 10 s):  latest = ts;  stand_in = false;  accept

    add ts to ahead                                           # well ahead: latest doesn't move to it
    old = tai64n(now)
    if latest != 0:                                           # not the first from this peer
        if ts > limit:  accept
        old = tai64n(now - 10 s)
    if old > latest:  latest = old;  stand_in = true
    accept
```

`stand_in` says that `latest` is a time this node put there and not one the peer sent. What the rules
come to:

- **No closeness is asked for.** A peer's first initiation is taken whatever its timestamp says, and
  one later than all before it always is. A wrong clock at either end does not stop a first
  handshake.
- **A peer whose clock had been ahead**, by 10 seconds or by years, is heard again as soon as it is
  right, also if it has started again since and no longer knows what it sent. Without the rule it would
  be refused until the time it once named has come. What it sent while its clock was ahead is not taken
  again, nor, after an initiation up to 2 minutes ahead, what is dated more than 10 s back.
- **If this node's time had been ahead** (or both nodes', which one wrong clock at the master is
  enough for), a peer that has started again since is heard 2 minutes after its first try. The 10 s
  are there so that a correction by a second or so changes nothing.
- **No timestamp is taken twice**, with one exception, in the case of the last item: an initiation
  from while the time was ahead can be taken once more when the time it carries comes, if the peer
  has sent nothing later by then. It draws a response, and no session comes of it, since only the
  peer can confirm one (§6); and it keeps out what the peer sends itself for 10 s at the most.

**An engine the client does not control** has neither rule, unless its author built them in. Kernel
WireGuard dates initiations by the system's clock and takes timestamps strictly in order; that holds
for upstream's kernel datapath too. A client on such an engine SHOULD configure a peer anew that it no
longer hears for that reason; §7.5 says how it can tell. It is one of the reasons why a node still needs
time synchronization (03 §5.10).

---

## 3. Interface (local behavior)

| Platform | Datapath | Interface name | Source |
|---|---|---|---|
| Linux, kernel WireGuard | kernel `wireguard` link | `subspace0` | `client/datapath/linux.go:16-18` |
| Linux, userspace (behind NAT, `-userspace`, or kernel unavailable) | TUN (`/dev/net/tun`, `IFF_TUN` and `IFF_NO_PI`) | `subspace0` | `client/datapath/kernel.go:71-87`, `client/tun/tun_linux.go:14-43` |
| macOS | utun control socket | `utunN` (next free unit, chosen by the kernel) | `client/datapath/darwin.go:22-33`, `client/tun/tun_darwin.go` |
| other OS | — | unsupported: `datapath: unsupported platform` | `client/datapath/other.go:10` |

- On Linux kernel mode, if `subspace0` already exists (`EEXIST`, a leftover from an unclean exit)
  it is deleted and recreated (`client/datapath/kernel.go:588-597`). The link is configured with the
  private key, listen port and *replace peers* in one netlink configure call
  (`client/datapath/kernel.go:598-603`). If a later step of kernel setup fails (the link won't
  come up, the nftables table is refused), the link and table are removed and the userspace
  datapath is opened on the same netlink client (`client/datapath/kernel.go:71-87,613-621`).
- **MTU is 1280** on every platform (`wireguard.DefaultMTU`, `core/wireguard/noise.go:43-48`; set
  at `client/datapath/kernel.go:446-451`, `client/datapath/darwin.go:139-141`), then the link is
  set up. 1280 makes a full packet one datagram through a relay and over an IPv6 or small-MTU
  underlay:
  1280 + 32 (transport message) + 77 (relay Data frame) + 48 (IPv6, UDP) = 1437. A replacement
  client SHOULD use 1280. **Interop note:** the MTU is not negotiated and not carried in any
  message; a node decrypts larger inner packets and writes them to its TUN as they are. Relayed
  WireGuard datagrams are capped
  at 1500 bytes of payload (`relayproto.MaxPayload`, `core/relayproto/relayproto.go:100-102`;
  `07-relay-protocol.md` §3.7); a client with an MTU above 1468 SHOULD NOT be used, because
  full-size packets sent through a relay are silently dropped as malformed.
- macOS utun frames carry a 4-byte big-endian address family (`AF_INET`/`AF_INET6`) prefix that the
  device strips/adds (`client/tun/tun_darwin.go:117-150`). This is local only. The utun's
  descriptor is close-on-exec since v0.5.8 (`client/tun/tun_darwin.go:59-72`).
- `Close` removes the interface (kernel: link first, then the nftables table; userspace on Linux:
  the guard table of §9.1, after its watch has stopped; macOS: the utun disappears with the
  socket, taking its routes, and the pf anchor of §9.1 is emptied and the daemon's reference on
  pf being enabled given back) (`client/datapath/kernel.go:453-477,1296-1313`,
  `client/datapath/darwin.go:143-167`). Conntrack entries are not flushed on close. On Linux the
  unreachable routes beneath the mesh ranges stay (§5.4). An exit node's role ends with the
  datapath (v0.5.15; it used to be left): its `subspace_exit` table is deleted and IPv4
  forwarding is put back as it was found (§12.3; `client/datapath/exit.go:158-182`).

---

## 4. Ports

### 4.1 Values (normative where reported)

| Item | Value | Source |
|---|---|---|
| Default WireGuard port | **41820/udp** (`datapath.DefaultPort`) | `client/datapath/datapath.go:442` |
| Override | `subspace daemon -port N` (0 = default) | `client/cmd/subspace/main.go:142`, `client/daemon/daemon.go:200-202` |
| PQ exchange port | **WireGuard port + 1** (default 41821/udp) | `client/daemon/wiring.go:214` |
| Bind address | `[::]` (dual-stack, IPv4-mapped sources are unmapped) for both the userspace WireGuard socket and the PQ socket; while internet traffic goes into the tunnel for an exit node (in use or held back) both are also pinned to the physical interface (§12.2) | `client/datapath/userspace.go:130-138`, `client/daemon/wiring.go:214`, `client/pq/pq.go:405-409,1523` |

- The port is **fixed**, not random: there is no fallback to another port if the chosen one is busy;
  bringing the tunnel up fails instead (kernel: the netlink configure fails and the daemon falls back
  to userspace, which then fails to bind; userspace: `ListenUDP` error). A tunnel start that failed
  is tried again after a wait that doubles (§11.2).
- In `/api/v1/node/sync` the client reports `wg_port = dp.Port()` and `pq_port = dp.Port() + 1`, its
  candidate `endpoints` (up to 8 local addresses with the WireGuard port, default-route address
  first), `datapath` (`"kernel"` or `"userspace"`), `client_version` (a `git describe` string:
  `v0.5.22` for the release; the master passes only a build's version on to peers, 04 §5), its session
  token `instance` (§7.4), its `caps` (`kem-hash`, `pq-resp-tag`, `pq-sealed-frames`, and on the userspace datapath only `pq-wg-port`, §4.2;
  `03-node-api.md`, `06-suite-and-keyx.md`; the control client adds `report-hash` and `map-delta`,
  03 §5.1.2 and §5.8) and —
  on the userspace datapath only — the relay-observed `mapped` addresses and `nat` classification
  (`client/daemon/sync.go:225-253`, `client/daemon/daemon.go:961-978`). Field definitions are in
  `03-node-api.md`.
- **Interop note:** `pq_port` is computed as `uint16(port+1)`; with `-port 65535` it wraps to 0,
  which makes the PQ socket bind a random port while reporting `pq_port: 0`. Peers then have no
  direct PQ address (relay only; `06-suite-and-keyx.md` §6.3, §7.2). Do not use port 65535.
- A peer's PQ addresses are, in this order: each of the peer's usable endpoint candidates (§5.5)
  with the port replaced by `peer.pq_port` (none if `pq_port == 0`), then the peer's relay path
  (its virtual address, port 2). The relay path is always last
  (`client/daemon/apply.go:149-159,442-445`; `06-suite-and-keyx.md` §6.3). Beside this list, on the
  userspace datapath, there is one way more (v0.5.19): WireGuard's own direct path to the peer,
  between the two WireGuard ports, for as long as WireGuard has one. An exchange is started on it
  only with a peer whose `caps` list `pq-wg-port` (`client/daemon/apply.go:439-448`; 06 §7.12).
- A host firewall MUST allow inbound UDP on both ports (and the coordinator-reported mapped port when
  behind NAT; `07-relay-protocol.md`). The client does not open them itself (the nftables table only
  concerns traffic of the mesh interface and the mesh address, §9).

### 4.2 Socket sharing (informative, but determines what arrives on the WireGuard port)

- **Userspace datapath:** the WireGuard UDP socket is wrapped by `relaynet.Sock`
  (`client/daemon/wiring.go:189-195`, `client/relaynet/magicsock.go:36-42`). The same port also
  carries relay control frames, echo (STUN-like) requests, punch/punch-ack probes, compact Delivers
  and key-exchange frames; the table below says how they are told apart, before WireGuard sees
  anything. Relayed WireGuard datagrams are delivered to the device as
  if they came from a per-peer *virtual address* in `fd73:7562:7370::/48`, port 1 (port 2 is the
  peer's PQ relay path, port 3, new in v0.5.19, stands for WireGuard's direct path as a way for the
  key exchange; these ports exist only inside the daemon)
  (`client/relaynet/paths.go:79-93,290-302`) — or, for **15 s** after the path
  selector switched the peer to a punched direct address, from that address (`punchHold`,
  `client/relaynet/paths.go:27,1298-1321`), so that WireGuard roaming does not move the peer back to
  the relay before the switch sticks. While an address is used so, datagrams from it are taken for
  that peer only (§2.4; `client/relaynet/paths.go:1361-1400`).
  Writes to a virtual address go to the relay; when the path selector is trying a direct path, a
  copy of the same datagram also goes to that direct address (v0.5.8)
  (`client/relaynet/magicsock.go:857-894`).
  Deliveries from keys that are not current peers are dropped (`client/daemon/wiring.go:288-297`).
  Wire formats are in `07-relay-protocol.md`.
  **What a datagram that arrives on the WireGuard port is** is decided by the first of these tests
  that holds, in this order (`Sock.received`, `client/relaynet/magicsock.go:292-317`; tests 3 and 4
  are new in v0.5.19):

  | # | Test | What is done with it |
  |---|---|---|
  | 1 | its **source** is a virtual address (any address in `fd73:7562:7370::/48`) | dropped: only what a relay delivered may have one (§2.4) |
  | 2 | it is a relay-protocol frame (`relayproto.IsFrame`: `SR` and the version byte; 07 §3) | Punch, Punch2 and PunchAck are handled by the socket, everything else by the relay client (`client/relaynet/magicsock.go:389-457`) |
  | 3 | its first byte is **0x80 to 0x8f** (`relayproto.IsCompact`) | a *compact Deliver* (07 §3.16): handed to the relay client, which takes it only from the address of one of its relays (`client/relaynet/relaynet.go:1090-1096`); never to WireGuard |
  | 4 | it is longer than 3 bytes and its first two are **`SQ`** (0x53 0x51) | a frame of the key exchange (06 §6.1, §6.4). If its source, IPv4-mapped addresses unmapped, is the address and port of the direct path WireGuard has with exactly one current peer, it goes to the key exchange as one that came by that peer's WireGuard path (06 §7.12); from any other source it is dropped (`client/relaynet/magicsock.go:319-350`, `client/relaynet/paths.go:327-398`) |
  | 5 | anything else | queued for the WireGuard device |

  No two tests can hold for one datagram but the first: WireGuard's messages begin with a type from
  1 to 4 followed by three zero bytes. "The direct path WireGuard has with a peer" is the address
  that last answered this node's WireGuard messages, or that a confirmed punch moved the peer to,
  while the device still sends there (the whole rule: 07 §11.7); an address
  that is only being tried is none, and one that two peers share stands for neither. In test 4 the
  source says by which way the frame came and keeps strangers' frames from costing anything; it
  proves nothing about the sender, whose frames the key exchange checks as it does all others.
  The queue of test 5 holds 2048 datagrams and at most 4 MiB, each counted as at least 2048 bytes
  (v0.5.18: 256 datagrams); when it is full a datagram is dropped, as a busy socket would, and the
  reader never waits for room (`client/relaynet/magicsock.go:89-111,370-387`).

  **Frames on the relayed WireGuard channel (v0.5.16).** What a relay delivers on the WireGuard
  channel is no longer always a WireGuard message: a payload that `relayproto.IsFrame`
  recognizes is a relay-protocol frame sent node to node through the relay. The one such frame of
  this release is the *punch call* (type `0x33`, "probe me at these addresses"; `07-relay-protocol.md`);
  the socket handles it itself, and a frame of a type it doesn't know is dropped. Neither is ever
  given to the WireGuard device (`client/relaynet/magicsock.go:589-606`,
  `client/daemon/wiring.go:344-367`). What the datapath does about a call is in §5.7. Key-exchange
  frames don't come this way: through a relay they have a channel of their own (07 §3.7).
- **Kernel datapath:** the kernel owns the WireGuard socket. A relayed peer's kernel endpoint is a
  per-peer loopback socket `127.0.0.1:<ephemeral>` owned by the daemon (`relaynet.Forwarder`,
  `client/relaynet/forwarder.go:17-71,151-202`); deliveries from non-peers open no socket
  (`client/relaynet/forwarder.go:205-216`). There is no endpoint discovery and no punch answering on
  the WireGuard port in kernel mode — which is why Linux nodes behind NAT default to the userspace
  datapath (§8). A punch call that a relay delivers (v0.5.16, above) is dropped before the
  forwarder on this datapath and none is sent: the probes it asks for would have to come from
  the port the kernel owns (`client/daemon/wiring.go:352-354`). For the same reason a node on this
  datapath doesn't list `pq-wg-port`, and never sends the key exchange from its WireGuard port
  (`client/daemon/sync.go:246-251`, `client/daemon/wiring.go:451-460`): a key-exchange frame that
  arrived there would reach the kernel's WireGuard, which drops it.
  **Attribution (v0.5.11).** The kernel takes a session's packets from whichever socket they come
  from and moves the peer's endpoint there, so the forwarder checks the relay's word before the
  kernel sees a relayed datagram, which it otherwise drops
  (`client/relaynet/forwarder.go:84-148,214-216`, `client/daemon/wiring.go:330`):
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

**What a from-scratch client has to expect on its WireGuard port** depends on what it announced:

| It gets there | from | when |
|---|---|---|
| WireGuard messages (types 1–4) | peers | always |
| Punch, Punch2 probes | peers looking for a direct path | always. A client that reads this socket itself MUST answer Punch2 as 07 §10.1 says, whose pacing may leave one unanswered; a Punch from a peer known to speak Punch2 is not |
| relay-protocol frames | relays | if it speaks to relays from this port |
| compact Delivers (first byte 0x80 to 0x8f) | relays | only if it agreed on `compact-deliver` with that relay from this port (07 §3.16) |
| key-exchange frames (`SQ`) | peers | only if its sync report's `caps` list `pq-wg-port` (06 §7.12, 00 §9.4) |

A client that announces neither of the last two is sent neither by a peer or relay whose knowledge of
it is up to date. After a rollback, or once it has itself sent a key-exchange frame from this port,
`SQ` frames can arrive for a while whatever it announces (06 §7.12): it drops them, and never passes
them to WireGuard. One that announces `pq-wg-port` MUST tell these frames apart before its WireGuard engine, as in the table
above, and MUST NOT announce it on a datapath whose WireGuard port isn't its own to read and
write. Whatever a client doesn't know on this port it MUST drop without closing or resetting
anything.

Through a relay, on the WireGuard channel, it MUST also be prepared for relay-protocol frames
(v0.5.16) and MUST NOT pass them to its WireGuard engine. An upstream node sends a punch call
only to a peer whose `client_version` in the map is placed at or after v0.5.16 (`peerSince`, by version
and not by `caps`; `client/daemon/apply.go:101-103,416-418`; 00 §9.2), so a client that reports an older
version, or one that is placed nowhere, is never sent one; a client that reports v0.5.16 or later gets one with
every round of probes while it is reached through a relay, and, if it reads and writes WireGuard's UDP socket itself, MUST
act on it as 07 §10.2 specifies; if it could but doesn't, it MUST report a version that is placed
nowhere (00 §9.2). A client whose WireGuard owns its port (the kernel datapath, below) can't act on
calls: it reports its release all the same, as upstream does, and drops them. A peer
the map gives no version for (a bare entry, §5.1) is never called by this node, but may call it.

**Interop note (punch forms):** punch probes and acks are authenticated (MAC keyed from the two
WireGuard keys) and a node answers only authenticated probes from current peers
(`client/relaynet/magicsock.go:389-457`). A node sends the tagged probe form (Punch2) to peers
known to speak it and the older untagged form to all others, and doesn't answer the untagged form
from a peer known to speak Punch2. "Known" is the peer's `caps` (`punch2`) when any peer in the map
carries caps, and otherwise a `client_version` that `release.Since` places at or after v0.5.8
(`client/daemon/apply.go:101-130,416-418`, `client/relaynet/magicsock.go:394-407,609-840`;
`07-relay-protocol.md` §10.1, `04-netmap-and-policy.md` for `caps`). The live master runs with
`-withhold-from-old-clients`, so every peer in every map carries both caps and only Punch2 is used.
A release's `client_version` (`v0.5.17`) counts on its own as well, and from v0.5.17 so does a
build after a release (a `git describe` string such as `v0.5.16-3-g1a2b3c4`, which counts as
`v0.5.16`); a v0.5.16 client counted only plain releases. A
peer that sent a valid punch call is probed in the Punch2 form whatever the map says of it
(`client/relaynet/magicsock.go:778-783`).

### 4.3 Several datagrams at a time (Linux; local behavior, new in v0.5.19)

On Linux (amd64 and arm64) the socket of the userspace datapath, and the relay's, read and write UDP
datagrams in batches (`core/udpio`; `client/relaynet/magicsock.go:166,245-258,919-962`,
`relay/engine/engine.go:1147,1212`). The PQ socket, the kernel datapath's loopback sockets and every
other system read and write one datagram per call, as before. **Nothing changes on the wire**: a peer
or a relay sees the same datagrams, of the same lengths, in the same order per address, and neither
side ever waits for a datagram to go with another. A client MAY do the same or leave it; nothing here
is required for interoperation.

- **Reading:** one `recvmmsg` takes up to 16 messages, and with the socket option `UDP_GRO` (104,
  Linux 5.0) the kernel may have joined up to 64 datagrams of one sender and one length in each; they
  are taken apart again before anything looks at them (`core/udpio/mmsg_linux.go:18-48,98-135`). A
  client that sets `UDP_GRO` MUST do so everywhere it reads that socket: a plain read may then return
  several datagrams joined.
- **Writing:** up to 64 datagrams go in one `sendmmsg`; a run of datagrams of one length to one address
  (the last may be shorter) goes as one packet of at most 64 datagrams and 65,000 bytes that the
  kernel cuts up (`UDP_SEGMENT`, 103, Linux 4.18). Where the kernel refuses such a run (the path's MTU
  is smaller than the datagrams, or its device can't sum checksums) the same datagrams are sent again
  one by one, and that address gets single datagrams for 1 minute (at most 256 addresses are
  remembered) (`core/udpio/mmsg_linux.go:18-48,436-454`).
- **What makes a batch:** the device reads one packet from the TUN, takes up to 31 more that are
  already waiting there without waiting for any, encrypts them and sends them together
  (`client/wgdev/batch.go:35-87`, `client/wgdev/device.go:812-843`, `client/tun/tun_linux.go:75-86`). A
  packet the outbound filter refuses (§9) counts towards the 32
  (`client/datapath/userspace.go:85-100`). Only transport messages are batched; handshake messages,
  probes, relay control frames and key-exchange frames go one by one.
- **Receive buffer:** the socket's is raised to 1 MiB if it has less, by `SO_RCVBUFFORCE`, or where that
  isn't permitted as far as `net.core.rmem_max` allows; it is never made smaller
  (`core/udpio/mmsg_linux.go:29-33,137-157`).
- **Where the system refuses** `recvmmsg` or `sendmmsg` (an old kernel, a container's system call
  filter), each of which is tried once when the socket is opened, it is one datagram per call in that direction;
  the other direction goes on in batches. The receive buffer stays as it is only where `recvmmsg` is
  refused (`core/udpio/mmsg_linux.go:68-76,98-102`, `core/udpio/udpio.go:36-47,78-85`).
- **`SUBSPACE_UDP_BATCH`** in the environment of the daemon, or of the relay, turns all of this off. The
  one value that does is **`false`**, in exactly these five lowercase letters; unset, empty and every
  other value (`0`, `no`, `off`, `False`, `true`) leave it on (`core/udpio/udpio.go:15-25`). It is read
  when a socket is opened, from the process's own environment, so changing it takes a restart. It is
  for a host whose network driver mishandles `UDP_SEGMENT` or `UDP_GRO` (small packets pass, large
  transfers stall, whatever the peer); how to set it: 12 §12.1.2, §12.4.2.

---

## 5. Peers

### 5.1 Peer set

The peer set is rebuilt from every verified NetMap the client accepts (`client/daemon/apply.go:241-612`;
maps older than the current one are ignored, `04-netmap-and-policy.md` §10):

- If the map's lease is over or `quarantined` is true, **no peers** are configured (all WireGuard
  peers removed; PQ peers and relay tickets cleared). The node's address, the mesh ranges' routes
  and the DNS setup stay (§5.4; `client/daemon/apply.go:252-254,359,493-497`,
  `client/daemon/daemon.go:853-859`).
  The lease is over when **either** clock says so: the wall clock reached `lease_expires`, or as
  much time as the lease had left when the map arrived has passed (v0.5.8; a wall clock set back
  no longer keeps a lapsed lease alive) (`client/daemon/apply.go:223-225`). The maintenance loop
  sets a timer for that moment instead of checking every 30 s, and a wake from sleep checks at once
  (`client/daemon/maintain.go:78-79,136-139`, `client/daemon/netwatch.go:173`).
- Otherwise one WireGuard peer per entry of `peers[]` that has at least one mesh address inside the
  map's `mesh_ranges` (§5.2), keyed by `wg_pubkey`.
- Peers no longer in the map are removed, along with their cached PSKs and their sessions, whose
  keys are overwritten (`client/daemon/apply.go:461-465`, `client/datapath/kernel.go:828-839`,
  `client/wgdev/device.go:564-575`). Their routes stay (§5.4).
- Existing peers are updated in place: live WireGuard sessions survive a map update
  (`client/datapath/kernel.go:773-783`, `client/wgdev/device.go:527-551`).
- **A step that fails is retried (v0.5.8).** Setting the address, routing the ranges, configuring
  the peers, the filter or the DNS hook each report failure; the map is applied again after 2 s,
  doubling up to 5 minutes (30 s while failed closed), and the failure is shown in status
  (`client/daemon/apply.go:21-29,616-645`). One peer the kernel refuses no longer keeps the others
  (in particular removals) from applying: on failure the kernel datapath applies each peer change
  singly, and it removes the peers it configured even when the device can't be read
  (`client/datapath/kernel.go:784-926`). A client MUST NOT leave a removed peer configured because
  an unrelated peer update failed.

Peers with `may_open: false` are still configured (so replies flow); direction is enforced by the
destination's filter, not by omitting the peer (`docs/spec.md` §4; `04-netmap-and-policy.md`).
The coordinator may send such a peer with its keys and mesh addresses only — no endpoints, no
`pq_port`, no tranche, no version (`04 §5.2`; the live master always does, as it runs with
`-withhold-from-old-clients`). The client then gives it the relay path as its endpoint until the
peer's own handshake shows where it is, lets any relay carry it, and speaks the untagged forms to
it unless the map gives the peer `caps` (the master gives a bare entry both caps, so the tagged
forms are used with it) (`client/daemon/apply.go:409-448`). An exit node a node may use
(`exit: true`, §12) comes in full (name, endpoints, `pq_port`, `instance`) even when
`may_open` is false (`master/coord/netmap.go:201-215`).

**Peers that share a mesh address are left out (v0.5.11).** A mesh address belongs to one node. If
a map gives the same mesh address (IPv4 or IPv6) to two peers, or to a peer and this node, every
peer holding it is left out of the peer set — not configured on the datapath, no PQ exchange, no
relay path — and the map's other peers are applied as usual. The client logs it once per set and
shows it in status as a map error (`client/daemon/apply.go:318-338,379-382,541-559`). The datapaths
would otherwise disagree on where packets to the address go (the kernel picks the last peer, the
userspace device the first), and packets from it could not be told apart. A coordinator never
sends such a map; a client SHOULD refuse such peers the same way.

### 5.2 Mesh addressing

- The node assigns **only `self.mesh_ip4`** to its interface, as a host address:
  Linux `mesh_ip4/32` (rtnetlink `RTM_NEWADDR`, create|replace) (`client/datapath/kernel.go:147-154`);
  macOS `ifconfig utunN inet A A netmask 255.255.255.255 up` (point-to-point, local = destination)
  (`client/datapath/darwin.go:94-101`). It is (re)assigned when the map's `mesh_ip4` differs from the
  last one assigned (`client/daemon/apply.go:270-280`). The previous address is not removed from
  the interface, but the inbound filter admits traffic only to the new address and cuts
  connections to the old one (`client/datapath/kernel.go:720-735`,
  `client/datapath/userspace.go:165-173`; §9).
- **Addresses are held to the mesh's ranges (v0.5.8).** The client keeps of the map's `mesh_ranges`
  (`core/api/api.go:354-359`) at most the first 8 that are canonical (no host bits), no wider than
  a /8, and wholly inside `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` or `fc00::/7`
  (`client/daemon/daemon.go:861-880`; e.g. `192.168.0.0/13` fails). Then:
  - `self.mesh_ip4` outside those ranges is **not assigned**;
  - a peer's `mesh_ip4` / `mesh_ip6` outside them is left out of its allowed IPs, and a peer with
    no address left is **not a peer** (no WireGuard peer, no PQ exchange, no path selection);
  - each such address is named in the status error and logged once per set
    (`client/daemon/apply.go:260-280,366-378,540-549`).

  A client MUST apply the same checks: every address in a map becomes a route into the tunnel, and
  one outside the mesh would take traffic that was never the mesh's. A coordinator MUST send
  `mesh_ranges` that pass them and cover every address it assigns.
  **Interop note:** a map with no usable `mesh_ranges` — from a deployment whose `mesh_cidr` is
  not private or is wider than a /8 — leaves the client with **no address and no peers**. Keep
  `mesh_cidr` within private space.
- The mesh ranges themselves are routed to the tunnel (§5.4), not only per-peer host routes.
- **Interop note (IPv6):** the coordinator never assigns `mesh_ip6` (`04-netmap-and-policy.md`
  §1). The client shows `self.mesh_ip6` in `subspace status` (`mesh_ip6`) if a map carries one
  (`client/daemon/daemon.go:1743-1745`) but never assigns it to the interface (the only
  datapath use of `MeshIP6` is the peer AllowedIPs, `client/daemon/apply.go:367-375`), even though
  it installs `/128` routes to peers' `mesh_ip6`. Traffic a node sends to a peer's `mesh_ip6`
  therefore leaves with a non-mesh IPv6 source address and is dropped by the receiver's cryptokey
  routing check; and a node's inbound filter admits nothing new to any address but its
  `mesh_ip4`, so IPv6 sent *to* it is dropped as well. In practice **mesh IPv6 does not work in
  either direction**; mesh traffic is IPv4, and so is exit-node traffic (§12). A from-scratch
  client MUST NOT rely on IPv6 to or from an upstream node.

### 5.3 Allowed IPs (normative)

For each peer: `[mesh_ip4/32]` plus `[mesh_ip6/128]` if `mesh_ip6` is present, each only if it lies
in the mesh's ranges (§5.2) (`client/daemon/apply.go:366-375`). Nothing wider (no subnet routes),
with one exception: the one exit peer the user chose, and only when the datapath can use an exit
(§12.1; the userspace datapath), also gets **the exit's share of IPv4** — every IPv4 address
outside the mesh's ranges and outside the ranges an exit never forwards to (the list is in
§12.1). **No peer ever gets `0.0.0.0/0`** (changed in v0.5.15: the exit peer used to), and no
peer's allowed IPs reach into the mesh's ranges beyond its own address: every mesh address stays
with the peer that holds it, and one that no peer holds leads nowhere, exit or no exit
(`client/daemon/apply.go:426-460`, `client/filter/filter.go:386-418`,
`client/datapath/datapath.go:43-49`). A client MUST NOT give any peer `0.0.0.0/0` or any prefix
that overlaps the mesh's ranges other than that peer's own host addresses, and MUST NOT give the
exit's share to a peer on a datapath that can't use an exit (upstream: the kernel datapath,
which ignores it). Kernel peers are configured with *replace allowed IPs*
(`client/datapath/kernel.go:807-808`).

Receive side (userspace device): a decrypted packet is taken from a peer only if packets **to**
its inner source would be sent to that same peer, by the longest matching prefix over every
peer's allowed IPs (changed in v0.5.15: the source used to be looked for in the sending peer's
own allowed IPs only, which is not enough once one peer holds more than single addresses:
another peer's address would lie inside them)
(`client/wgdev/device.go:1668-1677`); the kernel does the same. Send side: outgoing packets are
routed to the peer whose allowed IPs contain the destination, single addresses by exact match
and anything else by the longest prefix (`client/wgdev/device.go:845-868`). Both directions ask one
table, which is made anew with every peer set (`client/wgdev/routes.go:12-114`; since v0.5.19 without
a lock and without walking the prefixes, with the same answers). A client MUST apply
the receive check as a longest-prefix match over all peers.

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
address (`client/wgdev/icmp.go:15-125`, `client/wgdev/device.go:255-257,845-855`). The kernel
datapath refuses such packets itself (`ENOKEY`). This never reaches the wire. (Since v0.5.15 this
holds while an exit node is in use too: the exit peer's allowed IPs leave the mesh ranges out,
so a packet for a mesh address no peer has is answered here and no longer goes to the exit.)

### 5.4 Routes (local behavior; the "never in clear" rule is normative)

Routes through the mesh interface (`client/datapath/datapath.go:264-386`):

- one per allowed-IP prefix of every peer, **except a prefix of length 0**
  (`client/datapath/kernel.go:822-826,890`, `client/datapath/userspace.go:186-211`): both
  datapaths leave a `/0` out, though no peer has one any more (§5.3). The exit peer's share of
  IPv4 is not among a peer's allowed IPs as the datapaths see them (it is a separate list,
  `Peer.ExitIPs`) and never becomes routes of its own: the userspace datapath routes what goes
  to the exit as below, and the kernel datapath ignores the list. A client MUST NOT add a
  default route (`0.0.0.0/0` or `::/0`) through the mesh interface;
- one per mesh range (`SetMeshRanges`; `client/daemon/apply.go:281-286`,
  `client/datapath/kernel.go:928-935`, `client/datapath/userspace.go:213-224`);
- while an exit node is chosen and its traffic goes into the tunnel — in use, or held back
  (§12.5) — (userspace datapath only), `0.0.0.0/1`, `128.0.0.0/1`, `::/1` and `8000::/1` (§12.2;
  `client/datapath/userspace.go:280-286,358-413`).

**Mesh routes are only ever added (v0.5.7).** Nothing removes a peer or mesh-range route before
the interface goes: not a peer leaving the map, not the lease running out, not quarantine. Traffic
for a mesh address the node has no peer for is dropped in the tunnel (kernel: `ENOKEY`; userspace:
the ICMP error of §5.3) instead of following the system's other routes. A client MUST keep the
mesh's ranges routed to its tunnel interface for as long as the interface exists, whatever the
state of its map, and MUST drop there what it has no peer for. (The exit routes are the only
routes the client removes while the interface stays: when the exit is turned off, or becomes
unusable after it was chosen with `--fallback`, §12.2, §12.5.)

**Unreachable routes beneath the mesh ranges (Linux, v0.5.14).** The interface, and its routes,
go with the daemon: a daemon that exits, crashes or restarts leaves the mesh ranges to the
system's other routes (usually the default route, out in clear) until the next one has routed them
again. So on Linux, on both datapaths, each mesh range also gets a route of type **unreachable**
(`RTN_UNREACHABLE` = 7) with metric (`RTA_PRIORITY`) **2147483647** (2^31 − 1), in the main table,
protocol static, scope universe, through no interface; added with create|replace right after the
range's interface route (`client/datapath/datapath.go:328-361`, `client/datapath/kernel.go:435-444,582-584`,
`client/netlink/link.go:387-435`). It is never used while the interface's own route (metric 0) is
there, and it outlives the interface: packets to the range are then refused ("network
unreachable") instead of leaking. One that can't be added is logged once and tried again with the
next list; it is not a route error. Who removes them:

- a stop, restart or crash of the daemon, and the systemd unit's `service-stopped` (§11.3), leave
  them;
- `subspace down` and `subspace logout` remove the ones this process added
  (`client/daemon/daemon.go:1468,1480-1491,1499`, `client/datapath/datapath.go:291-326`);
- `subspace uninstall`, with the daemon gone, removes those to the ranges of the network map the
  node kept (verified against the pinned coordinator key; none if there is no such map), in the
  main table at that metric, and no other unreachable route (`client/cmd/subspace/install.go:251-263`,
  `client/daemon/daemon.go:882-901`, `client/datapath/leftovers.go:27-105`);
- otherwise a reboot, or `ip route del unreachable <range> metric 2147483647`.

macOS has no equivalent: there a mesh address follows the other routes while the daemon is down.
A replacement Linux client SHOULD do the same; this is local behavior and not visible on the wire.

A route that couldn't be added is remembered, retried with the next list and with the apply retry
of §5.1, and shown in status (`route_errors`; `client/datapath/datapath.go:196-224,388-407`,
`client/daemon/daemon.go:1572,1678-1683`; `12 §12.2.5`).

- Linux (both datapaths): main table (254), `RTPROT_STATIC`, scope **link** for IPv4 and universe
  for IPv6, unicast, output interface = mesh interface, no metric (`client/netlink/link.go:352-384`).
  Added with create|replace.
- macOS: `/sbin/route -q -n add -inet|-inet6 <prefix> -interface utunN`, removal (exit routes
  only) `/sbin/route -q -n delete … -interface utunN` (`client/datapath/darwin.go:123-137`).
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
(`client/daemon/daemon.go:915-947`; the path selector drops relay path addresses from candidates
too, `client/relaynet/paths.go:528-538`). A client MUST NOT use a candidate in the relay path
prefix as a peer's endpoint. (The master also drops such addresses from what nodes report,
`03-node-api.md`.) The resulting list is also what the userspace device takes as the peer's
expected handshake sources (§2.4). Path selection (`07-relay-protocol.md`) then orders them from
where this node is: the node tells the path selector
its local subnets and the addresses others see it at (`self.public_addr` and, on the userspace
datapath, the relay-observed mappings) (`client/daemon/apply.go:295-309,482-484`), and the selector
(`client/relaynet/paths.go:546-601`):

1. drops loopback, link-local, unspecified and multicast candidates;
2. puts first the peer's private (RFC 1918, ULA or 100.64.0.0/10) candidates that are on one of
   this node's subnets, if the peer is behind the same NAT (one of its candidates is an address
   others see this node at) or this node knows no public address of its own; then private
   candidates on other subnets if behind the same NAT. Among the candidates this step puts
   first, one on a **point-to-point subnet** of this node (an IPv4 /30 or /31, an IPv6 /126 or
   /127: a cable between two machines) comes before one on a shared subnet, and that before the
   rest, whatever order the peer listed them in (v0.5.16; `relaynet.PointToPoint`,
   `client/relaynet/paths.go:555-559,595-609`): a peer lists the address of its default route
   first, which is the LAN's, and the cable laid between the two was never used;
3. then the public candidates in the map's order — IPv6 only if this node has a global IPv6
   address (or the candidate is on one of its subnets);
4. last, private candidates on one of this node's subnets when the peer is *not* behind the same
   NAT (more likely another network with the same numbers); private candidates that are neither
   on a local subnet nor behind the same NAT are left out.

The walk list is the first 4 of that order (if that leaves out a whole address family, the last
place goes to the best of that family); up to 8 are punched towards
(`client/relaynet/paths.go:25-26,505-514,618-636`). The configured endpoint is
`paths.Initial(peer)`: the current path endpoint if one was chosen, else the first of the walk
list, else the peer's relay endpoint (virtual address / loopback forwarder)
(`client/relaynet/paths.go:638-654`, `client/daemon/apply.go:485-488`). Path selection may change
it later via `SetEndpoint`; the path loop no longer runs every second but when there is something
to see (`07 §10.1 and §11.7`; `client/daemon/paths.go:17-57`), and since v0.5.16 at once when a
punch probe is answered (§5.7).

`peer.endpoints` may include the peer's relay-observed NAT mapping (`04-netmap-and-policy.md`
§6.3); the client treats it like any other candidate.

**Endpoint preservation:** when a map update re-applies a peer that already exists, its endpoint is
overwritten only if the peer has no handshake yet, its last handshake is older than **3 minutes**, or
it has no endpoint (`client/datapath/kernel.go:813-820`, `client/wgdev/device.go:546-550`). This
keeps endpoints learned by roaming. The kernel datapath never sets an endpoint with a zone or an
unspecified address, and leaves an existing peer's endpoint alone while the device can't be read.

### 5.6 Persistent keepalive

Per peer (`client/daemon/apply.go:50-93,310-317,422-435`):

- **25 s** toward a peer if the node is "behind NAT" **and** the map lets that peer open
  connections to this node: an `inbound` rule names the peer (`peer`) or has one of the peer's
  mesh addresses among its `sources`;
- **25 s** toward the chosen exit peer (§12.1) if the node is behind NAT, whatever the rules say:
  replies from the internet arrive unprompted through it. Only on a datapath that can use an
  exit: on the kernel datapath being the chosen exit changes nothing for the peer
  (a v0.6.0-next client set the keepalive there too);
- **0 (off)** otherwise.

"Behind NAT" is: none of the node's local candidate addresses (the first 8, default-route address
first) is both non-private and global unicast (`client/daemon/daemon.go:950-978`). It is worked out
at every apply, and again after a network change (§11.1). A peer this node only ever opens
connections to is reached when there is something to send.

Kernel peers always get the value set explicitly (`client/datapath/kernel.go:806-808`). Note that a
host with any global IPv6 address counts as "not behind NAT", so it sends no persistent keepalives
even if its IPv4 is NATed — and, on Linux, also keeps the kernel datapath (§8). Because the same
"behind NAT" test selects the userspace datapath on Linux, kernel-datapath peers normally have
keepalive off; only a Linux node behind NAT started with `-kernel` sends keepalives from the kernel.

Nothing about keepalives or any other timer changed in v0.5.19: the values here, in §2.1 and in §8.1
are those of v0.5.18.

### 5.7 The endpoint after a punch; punch calls (v0.5.16; userspace datapath)

While a peer is reached through a relay, the path selector sends rounds of punch probes to the
peer's candidates (at first every 30 s, then less often; `07-relay-protocol.md`) and moves the
peer's WireGuard endpoint to a direct address that answers. WireGuard keeps its session, and the
peer roams when it sees this node's packets from there (§6). v0.5.16 changes which address that
is and how a peer behind a NAT is found; the frames are specified in `07-relay-protocol.md`, and
this section says only what happens to the endpoint. None of it exists on the kernel datapath
(§4.2).

- **Punch calls.** With each round, a peer whose `client_version` is placed at or after v0.5.16 is also
  sent a punch call through the relay, once the relay has delivered something from that peer
  within the last 150 s; a round that came before that (the first one does, the session is only
  being opened then) leaves the call owed, and it goes as soon as the peer is heard. Such a peer
  has its rounds even when the map lists no address to probe
  (`client/relaynet/paths.go:1476-1545`, `client/daemon/paths.go:269-283`). The call lists where
  the peer may reach this node, best first, at most 8 addresses
  (`callAddrs`, `client/daemon/wiring.go:311-325,381-420`): the addresses of this node's
  interfaces with the WireGuard port, those on a point-to-point subnet before the others and the
  default route's address first within each group, cut to leave room for up to 2 of the mappings
  relays observed, which come last.
- **Answering a call.** A node that takes a valid call from a current peer (`07` for the
  checks; per caller a burst of 3, then one in 10 s) sends punch probes, in the Punch2 form, to
  the addresses the call lists — after the filtering of §5.5, so never to an address inside the
  mesh's ranges, and to none before a map has said what those ranges are — and, unless the call
  was itself an answer, sends a call of its own back, so that the caller's probes may get in
  where this node's just went out (`client/relaynet/magicsock.go:746-789`,
  `client/daemon/wiring.go:370-380`). A call makes a node send probes to a peer it may only
  answer; that is why the same addresses are refused as from a map.
- **A probe from a new address is answered with a probe.** When a valid probe of a relayed
  peer's arrives from an address, this node also probes that address in turn, if nothing as good
  is confirmed yet: for a peer behind a NAT it is an address no map lists (the NAT made it for
  this one path) (`client/relaynet/paths.go:1546-1574`, `client/relaynet/magicsock.go:505-509`).
- **The best address that answers wins.** Every probe is remembered with a rank, the lower the
  better: first by this node's own view of the address — on a point-to-point subnet of its own,
  on another subnet of its own, anywhere else — then by its place in the list it was probed
  from (the map's candidates as §5.5 ordered them, a call's addresses in the caller's order, or
  the one address a probe came from) (`client/relaynet/paths.go:1576-1606`). A round's probes
  are answered within a moment of each other in no meaningful order, and before v0.5.16 the last
  answer won. Now a relayed peer moves to the first address confirmed, and moves again only to
  an address of a better rank that answers afterwards
  (`client/relaynet/paths.go:1405-1434`). For 5 s after a peer's call an answer also counts
  while this node's own view still has the peer on a direct path (the call came through a
  relay, so that is where the peer is sending); the endpoint is moved only if the datapath is
  in fact on the relay at the next look (`client/relaynet/paths.go:1608-1634`).
- **The move is immediate and it sticks.** A confirmed address wakes the path loop, which sets
  the endpoint then and not at its next look, which may be half a minute away
  (`client/daemon/wiring.go:325`, `client/relaynet/paths.go:456-464`). The address is also
  recorded as the one that last answered, so an idle peer rests there: before, a punch confirmed
  while nothing was being said was undone at the next look, and a peer with little to say stayed
  on its relay through every round (`client/relaynet/paths.go:746-752,937-954`). For 15 s
  relayed datagrams of that peer are labelled with the new address (§4.2).

**Interop note:** none of this needs the peer's help. A client that doesn't act on punch calls (and
so reports no version at or after v0.5.16, 00 §9.2), or runs
a datapath that can't probe, is reached as before v0.5.16: by this node's own probes of its map
candidates, or through the relay. A client that answers calls MUST apply the address filtering
of §5.5 to a call's list, as upstream does, and SHOULD pace calls per caller. Two upstream nodes
joined by a direct cable (a /30 or /31 between them) now prefer it over the LAN both are on.

---

## 6. Roaming (normative)

A client MUST send the response to a valid handshake initiation to the initiation's (unmapped)
source address, and MUST update a peer's endpoint to the (unmapped) source address of:

- a valid handshake response (`client/wgdev/device.go:1515`),
- an authenticated transport packet (`client/wgdev/device.go:1638`),

except that a source which is a relay-path address counts only for the peer it stands for (§2.4).

**A valid initiation doesn't move the endpoint by itself (v0.5.14, userspace device).** Standard
WireGuard (the kernel module, wireguard-go) also takes an initiation's source as the peer's
endpoint at once. The userspace device answers there but takes the peer to be there — its
endpoint, and a source it is expected at under load (§2.4) — only once the session is confirmed
by the peer's first transport packet on it, coming from that same direct address
(`client/wgdev/device.go:1424-1435,1626-1638`). An initiation can be replayed by anyone who saw it,
and a restarted device has forgotten the timestamps that would refuse the replay; a replayed one
used to move the endpoint to the replayer. Both behaviors interoperate: the initiator sends
queued data or a keepalive right after the response (§8.1), which moves the endpoint. A client
SHOULD wait for the confirmation in the same way.

This is standard WireGuard roaming, and the client relies on it to move peers between direct paths,
relayed (virtual / loopback) endpoints and punched paths without touching sessions
(`client/relaynet/magicsock.go:36-41`, `client/relaynet/forwarder.go:17-22`). The kernel module does
the same natively.

---

## 7. Pre-shared keys (normative)

### 7.1 Placeholder before the PQ exchange

- When a peer first appears, the daemon assigns it a **random 32-byte PSK** (crypto/rand) and keeps
  it until the PQ exchange installs a real one (`client/daemon/daemon.go:750-760`). The PSK is
  **never all-zero**. Consequence: **no WireGuard handshake with a peer can complete until the PQ
  exchange has succeeded on both sides** (the initiator cannot decrypt the response, Noise psk2).
  Traffic to that peer is queued (≤ 64 packets per peer, oldest dropped) while handshakes are retried
  every 5 s plus jitter (§2.4), and the queue is dropped after `RekeyAttemptTime` = 90 s
  (`client/wgdev/device.go:878-897,1740-1743`).
- PSKs are held in memory only; a daemon restart starts every peer again from a random placeholder
  and a new PQ exchange (§7.4 says who starts it).
- (v0.5.18; `client/datapath/datapath.go:25-35`, `client/datapath/kernel.go:803,944`,
  `client/datapath/userspace.go:198,231`) Both datapaths replace an all-zero PSK they are handed
  with a random one before it reaches WireGuard, when peers are set and when a PSK is set.
  WireGuard takes a zero PSK as none, and the tunnel would then stand without its post-quantum
  half; the daemon never passes one, and a caller that did gets a peer that can't handshake
  rather than a classical tunnel.
- A client MUST NOT configure a zero PSK for a peer: an upstream peer never has one, so the
  handshake would simply fail. For the same reason a peer of the network before the redesign
  (v0.5.14 and earlier), which can't complete the keyx exchange (06 §10), never completes a
  WireGuard handshake with an upstream node.

### 7.2 Installation

The PQ manager calls `installPSK(peer, psk, rekey)` (`client/daemon/daemon.go:679-733`), which
records the PSK (so later map updates re-apply the same value) and calls the datapath:

| Datapath | Action | Effect | Source |
|---|---|---|---|
| userspace | set the peer's handshake PSK; if `rekey`, start a handshake now, or 50 ms after the last initiation if one just went out (§2.4), if an endpoint is known | new PSK used immediately by the PQ initiator | `client/wgdev/device.go:616-657` |
| kernel | netlink `WG_CMD_SET_DEVICE`, peer with `UPDATE_ONLY` + `PRESHARED_KEY`; `rekey` is ignored | used from the next natural handshake (≤ ~120 s while traffic flows) | `client/datapath/kernel.go:941-952`, `client/netlink/wireguard.go:322-327` |

**(v0.6.0)** On the userspace datapath, when a relay carried the exchange that made the PSK and there is no session with
the peer, its endpoint is set to the relay path first, so that the handshake goes where the peer is known to be
(`client/daemon/daemon.go:694-703`; [07 §11.8](07-relay-protocol.md)).

The established WireGuard session is not torn down when a PSK is **replaced by a successor**; it
keeps running on its existing keys until the next handshake. `rekey=true` is passed on the PQ
**initiator** side (on the Ack, `client/pq/pq.go:2035`; the responder installs on the Conf with
`rekey=false`, `client/pq/pq.go:1855`), and for a peer that started over (§7.4); see
`06-suite-and-keyx.md` §7.

PSKs rotate every **30 s** (`pq.Rotate` = `keyx.Rotate`, `client/pq/pq.go:12-20,46`; 06 §7.1).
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
(`client/wgdev/device.go:220-225,1767-1785`).

### 7.3 Fail-closed

If no PQ exchange succeeds for **150 s** (`pq.MaxPSKAge` = `keyx.MaxAge`, `client/pq/pq.go:53`;
06 §7.1), or the peer's static KEM key (`mlkem_static_pubkey`, an sx1 KEM key, 06 §2.4) changes
in the map, the PQ manager installs a fresh **random** PSK (`06-suite-and-keyx.md` §7.4). New
handshakes then fail.

**The sessions go with the PSK (v0.5.8).** Right after installing that random PSK the client ends
every WireGuard session with the peer (`client/pq/pq.go:571-581,2061-2076`,
`client/daemon/wiring.go:461-470`):

- userspace: the peer's current, previous and unconfirmed sessions are retired and their keys
  overwritten; queued packets wait for the next handshake (`client/wgdev/device.go:580-592,659-675`);
- kernel: WireGuard's netlink interface has no such call, so the peer is removed and configured
  again as it was (allowed IPs, keepalive, the PSK it has now, the endpoint the kernel was sending
  to); its counters start over (`client/datapath/kernel.go:954-990`). If that fails the map is
  applied again at once. (The kernel forgets the peer's last timestamp with it, §7.5.)

A client MUST end a peer's sessions when it replaces the peer's PSK with a random one, and MUST
NOT keep a session completed by a handshake that was in flight at that moment (§2.4).

### 7.4 A peer that started over (v0.5.8)

A daemon holds its PSKs and sessions in memory, so a peer whose daemon restarted has neither, and
toward peers it may only answer it has no address to start the PQ exchange with. Therefore:

- Every session (tunnel start) of a client draws a random 8-byte token, sent as 16 hex characters
  in `instance` of each sync report (`client/daemon/daemon.go:619-626`, `client/daemon/sync.go:239-242`).
  The coordinator passes it, as `peers[].instance`, to the nodes that may open connections to that
  peer, and to the nodes that may use it as their exit node (`core/api/api.go:571`; `04 §5.4`;
  `master/coord/netmap.go:211-213`).
- A client remembers each peer's `instance` and `client_version` from the last map. When a later
  map carries a **different** `instance`, or a different `client_version`, for a peer it already
  knew, the peer started over (an update is a restart; a client that sends no token is recognised
  by its version changing). A value seen for the first time, or absent, says nothing
  (`client/daemon/apply.go:385-408`).
- For such a peer the client asks the PQ manager to replace the PSK now rather than at the next
  rotation (`pq.Manager.Renew`; `client/daemon/apply.go:528-539`, `06 §7.9`).
  When that PSK is installed, this side starts the WireGuard handshake whichever side made the
  PSK: `SetPSK` with `rekey=true`; on the kernel datapath, which can't be told to handshake, the
  peer's sessions are dropped (as in §7.3) (`client/daemon/daemon.go:679-722`).
- It then sends **one UDP datagram of one zero byte to the peer's `mesh_ip4`, port 9 (discard)**
  through the tunnel, so that there is a packet to handshake for
  (`client/daemon/daemon.go:723-748`). A receiving client needs no listener there: its inbound
  filter drops the datagram unless its policy admits the port; the handshake and the authenticated
  packet are what matter (the restarted peer learns where this node is).

A client SHOULD implement both halves: send `instance`, and re-key at once on a peer's change.
**Interop note:** a client that sends no `instance` keeps working, but after it restarts, a peer
that may only be answered by it learns nothing of the restart and keeps its old PSK; traffic flows
again only after the next PSK rotation between the two (within about 30 s, or 38 s when the side
without the lower key starts it; 06 §7). The master sends bare entries whether or not a node sends
a token (it runs with `-withhold-from-old-clients`, `04 §5.2`).

### 7.5 A kernel WireGuard peer whose handshakes stop (new in v0.5.22)

Kernel WireGuard takes an initiation only if its timestamp is later than every one it took from that
peer, and forgets the last one only with the peer (§2.5). A peer whose clock had been ahead, and is right
again, is therefore refused until the time it once named has come. The kernel tells nobody, but it can be
seen: the peer's handshakes stop, while its key exchanges, which are dated by the same clock and which the
client judges itself (06 §7.5, §7.14), go on completing. So on the kernel datapath the daemon looks, with
every round of its path loop, at what the kernel says of each peer, and **configures a peer again** when
all of these hold (`client/daemon/silent.go:13-67`, `client/daemon/paths.go:266-268`):

- the time of the peer's last handshake has been the same for at least **190 s** (`RejectAfterTime` +
  2 · `RekeyTimeout`), counted from when this daemon first saw that time. No session is left by then, and
  an initiation that was taken would have been answered;
- nothing was received from the peer since the look before;
- something was received from it since it was configured (so a peer goes through this once, and not again
  before its next handshake);
- a key exchange with the peer completed after that moment, less than **150 s** ago (`keyx.MaxAge`).

"Again" is what ends a peer's sessions in §7.3: the peer is removed and configured as it was, with its
allowed IPs, its keepalive, its present PSK and the endpoint the kernel was sending to
(`DropSessions`, `client/datapath/kernel.go:954-990`). With it goes the timestamp, and the peer's next
initiation is taken. At most four peers are done in one look. Status and the endpoints the node reports
don't show it: the counters and the last handshake from before are added to the new ones
(`client/daemon/silent.go:69-108`, `client/daemon/daemon.go:1716,1916`). If it fails, the map is applied
again. Tests: `TestSilentPeers`, `TestSilentPeerIsConfiguredAgain` (`client/daemon/silent_test.go`).

A pair of nodes with nothing to say to each other looks the same, and goes through it once after its last
handshake. It loses nothing, since its last session has ended by then.

A client on an engine that takes timestamps strictly in order SHOULD do the same, with 190 s or more: below
that it could end a session that is in use. One with the rule of §2.5 has no need of it. **For a peer** of
such a node: after a start with an earlier clock than before, it is heard again after a little over 3
minutes, if it goes on trying and its key exchanges complete; nothing it sends makes that sooner.

---

## 8. Datapath selection (per OS)

The choice is made once per tunnel start (`newSession`), from the host's addresses at that moment
(`client/daemon/wiring.go:169-201`, `client/daemon/daemon.go:1954-1983`):

| OS / flags | Rule | Source |
|---|---|---|
| any, `subspace daemon -userspace` | userspace | `client/cmd/subspace/main.go:143` |
| Linux, `subspace daemon -kernel` | **kernel** if the probe finds both the `wireguard` generic-netlink family **and** nf_tables (`Support.OK() = WireGuard && NFTables`); if kernel setup then fails, log a warning and use **userspace** on `/dev/net/tun` | `client/cmd/subspace/main.go:144`, `client/datapath/linux.go:15-33`, `client/datapath/kernel.go:71-87`, `client/netlink/client.go:168-197` |
| Linux, no flag, an exit node chosen **and held** (`exit_node` set and `exit_hold` true in the state, §12.5) (v0.5.15) | **userspace** (logged with the reason: kernel WireGuard can neither send traffic through an exit nor hold it back) | `client/daemon/daemon.go:1960-1964,1977-1978` |
| Linux, no flag, **behind NAT** (§5.6: no non-private global-unicast address among the first 8 local addresses) | **userspace** (logged with the reason) | `client/daemon/daemon.go:1979-1980` |
| Linux, no flag, not behind NAT | as with `-kernel` | `client/datapath/linux.go:26` |
| macOS | always userspace on utun (`-kernel` has no effect) | `client/datapath/darwin.go:20-33` |
| others | unsupported | `client/datapath/other.go` |

`-userspace` and `-kernel` together are refused (`client/cmd/subspace/main.go:162-164`). The probe
needs `CAP_NET_ADMIN` (otherwise both probes fail with EPERM → userspace).

Rationale (informative): kernel WireGuard owns its UDP port, so the daemon can neither send nor
answer punch probes from it, and a kernel node that fell back to a relay stayed relayed. `-kernel`
is meant for hosts behind a 1:1 NAT that everyone reaches directly (cloud elastic IPs), which the
address test classifies as "behind NAT".

**On other platforms.** Everything this contract says of "the userspace datapath" (reporting `mapped`
and `nat`, probing and answering probes on the WireGuard port, punch calls, relays spoken to from
that port, `pq-wg-port`) holds for a client that **reads and writes WireGuard's UDP socket itself**,
whatever engine does WireGuard's cryptography; such a client reports `"userspace"`. One whose
WireGuard owns its port (a kernel driver that can't be handed datagrams) follows what is said of the
kernel datapath and reports `"kernel"`. Neither the coordinator nor a peer
acts on the string itself.

The `datapath` string in `/api/v1/node/sync` is the actual kind (`client/daemon/sync.go:233`); the
coordinator stores anything other than `"kernel"`/`"userspace"` as empty
(`master/coord/nodeapi.go:564-571`). In **enrollment** (`EnrollStart.datapath`) the value is a
guess: `"kernel"` on Linux unless the rule above selects userspace (`-userspace`, or behind NAT
without `-kernel`), otherwise `"userspace"` (`client/daemon/daemon.go:1321-1324`).

**Exit nodes need the userspace datapath** on both sides (§12). A Linux node that is to **be**
an exit runs `subspace daemon -userspace` (a host with a public address would otherwise get the
kernel datapath); the kernel datapath reports the role as an error (`exit_serve_error`) and
forwards nothing. A Linux node that is to **use** one gets the userspace datapath by itself at
the next tunnel start once a held choice is saved (the row above), but the choice has to be
made first, and `subspace exit NAME` is refused while the tunnel runs on kernel WireGuard
(§12.1): on a host with a public address the first choice needs `-userspace`, or has to be made
while the tunnel is down. `-kernel` wins over a saved choice; the exit is then not in use and
`exit_error` says why. None of this changes the wire protocol between peers.

### 8.1 Userspace device timers (informative)

The userspace device (`client/wgdev`) has **no periodic tick**: one timer is set for the earliest
moment anything is due for any peer, and nothing wakes while nothing is
(`client/wgdev/device.go:1686-1841`). What is done when due:

- Retries an initiation `RekeyTimeout` (5 s) plus jitter (§2.4) after the last one while a handshake
  is in progress; gives up after `RekeyAttemptTime` (90 s) and drops queued packets, and (v0.5.21)
  forgets the last initiation when its time to be answered is over (§2.4).
- The initiator of a session rekeys when the session is ≥ 120 s old, with or without traffic
  (subject to the wait for a PSK rotation, §7.2), or after 2^60 messages. Only the initiator of a
  session rekeys on time.
- Sends a keepalive (empty transport message) 10 s after receiving **data** that nothing was sent
  since, and every `Keepalive` interval when persistent keepalive is on. A received keepalive is
  not data and is not answered (`client/wgdev/device.go:1640-1647,1757-1761`). What was sent *before* a
  packet of data arrived doesn't answer it: where several messages leave together (§4.3) the time
  that counts is the one just before the first of them left, so data that came in meanwhile is still
  owed its keepalive (`client/wgdev/device.go:926-940`, `client/wgdev/batch.go:75-87`).
- After consuming a handshake response, sends queued packets or, if none, a keepalive so the
  responder can confirm the session (and take this node to be at that address, §6)
  (`client/wgdev/device.go:1519-1530`).
- A session past `RejectAfterTime` (180 s) is over in both directions and its keys are overwritten
  at once. Age is `wireguard.Elapsed`: the monotonic difference, or where the wall clock's is larger, the wall
  clock's only as far as the sleep a boot clock saw explains it (v0.5.17; 06 §7.1) (`core/wireguard/noise.go:54-76,96-114`), so a session doesn't outlive a sleep, and
  (where a boot clock is read) a wall clock stepped forward doesn't end every session at once; if the session in use
  ends that way while the monotonic clock makes it younger than 170 s, the device starts the
  handshake that replaces it instead of waiting for a packet to send
  (`client/wgdev/device.go:243-247,705-730,1597-1609`).
- Sends cookie replies (mac2 demanded) under load as in §2.4.
- A failed write counts as "sent" for the keepalive timers, as in the kernel and wireguard-go
  (`client/wgdev/device.go:333-337,926-940`).
- A read of the socket or the TUN that fails is retried after 10 ms, doubling to 1 s; after 8
  failures in a row the daemon is told and replaces the whole session (§11.2;
  `client/wgdev/device.go:285-292,782-808`).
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
a connection only with an echo request (the userspace filter, `client/filter/filter.go:681-695,769-777`;
the kernel table since v0.5.13/v0.5.14, below). An exit node passes its clients' internet traffic
in addition (§12.3).

- **Kernel datapath (Linux):** an nftables `inet` table named **`subspace`** (no other table is
  touched), with base chains `input` (hook input), `output` (hook output) and `forward` (hook
  forward), priority **0**, policy accept, and, new in v0.5.19, `guard` (hook **prerouting**,
  priority **−450**, policy accept) (`client/netlink/nftables.go:171-180,288-421,1020-1399`,
  `client/datapath/kernel.go:32-33,1231-1282`). `IF` is `subspace0`, `L` the mesh address, `E` the
  table's lease end:
  - sets: `peers4` (`ipv4_addr . ipv4_addr`, each current peer address paired with itself, so a
    lookup is an equality test) and `peers6` likewise; `newsrc4` / `newsrc6` (one address each,
    size 65536, `flags dynamic`) for the per-source limit; `lease` (an interval set of type
    time, one interval from the epoch to `E`); `hostbridges` (type `ifname`, the host's own bridges,
    §9.1; always there, often empty);
  - `guard`: per local address, `ip daddr L iifname != IF iifname != "lo" iifname != @hostbridges
    counter drop` (§9.1);
  - `input`: `iifname IF jump mesh`; then, per local address,
    `iifname != IF iifname != "lo" ip daddr L counter drop` (§9.1);
  - `output`: `oifname IF meta time != @lease counter drop`;
    `oifname IF ct mark & 0x40000000 != 0 counter drop`; and, new in v0.5.22,
    `oifname IF ct state new tcp flags & (fin | syn | rst | ack) != syn counter drop`;
  - `forward`: `iifname IF meta time != @lease counter drop`, the same for `oifname IF`;
    `iifname IF ct mark & 0x40000000 != 0 counter drop`, the same for `oifname IF` (both before the
    rule that accepts, or a connection that was cut would go on, `client/netlink/nftables.go:1287-1299`);
    the TCP rule of `output` once more (v0.5.22, `client/netlink/nftables.go:1300,1337-1348`);
    `iifname IF ct state established accept`; `iifname IF ct state related ip saddr . ct original
    ip saddr @peers4 accept` and the same with `ct original ip daddr` (ip6 likewise);
    `iifname IF counter drop` — nothing new is forwarded from the mesh;
  - chain `mesh`: `meta time != @lease counter drop`; `ct mark & 0x40000000 != 0 counter drop`;
    `ct state established accept`; per local address, `ct state related ip daddr L ip saddr . ct
    original ip saddr @peers4 accept` and the same with `ct original ip daddr`; `ct state related
    counter drop`; `ct state invalid drop`; `ct state new ct status ! confirmed add @newsrc4 { ip saddr
    ct count over 4096 } counter drop` (ip6 likewise; `ct status ! confirmed` since v0.5.22);
    `ip daddr L jump allow`; `counter drop`;
  - chain `allow`: one accept rule per allowed (source set, protocol, ports), and for ICMP and
    ICMPv6 one per type that may start a connection: the echo request alone (type 8, or 128 for
    ICMPv6) (`client/netlink/nftables.go:247-283`).

  An ICMP error thus passes only from the far end of the connection it quotes — the connection's
  original source or destination, whichever is not this node — and, arriving at the node, only to
  its own address: conntrack by itself checks only that an error is addressed to the quoted
  packet's source, so any peer could end the node's connections to other peers (v0.5.14).
  **Connection limit:** each source address may hold 4096 connections through the interface; a
  new one beyond that is dropped, so one peer with one open port can't fill the host's conntrack
  table (`client/datapath/kernel.go:565-584`). Changed in v0.5.22: only a connection's **first** packet
  is counted and held to the limit; those that follow go on to the rules uncounted, also while the
  connection is unanswered and so still "new" to conntrack (`client/netlink/nftables.go:1149-1165`). And
  **the counts stay when the table is applied again**: the transaction then deletes the rules and every
  set but `newsrc4` and `newsrc6` and makes them anew. They start over where the kernel doesn't take it
  that way, when another program removed the table, and when the daemon starts again (unless the one before
  was killed and left its table)
  (`client/netlink/nftables.go:1020-1040,1418-1436`).
  **Only a SYN begins a TCP connection toward the mesh (new in v0.5.22).** Conntrack makes an entry from the
  next packet it sees, in the name of whoever sent it. A TCP packet of the host's that belongs to no
  connection conntrack knows is therefore dropped, unless of FIN, SYN, RST and ACK it has SYN alone: the
  table never takes the host's answer on a connection for one the host opened. What a peer sends is judged
  by the rules as a new connection. A TCP connection of the node's own ends with this if the kernel loses its
  record of it (`conntrack -F`) (`client/netlink/nftables.go:348-353,1337-1348`).
  **Lease (v0.5.14):** the table passes nothing through the interface, either way, once the
  kernel's wall clock (`meta time`) is past `E`. The daemon sets `E` 10 minutes ahead
  (`DefaultLease`, `datapath.Options.Lease`) and renews it when less than 9 minutes are left, or
  more than 11 (the clock was set back), by one transaction that deletes
  the old interval and adds the new one and changes nothing else (the connection counts stay). It
  looks every 30 s, and at once when the wall clock jumps (below), so a renewal comes every 60 to 90 s
  (`client/datapath/kernel.go:1191-1229`, `client/netlink/nftables.go:1438-1453`). Kernel WireGuard
  and this table outlive the daemon; a daemon that died and was not started again no longer leaves
  every peer reaching the node with its old keys and rules for good. A kernel that refuses `meta
  time` or `connlimit` (before 5.4) gets the table without the limit and the lease, which is logged
  (`client/datapath/kernel.go:1141-1183`). The table also lists the current peers' addresses, so it is
  applied again when they change (`client/datapath/kernel.go:882-926`).

  The table is replaced atomically, but only when it differs from what this process last
  installed **or** the kernel's nf_tables ruleset generation shows that anything was committed
  since (another program may have flushed the ruleset) (`client/datapath/kernel.go:1128-1183`,
  `client/netlink/nftables.go:1426-1436,1537-1549`). **The ruleset is also watched (v0.5.11; by the
  kernel's announcements since v0.5.19)**: at each look the datapath compares the generation with
  its last commit and, if anything was committed since, the host's own bridges are others than
  before (§9.1) or its last attempt failed, applies its table
  again; while nothing was, it renews the lease when due. When it looks is the next item. A table that was gone (`nft flush
  ruleset`, a reload of `nftables.service`) is logged as restored and counted; a failure to put it
  back is logged once and shows as `guard_error` (§9.1) (`client/datapath/kernel.go:629-712,737-751`).
  After a gap the connections peers opened meanwhile are judged by the rules again and cut (below), and,
  from v0.5.22 on, the conntrack entries toward peers that the kernel may have taken up from the host's own
  packets are **deleted**: those of TCP connections it first saw in the middle, and all that are not TCP. A
  UDP flow of the node's own goes on with its next datagram
  (`client/datapath/kernel.go:693-712,1047-1069`; [04 §13.3](04-netmap-and-policy.md)).
  A client SHOULD notice its filter being removed and restore it promptly. Right after the
  interface is created and before any map, the table is applied with **no rules and no local
  address**, so nothing new is admitted until the first map (`client/datapath/kernel.go:617-621`).
  When the rules change — or a peer source appears that this process hasn't judged yet, e.g. after
  a daemon restart — conntrack entries of peer-opened connections to the mesh address that the
  rules don't allow are **marked** with bit 30 (`CutMark = 0x40000000`) over ctnetlink, and the
  table drops marked entries in both directions; if marking fails they are deleted instead
  (`client/datapath/kernel.go:996-1108`, `client/netlink/conntrack.go:160-251`). The cut stays owed
  until it has been done. **Since v0.6.0** the mark is taken off again when the rules allow the connection again, with the
  exceptions in [04 §13.3](04-netmap-and-policy.md).
  **When the tables are looked at (changed in v0.5.19; the same for every table of this chapter, on
  both datapaths;** `client/datapath/tablewatch.go:11-165`**).** It used to be every 3 s, or every
  250 ms on an exit node, for as long as the daemon ran. Now the kernel says when there is something
  to see:

  | Told by | Of | The look comes |
  |---|---|---|
  | netlink `NETLINK_NETFILTER`, group `NFNLGRP_NFTABLES` (7) | every commit to the nftables ruleset, by anyone | at once, unless the last **three** looks that found a change fell within 3 s (250 ms while the node is an exit): then when that time has passed since the first of them (changed in v0.5.22; before, since the last one) |
  | netlink `NETLINK_ROUTE`, group `RTNLGRP_LINK` (1) | an interface that came, went, or changed its state, name or master | at once, but no sooner than 3 s after the last look |
  | a timer on the wall clock with `TFD_TIMER_CANCEL_ON_SET` | a jump of the wall clock: it was set, or the machine woke | at once |
  | nothing | | 30 s after the last look (this is what renews the leases), and whenever status is read |

  The wait keeps a program that commits all the time, or answers each commit with one of its own, from
  having the tables installed without end. Three at once are enough for a firewall that is started again,
  which commits twice, once to remove every table and once to load its own
  (`client/datapath/tablewatch.go:34-38,49-69`). Where
  the kernel can't be asked, or one of the three fails later, the daemon looks every 3 s (250 ms)
  as well, as it used to, and logs `the kernel doesn't tell of every change of the nftables ruleset,
  the interfaces or the clock; looking at the tables at intervals as well` (Info; fields `every`,
  `err`); it also looks at that interval while something is owed (a table that can't be put in
  place, a cut not done) (`client/netlink/changes.go:11-61`, `client/netlink/conn_linux.go:71-95`,
  `client/datapath/clockset_linux.go:12-57`).
  Note: a drop in another table (ufw, firewalld) still wins; host ports that Docker publishes
  via DNAT are **not** reachable over the mesh on this datapath (they traverse `forward`); and the
  conntrack mark bit 30 is taken by subspace on hosts that use connection marks themselves.
- **Userspace datapath:** a stateful filter inside the datapath. Inbound packets are checked
  **after decryption and after the cryptokey source check, before being written to the TUN**
  (`client/wgdev/device.go:1668-1681`, `client/datapath/userspace.go:101-108`). **No IPv4 fragment comes
  in**, whatever the rules say: the later ones have no ports to judge, and from v0.5.22 on the first is
  dropped too, on an exit as well, since without the others it could only wait in the host's reassembly
  queue (`client/filter/filter.go:552-557,657-663`; 04 §13.2). Fragments this node sends itself leave as
  before. **Interop note:** a datagram of more than 1252 bytes over IPv4 (the MTU of 1280 less the two
  headers), which its sender's system splits, never arrives at a node on this datapath, from any version;
  a program that means to be heard there keeps below that. TCP and QUIC do. The kernel datapath puts
  fragments together before its rules see them. Outbound packets are
  judged and recorded **where they are read from the TUN**, before the device has them: a packet
  on a connection the rules cut is dropped there (v0.5.8) (`client/datapath/userspace.go:65-100`,
  `client/filter/outbound.go:7-80`). The datapath hands the mesh address to the filter on
  `SetAddress` (`client/datapath/userspace.go:165-173`); a new filter has no local address and no
  rules and drops everything inbound until both are set (`client/filter/filter.go:228-231,681-684`).
  On Linux this datapath also installs the guard-only form of the `subspace` table (§9.1): the set
  `hostbridges` and the chains `guard` and `input` with their drop rules, nothing else. It has
  no lease and no per-source limit: the userspace filter's flow table bounds each peer itself,
  and its TUN goes with the process.
  **Outbound, since v0.5.15** (`client/filter/outbound.go:7-80`,
  `client/filter/filter.go:66-76,146-200,262-281,812-900`):
  - *Only this node's own packets go into the tunnel.* A packet read from the TUN whose source
    is not the node's mesh address — one the host merely forwarded into the tunnel from another
    of its networks, with IP forwarding on — is dropped. The one exception is what an exit node
    forwards back to its clients: a packet to one of `exit_clients` from a source outside the
    mesh's ranges, while the exit role is in place (§12.3). Neither starts a flow.
  - *A flow is kept only toward where an answer can come from:* a destination that is a peer's
    own address, or one a peer carries (the exit peer's share of IPv4). The datapath tells the
    filter both with every peer set, before the device gets it
    (`client/datapath/userspace.go:186-212`). A packet to any other address is still handed to
    the device (which answers it with the ICMP error of §5.3) but opens nothing: one flow for
    every address a local sender can name would otherwise be the table.
  - *Three kinds of flows, each with its own room:* flows peers opened, flows this node opened
    to peers, and flows this node opened to addresses beyond a peer (the internet, through an
    exit). Each kind holds 65536, a flow is only ever pushed out by one of its own kind, and
    within the first two one remote address holds at most 4096. Among the flows this node
    opened, one the remote side never answered gives way before an answered one, least recently
    used first. What a node's own users send can thus cost a peer none of its connections into
    the node, nor the other way round (the limits used to be one table of 65536 for all).

  Flow lifetimes and the inbound rules themselves are in `04-netmap-and-policy.md` §13.
- **Connections survive a daemon restart on the userspace datapath.** On `Close`
  the filter's flow table is written to `<state dir>/flows.json` (mode 0600); the next daemon
  process reads and removes it when it opens the datapath, and takes it over if it is at most
  2 minutes old (`client/datapath/userspace.go:45-47,120-129,255-265`, `client/daemon/daemon.go:485-487`).
  Nothing is admitted on the file's word alone: flows the remote side opened pass nothing until
  the first rule set has judged them, flows to an address that is no longer local are dropped, and
  every flow keeps its expiry (`client/filter/filter.go:446-507`). An update re-executes the
  daemon, so without this every established connection into a userspace node would be cut. The
  kernel datapath needs no such file: conntrack outlives the daemon.

A from-scratch client MUST enforce its own inbound rules the same way; it MUST NOT rely on the
sending peer to filter. It SHOULD also keep packets with a foreign source out of the tunnel, as
the userspace filter does since v0.5.15: a receiving upstream peer drops them anyway (cryptokey
routing, §5.3), but on a host that forwards they would otherwise carry other networks' traffic
to the peer's door. **Kernel datapath:** the `subspace` table has no such output rule; its
`forward` chain covers what comes *from* the mesh interface only, so a Linux kernel-datapath
host with forwarding on still routes other networks' packets into the tunnel, where the peer
drops them.

### 9.1 The mesh address is reachable through the tunnel only (v0.5.6; macOS pf anchor v0.5.14; before the host's NAT on Linux v0.5.19)

The filter judges what arrives through the mesh interface. An OS that answers for a local address
on any interface (Linux does) would otherwise let a host on the same link as another interface
reach services on the mesh address with no policy applied. A client MUST keep its mesh address
unreachable from its other interfaces, or not expose services on it. That includes what the host
itself publishes on the address by rewriting a packet's destination (a container's port, a port
forwarding rule): the guard has to judge the packet by the address it was sent to, so it has to come
before such rules.

| Datapath | How | Not shielded when |
|---|---|---|
| Linux kernel | the drop rules of the chains `guard` (v0.5.19) and `input` (§9), part of the policy table | the table for the current address is not in place (`client/datapath/kernel.go:737-758`) |
| Linux userspace | table `subspace` in its guard-only form: the same two rules and the set `hostbridges`, applied when the address is set (needs nf_tables); watched like the kernel table (§9), put back if another program committed to the ruleset since, a removal logged as restored | the table couldn't be installed or put back; the address is set all the same (`client/datapath/kernel.go:91-425`) |
| macOS | a pf anchor (below), and the kernel's own check: it drops a packet that arrives on an interface other than the one holding its destination address | the anchor is not in place **and** IP forwarding is on (`net.inet.ip.forwarding` or `net.inet6.ip6.forwarding` ≠ 0: Internet Sharing, Docker, a virtual machine's shared network; XNU skips the check then) or `check_interface` = 0 (`client/datapath/darwin.go:169-219`) |

**The guard on Linux (changed in v0.5.19;** `client/netlink/nftables.go:365-377,1361-1399`,
`client/datapath/hostbridges.go`**).** A packet to the mesh address `L` that arrives on an interface
other than the mesh interface `IF` and `lo` is dropped in two places:

1. chain `guard`, hook prerouting, priority −450 (`NF_IP_PRI_RAW_BEFORE_DEFRAG`): the packet, or each
   fragment of one, as it arrived, before fragments are put together, before connection tracking and
   before any rule of the host's that rewrites the destination. **The host's own bridges** (the set
   `hostbridges`) are let through here;
2. chain `input`, hook input, priority 0: whatever reaches the host itself with `L` for its
   destination, from the host's own bridges too, and also what a rule of the host's rewrote *to* `L`.

Up to v0.5.18 there was only the second, which a packet whose destination the host's own NAT rewrote
in between never reached. What follows from the two:

| A packet to `L` from | a port the host publishes on `L` (a container, a virtual machine) | a service of the host itself on `L` |
|---|---|---|
| another network of the machine | dropped (1) | dropped (1) |
| one of the host's own bridges | let through | dropped (2) |
| the host itself (`lo`) | let through | let through |
| the mesh | userspace datapath: as the inbound rules say, but on a node that serves as an exit not reachable: the table of §12.3 drops what comes from the tunnel with a translated destination (`client/netlink/exit.go:386-390`); kernel datapath: not reachable, its `forward` chain opens nothing new from the mesh (§9) | as the inbound rules say |

**The host's own bridge** is an interface of kind `bridge` that is itself no port of another
interface, that has at least one port, and whose **every** port is of kind `veth`, `tun` (which is
TUN and TAP devices alike) or `dummy`: the networks of the host's containers and virtual machines,
with nobody else on them. A bridge with any other port (a network card, a bond, a VLAN, a tunnel) is a
way in from outside and none of the host's own, and so is a bridge without ports; a `veth` that is no
port of a bridge isn't let through either (`client/datapath/hostbridges.go:19-48`). The list is read
when the table is installed, and again at a look (§9) if the kernel announced a change of an interface,
if the ruleset changed, or if it is 3 s old or older; if it is another one the table is replaced. While
the interfaces can't be read the last list stands, and before a first one no bridge is let through
(`client/datapath/hostbridges.go:50-80`, `client/datapath/kernel.go:197-200,373-376,1236,657-658`).

**macOS pf anchor** (`client/datapath/darwin_pf.go`). The guard is the anchor
**`com.apple/000.subspace`**, which the stock `/etc/pf.conf` evaluates through its
`anchor "com.apple/*"` line, so no system file is edited. pf evaluates the anchors under
`com.apple` in the order of their names and a matching `quick` rule ends the evaluation; the name
sorts before Apple's own (`200.AirDrop` and on), so no `pass quick` rule there can admit a packet
for the mesh address before the guard has seen it (`client/datapath/darwin_pf.go:21-29`). For each
mesh address `A` on the utun `IF` the anchor holds (`client/datapath/darwin_pf.go:57-73`):

```
pass in quick on lo0 inet from any to A no state
block drop in quick on ! IF inet from any to A
```

(`inet6` for an IPv6 address). It is loaded with
`/sbin/pfctl -a com.apple/000.subspace -f -` when the address is set, but only if the main
ruleset, as `pfctl -s rules` prints it, has a line of exactly three fields
`anchor "com.apple/*" all` (a restricted form would leave directions or interfaces unguarded);
otherwise the guard is "not in place" and pf is not touched (`client/datapath/darwin_pf.go:195-262`).
The daemon then takes a reference on pf being enabled (`pfctl -E`, the token parsed from
`Token : N` in the output and kept in `/var/run/subspace-pf.token`, mode 0600) and checks the
result: pf enabled (`pfctl -s info` says `Status: Enabled`), the main ruleset still evaluating the
anchor, the anchor holding a `block` rule containing `on ! IF ` and ending in each address
(`pfctl -a … -s rules`), and no interface but `lo0` and the utun marked `(skip)` in
`pfctl -s Interfaces -v` (`client/datapath/darwin_pf.go:264-336`). pfctl's queries are read from
standard output only: it writes notices such as "No ALTQ support in kernel" to standard error
(`client/datapath/darwin.go:69-73`). Every 10 s the check runs again and the anchor is loaded
again if anything is missing, with a new reference if pf was disabled (`pfctl -d` drops every
reference); a restore is logged and counted, and a guard that can't be installed is logged once
per distinct reason (`client/datapath/darwin_pf.go:170-193,350-407`). (v0.5.19) While the anchor can't be
put in place, the kernel's own switches decide whether the address is shielded (the table above), and
other programs turn them without a word: they are then read every 5 s as well
(`client/datapath/darwin_pf.go:52-55,350-384`, `client/datapath/darwin.go:176-219`). On close the anchor is emptied
(`pfctl -a … -F rules`) and the reference given back (`pfctl -X token`); a killed daemon's
reference (from the token file) is given back, and the anchor `com.apple/subspace` that pre-release
builds used is emptied, when the next datapath opens and by `RemoveLeftovers` (run by
`subspace uninstall`), which also empties `com.apple/000.subspace`
(`client/datapath/darwin_pf.go:409-449`, `client/datapath/leftovers_darwin.go:9-27`). Limits: a
rule the main ruleset evaluates before `anchor "com.apple/*"`, and `rdr pass`/`nat pass` rules, are
outside the guard's reach; a removed guard is missing for up to 10 s; connections pf already keeps
state for are not re-checked when the rules load.

While the address is not shielded the daemon says so in status (`guard_error`;
`client/daemon/daemon.go:1577,1684-1688`, `client/datapath/datapath.go:121-150`) and, on every
OS since v0.5.14, does not start the managed sshd on it and stops one that runs, unless the
operator accepted that with `subspace ssh server unguarded` (state `ssh_server_unguarded`;
`client/daemon/daemon.go:1104-1153`; `09-ssh.md`, `12-local-interfaces.md`). **The datapath says when
the guard was lost or is back (changed in v0.5.19):** it looks after the guard itself, and each time
its answer is another than the last one, whoever asked, the sshd loop is woken and asks for itself
(`client/datapath/datapath.go:152-167`, `client/datapath/tablewatch.go:167-188`,
`client/datapath/darwin.go:182-190,221-229`, `client/daemon/daemon.go:1020-1022,1061-1102`). A lost guard
thus stops the sshd as soon as the datapath has seen it and failed to put it back. The daemon's own
look every 5 s, which this replaces, is left only for a datapath that can't tell (none of upstream's).

**What a client on another OS owes:** the mesh address MUST NOT be reachable from hosts on the
machine's other networks, by any of the ways in which that OS would answer or forward for it: its
own answer for a local address on another interface, forwarding between its interfaces, and port
forwarding or NAT that the host applies before the filter the client relies on. Containers and
virtual machines of the host itself MAY be let through to ports published on the address, never to the
host's own services there. Where the guard can't be put in place the client MUST say so in its status
and SHOULD NOT start services of its own on the address; and it SHOULD notice the guard being removed
and put it back. A platform on which the client's interface is the only way to the address, because the
system delivers nothing for it from elsewhere, owes nothing more; the client's author has to have
checked that, not assumed it.

---

## 10. OS DNS integration (local behavior; informative)

Mesh DNS is best effort: the tunnel works without it (`client/daemon/wiring.go:229-244`). The
stub resolver (`client/meshdns`, records from the NetMap — see `04-netmap-and-policy.md` §14) listens
at an address chosen by the DNS hook (`client/oshook/oshook.go:214-264`). Before any hook runs, the
client lowercases the domains, drops search domains that are not valid domain names, and
refuses a `mesh_domain` that is not one (`client/oshook/oshook.go:309-354`; rules in 04 §14.2).

| Host | Hook | Stub listen | Non-mesh queries |
|---|---|---|---|
| macOS | write `/etc/resolver/<mesh_domain>`: `nameserver 127.0.0.1` / `port 53530` / `timeout 2` | `127.0.0.1:53530` (+ `127.0.0.1:53` for all queries) | not sent to the stub, unless the map has `dns_upstreams` (v0.5.0): then every network service's DNS servers point at the stub (saved and restored) |
| Linux where lookups go through systemd-resolved (`resolvectl` present, and `/etc/resolv.conf` names `127.0.0.53`/`127.0.0.54` or nsswitch `hosts:` lists `resolve` before `dns`) | `resolvectl dns IF 127.77.0.53`; `resolvectl domain IF ~<mesh_domain> <search…>`; `resolvectl default-route IF false`; removal `resolvectl revert IF` | `127.77.0.53:53` (v0.5.14; was `127.0.0.1:53530`) | not sent to the stub, unless the map has `dns_upstreams`: then routing domain `~.` and `default-route true` |
| Linux otherwise (including systemd-resolved in "uplink" mode) | rewrite `/etc/resolv.conf` in place (through a symlink if it is one) with a first line `# Managed by subspace …`, `nameserver 127.77.0.53`, other lines kept, a merged `search` line; original saved to `<state>/resolv.conf.orig` and restored on down | `127.77.0.53:53` | forwarded by the stub: to `dns_upstreams` first when the map has them, then to the original nameservers (port 53) |

Both Linux methods listen on `127.77.0.53:53`, a loopback address of the stub's own on a
privileged port (`client/oshook/linux_dns.go:19-27,43-46,76-77,139-141`): a kernel datapath's
interface, and resolved's per-link settings with it, can outlive a daemon that died, and with an
unprivileged port any local user could then have answered the host's DNS. (resolved accepts any
loopback server but its own stubs.) `subspace doctor` warns when
`net.ipv4.ip_unprivileged_port_start` makes port 53 bindable by everyone (`client/cmd/subspace/tools.go:392-394`).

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
takes longer (`client/oshook/dnswatch.go:23-81`, `client/cmd/subspace/main.go:179-206`). Linux has
no watchdog: the systemd unit's `service-stopped` (§11.3) restores DNS there.

The hook is (re)installed when what the map asks of it changes (`client/daemon/apply.go:584-597`).
The client doesn't poll whether a managed configuration was
overwritten: the hook reports when a file it depends on was written, and the client also looks
2 s, 5 s, 15 s and 45 s after the tunnel came up and every 5 minutes; overwrites in the first
minute are expected and not counted (`client/daemon/dns.go:12-31,66-97,153-181`). A stub address
that couldn't be listened on (UDP and TCP, or not at all) is tried again after 5 s, doubling up to
5 minutes (`client/daemon/dns.go:19-22,109-147`), and DNS settings left by an earlier process are
restored when the daemon starts, before it listens on its socket (`client/daemon/daemon.go:223-230`),
and again when a session starts (`client/daemon/wiring.go:230-233`).

**Failing closed keeps mesh names inside.** With the lease over or the node
quarantined, the stub keeps the mesh domain but has no records in it, and the short names the
search domains had made resolvable are answered NXDOMAIN by the stub instead of going to the
system's own resolvers (`client/daemon/apply.go:560-583`; `04 §14.4`).

The forwarding order, local-only names, the pause after unreachable fallbacks, the TCP
listener and crash recovery are specified in 04 §14.2–§14.3. While an exit node is chosen the
stub's own forwarding sockets are not pinned (§12.2): they follow the routing table, so a
resolver on the local network keeps its more specific route and any other resolver is reached
through the exit. Since v0.5.15, while the node's internet traffic is **held** to an exit the
stub takes all of the system's DNS and asks only the resolvers that are reached through the
tunnel (§12.6).

---

## 11. Lifecycle (informative)

Bring-up order (`client/daemon/wiring.go:169-258`): choose the datapath (§8) → open it (interface,
port, MTU, empty filter or the flow table carried over, §9) → the managed sshd's manager → open
the PQ socket on port+1 and give it the WireGuard identity → relays and path selector → control
client (coordinator authenticated by the pinned mesh root, `03-node-api.md`) → DNS hook recovery
and stub → apply the cached NetMap (in its closed form if its lease is over: address, mesh ranges
and DNS only; `client/daemon/daemon.go:642-677`) → with no cached map, put a held choice of exit
node into effect all the same (v0.5.15: internet traffic waits in the tunnel for the first map,
§12.5; `client/daemon/wiring.go:245-249`) → start the sync, maintenance (with the DNS
watch), path, sshd (with the guard watch of §9.1) and network-watch loops. Tear-down
(`client/daemon/daemon.go:573-612`): the exit routes and socket pinning (§12.4; the guard of a node held
to its exit may stay for a minute, §12.5), relays,
forwarder, PQ, sshd, DNS hook, stub, then the datapath (kernel: delete link and table; userspace:
save the flow table, and on an exit node end the exit role, §12.3; Linux: the unreachable routes
of §5.4 stay). Nothing is applied once the
session is over (`client/daemon/apply.go:242-246`).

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

0. while internet traffic goes into the tunnel for an exit node (in use or held back), the
   daemon's sockets are pinned to the interface that now has the default route, if it changed
   (§12.2);
1. a new control client (own connections) and a sync at once, reporting the addresses as they are
   (a sync loop that is waiting out a failure that got no answer from the coordinator stops
   waiting; one the coordinator answered, e.g. with `Retry-After`, is waited out;
   `client/daemon/sync.go:278-316`, `03-node-api.md`);
2. the relays are registered again;
3. the map's lease is checked now (the node fails closed at once if the sleep outlasted it);
4. the search for direct paths starts over, and the map is applied again (NAT status, keepalives
   and candidate order depend on the machine's addresses);
5. PQ exchanges that had backed off are tried now and overdue rotations begin (`06-suite-and-keyx.md`);
6. WireGuard sessions that are over by the wall clock are ended and their keys overwritten
   (userspace; the kernel keeps its own time) (`client/wgdev/device.go:677-703`,
   `client/datapath/kernel.go:992-994`);
7. certificate renewal backoff is cleared and the maintenance, sshd and path loops look now.

A replacement client SHOULD do the equivalent; item 3 and the wall-clock rule of §5.1 are the
security-relevant part (a sleeping laptop must not wake with peers the coordinator revoked a day
ago). No wire format is involved.

### 11.2 A tunnel that fails (v0.5.8)

- A tunnel start that fails (port still held by the process being replaced, no utun for a moment,
  no network yet at boot) is tried again after a wait that doubles each time
  (`client/daemon/daemon.go:489-541`).
- When the device's socket or TUN, or the PQ socket, keeps failing, the session is taken down and
  a new one started: at once if the old one had lasted, otherwise with the growing wait
  (`client/daemon/wiring.go:114-164`).

### 11.3 Starting and stopping the daemon (v0.5.14)

- **One daemon per socket.** Before it touches anything (DNS, the socket, the macOS watchdog), a
  daemon that starts sends `status` to its CLI socket (default `/var/run/subspace.sock`) and waits
  up to 5 s for an answer. If another daemon answers, it refuses to start, with an error naming
  that daemon's version (if it looks like one), and **exits with status 3**; a socket file nobody
  answers on is no daemon (`client/daemon/socket.go:242-277`, `client/daemon/daemon.go:216-222`,
  `client/cmd/subspace/main.go:124-135,165-170`). A second daemon used to take over the first one's
  socket and fight it for the interface and the system's DNS.
- **The systemd unit** (written by `subspace install`, `client/cmd/subspace/install.go:26-62`) has
  `Restart=always`, `RestartSec=2`, `RestartPreventExitStatus=3` (a daemon refused for the reason
  above leaves the unit failed instead of restarting every 2 s), and
  `ExecStopPost=-/usr/local/bin/subspace service-stopped`. That hidden command runs once the daemon
  has stopped, whatever stopped it: unless a daemon still answers on the socket (one run by hand),
  it removes what a daemon killed without cleaning up leaves — the kernel WireGuard link
  `subspace0` (only a link of kind `wireguard`), the nftables tables `subspace`,
  `subspace_exit` and (v0.5.18) `subspace_out` (§12.2; changed in v0.5.22: where the saved state has the
  tunnel up and a held choice of exit, that table stays and its lease is cut to 60 s, §12.5) — turns IPv4
  forwarding off again if an exit node's daemon had turned it on in
  this boot and did not live to put it back (v0.5.15, §12.3), and restores the system's DNS; the
  unreachable routes of §5.4 stay, so nothing leaks before the restart. "-": a failure there neither fails the unit nor holds up the restart
  (`client/cmd/subspace/stopped.go:20-79`, `client/datapath/leftovers.go:27-105`). Under
  `Restart=always` it runs between the old process and the new one, which builds everything again.
- **macOS:** the DNS watchdog of §10 does the DNS part; the utun goes with the process, and the
  next start (or `RemoveLeftovers`) gives back a killed daemon's pf reference and empties stale
  anchors (§9.1). (v0.5.18) The watchdog also empties the anchor at once when it still holds an
  exit guard for a utun that is gone (§12.2): those rules can't wait for the next start.
- **Undumpable (Linux, v0.5.18;** `core/dumpable_linux.go`, `client/cmd/subspace/main.go:73-75`**).**
  `subspace daemon` first calls `prctl(PR_SET_DUMPABLE, 0)`: no other process of the same user
  can attach to it with ptrace or read `/proc/<pid>/mem` and `environ`, and it leaves no core
  file. Root still can; a program the daemon starts is dumpable again once it execs. A failure
  is a warning on stderr (`subspace: warning: memory stays open to same-user processes: …`).
  `master serve`, `relay serve` and `midway serve` do the same. Nothing outside Linux: on macOS
  the daemons run as root. Local behavior; a daemon that holds keys SHOULD do as much.
- **`subspace down`** and **`subspace logout`** remove the unreachable routes this process added,
  then stop the session, and take away what held the node to an exit (§12.5); **`subspace uninstall`**
  stops and removes the service, then removes the leftovers above, `subspace_out` included, and the
  unreachable routes beneath the kept map's ranges (§5.4).

None of this is visible to peers; a replacement client SHOULD keep a dead daemon's tunnel from
carrying traffic with stale keys and rules (the lease of §9 is the backstop when nothing runs).

---

## 12. Exit nodes (v0.6.0-next; reworked in v0.5.15; optional for a client)

An exit node is a mesh node that forwards other nodes' internet traffic (IPv4 only) and NATs it
behind its own address. The master decides who may use which exit (`master node exit NODE USERS`;
`core/policy/policy.go:175-194`; data model in `13`), and says so in the map (`04`):

- in the **exit's** map, `self.exit: true` and `exit_clients`, the `mesh_ip4` of every node that
  may use it (`core/api/api.go:372-375,541-543`);
- in a **client's** map, the exit as a peer with `exit: true` (`core/api/api.go:597-600`), even
  when no policy rule connects the two (`may_open` may be false; the entry is then still full,
  §5.1); the exit's own address stays as closed to the client as the rules make it
  (`master/coord/netmap.go:171-215`).

Using an exit is the user's choice per node; it is never automatic. A client that doesn't
implement exit nodes configures the `exit: true` peer like any other peer and serves no one; the
rest of this section is what upstream does, for a client that implements it.

**What changed in v0.5.15** (each where cited): the exit peer no longer holds `0.0.0.0/0`
(§12.1); a chosen exit that is unavailable holds the node's traffic back by default (§12.4,
§12.5); the exit's host protects its own addresses and forwards for the listed clients only
(§12.3). Nothing in the map or on the wire between the two nodes changed: a v0.6.0-next client
and a v0.5.15 or later exit, or the other way round, work together (§12.7).

### 12.1 Choosing an exit and configuring the peer

- `subspace exit NAME` chooses one, `subspace exit off` none, `subspace exit` shows the choice
  (socket request `{"cmd":"exit","name":NAME}`, allowed to every CLI user; `""` or `"status"`
  only shows it; `12-local-interfaces.md`). `subspace exit --fallback NAME` adds
  `"fallback":true` to the request (v0.5.15, §12.5). `NAME` is a node's name — a valid label
  (`validate.Label`: lowercase letters, digits, inner hyphens, not reserved) — or, since v0.5.15,
  its full name (anything with a dot is checked as a domain name, `validate.Domain`)
  (`client/daemon/exit.go:524-537`, `client/daemon/socket.go:23-26`, `client/daemon/commands.go:52-53,140-148`,
  `client/cmd/subspace/main.go:352-367`).
- **A choice is taken only if it can be put into effect now (v0.5.15).** `subspace exit NAME`
  fails with `exit node NAME not chosen: <why>`, and the choice in effect stays as it was, when
  the running tunnel is on a datapath that can't use an exit ("this node's tunnel runs on kernel
  WireGuard, which can't use an exit node (the daemon's -userspace)"), when the node has no
  current map or is quarantined, or when the map has no such exit for this node. With the tunnel
  down only the datapath of the tunnel to come is looked at (§8). A choice that could not be
  used would otherwise hold the node's traffic back for a mistyped name. A choice that is taken
  is saved in the state as `exit_node` and `exit_hold` (`""` and absent for none); if it can't
  be saved it is not put into effect either, except `off`, which takes effect regardless. Then
  the current map is applied again at once (`client/daemon/exit.go:448-521`,
  `client/state/state.go:50-57`). `subspace logout` forgets the choice, in the running daemon as
  in the state (`client/daemon/daemon.go:1516-1521`).
- **The choice is of a node (v0.5.18).** With the name the state keeps `exit_node_id`, the node
  id of the peer the name stood for when it was chosen; a choice made with the tunnel down, or
  saved by an older version, has none and takes the id of the first peer a map shows under the
  name. At each apply, after the lookup of the next item has found its one peer, a peer whose
  `node_id` is not the kept one is **not** the exit: "the exit node NAME is now another node (it
  was enrolled again, or another node took the name): choose it again to use it (subspace exit
  NAME)". Nothing is sent to it; the node's traffic is held or let out as for any unavailable
  exit (§12.5). `subspace exit NAME` run again takes the new node. The id is saved with the
  state at the next map that is taken (`client/daemon/apply.go:345-356`,
  `client/daemon/exit.go:487-508`, `client/daemon/sync.go:469`). A name is not a machine: an
  exit deleted and enrolled again, or another exit renamed into the name, is a node nobody
  chose to send everything through.
- At each apply the exit peer is looked for among **all** of `peers[]`: the entries with
  `exit: true`, a non-empty `name`, and `name` equal to the choice or `fqdn` equal to it without
  regard to case. Exactly one must match. None: "the map has no exit node NAME for this node
  (master node exit)". More than one (two exits of the same name in different places):
  "the map has more than one exit node called NAME: choose it by its full name (subspace
  peers)" — a v0.6.0-next client took the first. A match that did not become a peer (§5.1,
  §5.2): "the map's exit node NAME is not among this node's peers (see the errors above)".
  While the lease is over or no map was applied: "this node has no current network map (the
  coordinator has not been reached)"; quarantined: "this node is quarantined"
  (`client/daemon/exit.go:132-162`, `client/daemon/apply.go:339-358,426-434,511-513`).
- **That peer's allowed IPs are its mesh address(es) plus the exit's share of IPv4**
  (`filter.ExitRoutes`, `client/filter/filter.go:326-418`, `client/daemon/apply.go:451-460`):
  `0.0.0.0/0` with these ranges cut out, as the smallest set of prefixes that covers the rest,
  sorted by address:

  `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `168.63.129.16/32`,
  `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
  `224.0.0.0/3`, and every IPv4 range of the map's `mesh_ranges` as §5.2 kept them.

  (`168.63.129.16/32`, a cloud's host services at a public-range address, is new in v0.5.15.)
  These are the destinations an exit never forwards to (§12.3), so it has nothing to send from
  them either. **Changed in v0.5.15:** the peer used to get `0.0.0.0/0`, which also matched
  every mesh address that no peer held. A client MUST NOT give the exit
  peer a prefix that overlaps the mesh's ranges. It MAY cut out fewer of the other ranges
  (an upstream exit drops what is sent to them, §12.3), but SHOULD use the same list.
- The exit peer gets the 25 s persistent keepalive when this node is behind NAT (§5.6), whatever
  the rules say, so that replies from the internet can reach a node behind NAT. No other peer
  gets anything wider than its host addresses.
- **On a datapath that can't use an exit** (the kernel datapath) no exit peer is picked at all:
  the peer that would be it is configured exactly like any other peer, with its host addresses
  only and the keepalive the rules give it (a v0.6.0-next client added `0.0.0.0/0` and the
  keepalive before it looked at the datapath). A choice can't be made there any more; one that
  is in the state all the same (saved by an older version, or made before the daemon was
  started with `-kernel`) stays, and `exit_error` says why it is not in use (§12.4).
- **Interop note:** the name is checked against the reserved labels of this release
  ([00 §5.2](00-overview.md)), which include `midway`: `subspace exit midway` fails with
  `exit node name "midway" is reserved`, although a coordinator set up with v0.6.0-next may hold
  an exit node of that name. A choice of `midway` saved by a v0.6.0-next client is not checked
  again when the state is loaded and keeps working.
- Inner packets to the internet carry this node's `mesh_ip4` as their source (the only address on
  the interface); replies come back from the exit with internet sources, which the exit peer's
  share of IPv4 admits through cryptokey routing (§5.3), and are judged by this node's filter as
  replies to connections it opened (§9; such flows are the filter's third kind, with room of
  their own). An ICMP error from a router beyond the exit is not from the far end of the
  connection it quotes, and is dropped (§14). A reply whose source is inside one of the ranges
  cut out above matches no peer, or another peer, and is dropped.

### 12.2 Routes and the daemon's own sockets

Only a datapath that can route everything into the tunnel can use an exit: the **userspace**
datapath (Linux and macOS). With the kernel datapath, `exit_error` says "this node's tunnel runs
on kernel WireGuard, which can't use an exit node (the daemon's -userspace)" and nothing changes
(`client/daemon/exit.go:21-43,198-212`): no peer has the exit's share (§12.1), no socket is
pinned, and the kernel datapath adds no route of prefix length 0 whatever allowed IPs it is
given (`client/datapath/kernel.go:822-826`, "never a default route into the tunnel"). A client
MUST keep both halves of this: it MUST NOT send internet traffic into the tunnel unless its own
sockets are pinned outside it (step 2), or the tunnel's own packets would be routed into the
tunnel.

Internet traffic is sent into the tunnel when an exit is chosen and either the exit peer is
there and a physical interface was found, or the choice holds (§12.5). Then, in this order
(`client/daemon/exit.go:198-274`; **the order changed in v0.5.15**: the sockets are pinned
before the routes go in, since an unpinned socket leads into the tunnel once they are there):

1. **The physical interface** is found, the one with the IPv4 default route outside the tunnel
   (`client/bypass/bypass_darwin.go:33-74`, `client/bypass/bypass_linux.go:47-82`):
   - macOS: `/usr/sbin/netstat -rn -f inet`, the first `default` row whose `Netif` column is not
     the mesh interface, not `utun*` and not `lo*`, and names an interface that exists;
   - Linux: `/proc/net/route`, the rows with Destination and Mask `00000000`, not on the mesh
     interface, the one with the lowest Metric.

   None found: `exit_error` is the reason. A choice made with `--fallback` is then not used and
   traffic goes out directly; a held choice goes on with step 3 and nothing leaves, the
   daemon's own traffic included, until the network has a default route again (§12.5).
2. **The daemon's own sockets are pinned to it** (`client/bypass/bypass.go:3-112`): on macOS with
   `IP_BOUND_IF` and `IPV6_BOUND_IF` set to the interface index (either may fail on a socket of the
   other family; one must succeed), on Linux with `SO_BINDTODEVICE` to its name. Without this, the
   routes of step 3 would send the tunnel's own traffic into the tunnel. Pinned are the long-lived
   UDP sockets, re-pinned whenever the interface changes — the userspace WireGuard socket, which
   also carries relay UDP, punches and echo requests (§4.2) (`client/datapath/userspace.go:135-138`),
   the PQ socket (`client/pq/pq.go:409`), and the relay manager's own UDP socket where there is
   one (`client/relaynet/relaynet.go:250-256`) — and every socket created while pinning is on: the
   control client's connections to the coordinator (`client/control/control.go:143-146`), the
   relays' TLS connections (`client/relaynet/relaynet.go:586`) and the probe that finds the
   default source address (`client/daemon/daemon.go:1942-1947`). Unpinning sets
   `IP_BOUND_IF`/`IPV6_BOUND_IF` to 0, or `SO_BINDTODEVICE` to `""`. **On Linux a pinned socket
   is also marked (v0.5.18):** `SO_MARK` = `0x20000000` (bit 29, `bypass.Mark`), which is how the
   table below knows the daemon's own traffic; unpinning sets the mark to 0. Marking needs
   `CAP_NET_ADMIN`, and a socket that can't be marked counts as one that can't be pinned
   (`client/bypass/bypass.go:17-23`, `client/bypass/bypass_linux.go:17-46`). A socket that can't be pinned
   is logged, not fatal. Not pinned: the DNS stub's forwarding sockets (§10, §12.6), the restart
   nudge of §7.4 (it goes into the mesh) and the managed sshd.
   **The names the daemon itself needs (v0.5.15)** — the coordinator's, the relays' — are looked
   up over pinned sockets too while pinning is on: the machine's resolver may by then lead into
   the tunnel, or be the mesh DNS stub, which asks only resolvers behind the exit (§12.6), and
   when the exit is not there the connection that would bring it back needs a name first. The
   daemon asks, in order, the system's own resolvers as the DNS hook saved them and then the
   map's fallback resolvers, at most 8 in all, each for an A and an AAAA record over UDP with
   3 s to answer (a resolver on a loopback address is asked unpinned); only if none answers
   does it ask the machine's resolver (`client/bypass/lookup.go:16-171`,
   `client/daemon/exit.go:390-407`, `client/daemon/wiring.go:234-236`).
3. **Routes** `0.0.0.0/1` and `128.0.0.0/1` go to the mesh interface, which together cover all of
   IPv4 without replacing the default route (step 1 keeps finding it), and `::/1` and `8000::/1`,
   so that IPv6, which no exit carries, goes into the tunnel too instead of leaving outside it
   (`client/datapath/userspace.go:280-286,358-413`). More specific routes keep winning: the local
   network's own subnets and the mesh ranges stay where they are. In the device, IPv4 to a
   destination in the exit peer's share goes to the exit; IPv4 to anything else that these
   routes brought in (a private range that is not on a local subnet, for example) and all IPv6
   match no peer and are answered with the ICMP error of §5.3, so applications fall back or
   fail at once: **IPv6 is dropped**, not leaked. With no exit peer configured every packet
   meets that fate, which is how a held choice keeps traffic in (§12.5).
   **An IPv4 route that can't be added** is an apply error (retried, §5.1): IPv4 could be
   neither sent to the exit nor held back, so what was added is taken away again, the sockets
   are unpinned, and `exit_error` says "internet traffic can't be routed into the tunnel: …".
   **An IPv6 route that can't be added is a warning (changed in v0.5.15):** the exit is used all
   the same, and `exit_warning` says "not everything is held to the exit node: … is not
   routed into the tunnel: …" (v0.5.18; "IPv6 is not kept off the other interfaces: …" up to
   v0.5.17). (Before v0.5.15, any route error kept the exit from being used at all.)
   The step is repeated at every apply and adds what is missing, the guard below included.
4. The first time the routes go in, the session is **kicked** (§11.1): connections made before
   the change (to the coordinator, the relays) now lead nowhere and are made anew, pinned.

**Held to the tunnel by a packet filter (new in v0.5.18;** `client/datapath/userspace.go:369-413`,
`client/datapath/outguard.go`, `client/netlink/outguard.go`, `client/datapath/darwin_pf.go:74-158`**).**
The routes of step 3 take traffic into the tunnel only until the system holds a more specific
route for a destination, and the network a node is on can hand it such routes: a DHCP server
(classless static routes, option 121) or an IPv6 router advertisement. Traffic for those
destinations then left by that network, in clear, beside an exit that was "in use". So right
after the routes of step 3, at every apply, the datapath puts a guard in place for the mesh
interface and the mesh's ranges (`mesh_ranges` as §5.2 kept them). What it lets out by any
interface **other than the tunnel**:

- what the daemon's own sockets send (step 2): WireGuard to peers, the key exchange, the
  coordinator, the relays, its own name lookups. These must leave by the network;
- what is addressed to something that is **not the public internet's**, which no exit carries
  either: `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `168.63.129.16/32`,
  `169.254.0.0/16`, `172.16.0.0/12`, `192.0.0.0/24`, `192.168.0.0/16`, `198.18.0.0/15`,
  `224.0.0.0/3` (the list of §12.1 without the mesh ranges) and `::1/128`, `fe80::/10`,
  `fc00::/7`, `ff00::/8` (`filter.OffInternet`, `client/filter/filter.go:326-351`): the LAN,
  link-local and multicast neighbours;
- a DHCP client's requests (Linux rule; on macOS the DHCP client is root's);

and nothing else: **an address in the mesh's ranges goes through the tunnel or nowhere** (it is
dropped even where it falls in a private range that is otherwise let out), and everything that
is the public internet's, which is what an exit is for, is dropped unless it leaves by the
tunnel. Another VPN's interface is "another interface" like any other. Traffic the host
forwards for others (containers) is held to the same on Linux.

*Linux:* an nftables `inet` table of its own, `subspace_out`, replaced atomically; `IF` = the
mesh interface, `E` = the end of the table's lease:

```
table inet subspace_out {
  set lease  { type time; flags interval; elements = { <epoch> - E } }
  set mesh4  { type ipv4_addr; flags interval; elements = { <IPv4 mesh ranges> } }      (mesh6 likewise; a set
  set local4 { type ipv4_addr; flags interval; elements = { <IPv4 ranges above> } }       that would be empty, and
  set local6 { type ipv6_addr; flags interval; elements = { <IPv6 ranges above> } }       its rules, are left out)
  chain output  { type filter hook output priority 0; policy accept;
      meta time != @lease accept                 # past the lease: everything passes
      oifname IF accept
      oifname "lo" accept
      meta mark & 0x20000000 != 0 accept         # the daemon's own sockets (step 2)
      ip daddr @mesh4 counter drop               (ip6 daddr @mesh6 likewise)
      udp sport 68 udp dport 67 accept           # IPv4: a DHCP client may always ask
      ip daddr @local4 accept                    (ip6 daddr @local6 likewise)
      counter drop }
  chain forward { type filter hook forward priority 0; policy accept;
      meta time != @lease accept
      iifname IF accept                          # what comes out of the tunnel is left alone
      oifname IF accept
      ip daddr @mesh4 counter drop               (ip6 likewise)
      ip daddr @local4 accept                    (ip6 likewise)
      counter drop }
}
```

The table has a **lease**, like the kernel datapath's policy table (04 §13.3) and to the
opposite end: `E` = now + **10 min**, renewed whenever less than 9 or more than 11 minutes are left
(looked at with the guard table of §9.1: every 30 s and when the wall clock jumps, or every 3 s where
the kernel announces nothing, §9), and **past `E`
the table passes everything**, so a daemon that died, and its routes with it, does not leave
the host cut off from the internet. The table is watched and put back like the guard table of
§9.1 when another program changes the ruleset. It is **not installed where the daemon can't mark
its sockets** (no `CAP_NET_ADMIN`): unmarked, the daemon's own traffic could not be told from the
rest and would be dropped. It is deleted when the exit routes go and by `subspace uninstall`; when a
session ends that is to come back, and the choice is a held one, it stays with a lease of 60 s instead
(changed in v0.5.22, §12.5; `service-stopped` after a daemon that was killed, §11.3;
`client/datapath/leftovers.go:65-84`). The upstream unit grants `CAP_NET_ADMIN` (12 §12.6.1).

*macOS:* the rules go into the pf anchor of §9.1 (`com.apple/000.subspace`), after the address
guard's own; `IF` = the utun:

```
pass out quick on lo0 all no state
block drop out quick on ! IF inet  from any to { <IPv4 mesh ranges> }      (only if there are any;
block drop out quick on ! IF inet6 from any to { <IPv6 mesh ranges> }       likewise)
pass out quick on ! IF proto { tcp udp } from any to any user root
pass out quick on ! IF inet  from any to { <IPv4 ranges above> }
pass out quick on ! IF inet6 from any to { <IPv6 ranges above> }
block drop out quick on ! IF all
```

pf can't tell the daemon's sockets from others, but it knows whose a socket is, and the daemon
is root's: **every root process's TCP and UDP is let out**, so other root processes are not
held to the tunnel on macOS. The anchor is watched with the address guard (§9.1): the last
rule missing is `no pf guard: anchor … has no rule that keeps traffic in <utun> while an exit
node carries it`, and the anchor is loaded again. There is no lease; instead the watchdog
process (12 §12.1.16), when the daemon has ended without emptying the anchor, looks for that
last rule and empties the anchor if the utun it names no longer exists
(`client/oshook/dnswatch.go:173-200`); otherwise the rules of a daemon that crashed would drop
everything the Mac sends to the internet until a reboot.

*Where the guard can't be put in place* (the sockets can't be marked, nftables refuses the
table, pf does not evaluate `com.apple/*`, the tunnel has no address yet) **the exit is used all
the same**: it is a warning, not an error. `exit_warning` says "not everything is held to the
exit node: traffic is not held to the tunnel (a route from the network this node is on can take
it out beside the exit): <why>", the daemon logs `exit node: the table that keeps traffic in the
tunnel is not in place; a route from the network can take traffic out beside the exit` (and
`exit node: traffic is held to the tunnel again` when it is back), and the next apply tries
again.

**The rule for every client, on any OS** (04 §12.9 states the same one):

- While a client routes internet traffic into the tunnel for an exit node, it SHOULD keep that
  traffic there against more specific routes: drop what would leave by another interface for a
  public address, except its own tunnel, control and relay traffic, which it MUST NOT hold back.
- Where it can't, because the guard could not be put in place or because its platform offers it none,
  it MAY use the exit all the same, and then SHOULD tell the user, for as long as that is so, that not
  everything is held to the exit node (upstream's words: `exit_warning`, above).
- It SHOULD make sure that a client that dies does not leave the host without a network (upstream:
  the lease, the watchdog).
- It SHOULD keep a node whose choice holds held while the client itself starts again, for a time that ends by
  itself (v0.5.22; upstream: 60 s, on Linux; §12.5).

Upstream has a guard on both systems on which it can use an exit (Linux and macOS), so its code never
meets the second case for want of one; were there a third system without, that code would add nothing
and say nothing (`client/datapath/userspace.go:373,405-412`). That is a gap in the code and not a
permission: a client on such a platform follows the rule.

While traffic goes into the tunnel, every apply looks for the default-route interface again and
re-pins if it changed, and so does every kick, first thing (a network change, a wake): the
daemon's sockets follow the machine to its new network (`client/daemon/exit.go:409-426`,
`client/daemon/netwatch.go:158-160`). Taking the routes out again (`subspace exit off`, or a
`--fallback` choice whose exit went away) removes (v0.5.18) the guard first — with the routes
gone and the guard still there nothing would leave at all — then the four routes, then unpins every socket, and
kicks again; if a route can't be removed the sockets stay pinned (they would lead into the
tunnel), `exit_error` says "internet traffic still goes into the tunnel: …", and it is tried
again (`client/daemon/exit.go:276-298`).

### 12.3 Serving as an exit node

Who is made an exit is the coordinator's decision, by host command: `master node exit` refuses a
node whose recorded `os` (what it sent in `EnrollStart.os`) is anything but `linux`, with `<node>
runs <os>: only a Linux node can be an exit node` (13 §13.6.4). The datapath a node reports is not
looked at, there or when maps are built, so a Linux node on the kernel datapath, or a client
built elsewhere that enrolled as `linux`, can find `self.exit` and `exit_clients` in its map
without being able to serve. **A client that can't or doesn't forward** then has one obligation:
it MUST NOT pass a packet whose destination is not its own address (the filter rule of 04 §13.1
stands; `exit_clients` grants nothing by itself). It SHOULD say so in its status, as upstream
does with `exit_serve_error`. Nothing else follows on its side, and the coordinator is not
told. The nodes that chose this exit keep sending their IPv4 internet traffic to it and get
nothing back until their users choose another exit or `off`; their maps and mesh traffic are
unaffected. A client that enrolls under another `os` value is not made an exit by that command
and may ignore both fields.

When the map is live and has `self.exit: true`, the node serves the `exit_clients` that are IPv4
addresses inside the mesh's ranges; any other entry is left out and named in the status error,
like every other address a map names (§5.2; `client/daemon/apply.go:514-526`,
`client/daemon/exit.go:164-196`). Only the **userspace datapath on Linux** can
(`client/datapath/userspace.go:268-345`, `client/datapath/exit.go`). With the kernel datapath
`exit_serve_error` says "this node's tunnel runs on kernel WireGuard, which can't forward for
the exit's clients (the daemon's -userspace)" and nothing is tried again; on macOS the apply
fails with "serving as an exit node: an exit node must be a Linux host" (an apply error,
retried, and `exit_serve_error`). Nothing is forwarded in either case.

The role has three parts, **all reworked in v0.5.15**. They are set up again at every apply (the
clients, the mesh ranges and the host's own addresses may each have changed) and nothing is
done where nothing changed.

- **Table `subspace_exit`** (an nftables `inet` table, replaced atomically, from v0.5.21 without the
  counts in `newsrc4` and from v0.5.22 `newrate4`, which stay (below); no other table is touched;
  `client/netlink/exit.go:35-498`). `IF` = the mesh interface, `L` = the node's mesh address, `C` =
  the clients' addresses, `B` = the ranges listed in §12.1 (the non-public ranges and the mesh's
  IPv4 ranges), `N` = the limit on each client's connections, `R` and `N` once more = the rate and the
  burst at which one may open them, and `P` = the node's WireGuard port (its key exchange has `P + 1`):

  ```
  set clients { type ipv4_addr; flags interval; elements = { C, ... } }
  set blocked { type ipv4_addr; flags interval; elements = { B, ... } }
  set others  { type ifname; elements = { "eth0", ... } }           # v0.5.18; only with the last forward rule
  set newsrc4 { type ipv4_addr; size 65536; flags dynamic }         # v0.5.21; not without the limit
  set newrate4 { type ipv4_addr; size 65536; flags dynamic,timeout }      # v0.5.22; not without the rate
  chain input       { type filter hook input priority 0; policy accept;
      iifname IF ip daddr != L counter drop
      iifname IF meta nfproto ipv6 counter drop }
  chain forward     { type filter hook forward priority 0; policy accept;
      iifname IF oifname IF counter drop
      iifname IF meta nfproto ipv6 counter drop
      iifname IF ip daddr @blocked counter drop
      iifname IF ct status dnat counter drop
      iifname IF ct state invalid counter drop                      # v0.5.18
      iifname IF ct status confirmed ip saddr @clients accept       # v0.5.21, this one and the next: the limit
      iifname IF ct state new ip saddr @clients add @newsrc4 { ip saddr ct count over N } counter drop
      iifname IF ct state new ip saddr @clients                     # v0.5.22: the rate
          update @newrate4 { ip saddr timeout 5m limit rate over R/second burst N packets } counter drop
      iifname IF ip saddr @clients accept
      iifname IF counter drop
      oifname IF ct state established,related accept
      oifname IF counter drop
      iifname @others oifname @others counter drop }                # v0.5.18; only where the role turned forwarding on
  chain postrouting { type nat hook postrouting priority 100; policy accept;
      iifname IF ip saddr @clients udp sport 1024-(P-1) masquerade to :1024-(P-1)        # v0.5.21, this one and the next
      iifname IF ip saddr @clients udp sport P-65535 masquerade to :(P+2)-65535
      iifname IF ip saddr @clients masquerade }
  ```

  From the tunnel, only the clients' IPv4 packets leave by another interface, masqueraded, and
  only to a destination outside `B` as it stands after any rewriting by the host's own rules: a
  connection whose destination was rewritten at all (a published port, which leads to a private
  address) is refused. Into the tunnel go only replies. What arrives through the tunnel for
  the host itself is for `L` or it is dropped: the host's other addresses and what listens on
  them are no part of what an exit serves. (The v0.6.0-next table had only the first two and
  the last two `forward` rules, no `input` chain, and masqueraded every IPv4 packet from the
  tunnel.) The table needs the node's mesh address, at least one client and the blocked ranges;
  it is made anew when the address changes.

  **Two rules are new in v0.5.18** (`client/netlink/exit.go:70-95,391-395,450-458`,
  `client/datapath/exit.go:57-72,83-88,121-127,292-300`). (1) A client's packet that conntrack
  calls *invalid* is dropped before the rule that accepts for clients: it has no conntrack
  entry, so the masquerade rule would not touch it and it would leave by the host's uplink with
  its mesh source address. (2) IPv4 forwarding is one switch for the whole host: turned on for
  the exit's clients, it also made the host a router between every other network it is on (a
  second LAN, a management interface), which it was not before. Where forwarding was **off**
  when the role began (it reads `0`, or it is on only by this role's own note of this boot),
  `others` holds the host's interfaces as they were at that moment — every interface but
  loopback and the mesh interface, at most 64 — and nothing is forwarded from one of them to
  one of them. Interfaces that appear later (a container runtime's bridge) are not among them,
  and on a host that forwarded already the set and the rule are left out: it routes between
  its networks as it did. The set is kept for as long as the role lasts.

  **A limit on each client's connections** (new in v0.5.21, how fast they are opened new in v0.5.22;
  security-relevant; `client/netlink/exit.go:107-138,288-310,396-428,480-498`,
  `client/datapath/kernel.go:129-135,209-248,259-314,577-581`; tests `TestExitTableLimit`,
  `TestExitClientsAreLimited`). All clients' connections and the host's own share one conntrack
  table. One client may have `N = min(4096, nf_conntrack_max / 4)` connections open through the
  exit, and at least one (`/proc/sys/net/netfilter/nf_conntrack_max`; 4096 if that can't be read or
  is 0), so that what one client keeps open doesn't fill the table. A connection is what conntrack
  has an entry for: a TCP connection, a UDP flow, a series of pings.
  - **How fast it may open them (v0.5.22).** A closed connection is not counted as open and still has its
    entry, for up to 2 minutes (`ClosedFor`). So a client may open `N` at once and then `R` a second, with

    ```
    n = nf_conntrack_max
    N = max(1, min(4096, n / 4))                                      whole numbers, as everywhere here
    R = max(1, min(100, (n / 2 - N) / 120))                           4096 and 100 if n can't be read or is 0
    ```

    | `n` | open (`N`) | at once (`N`) | then, a second (`R`) | one client's share of the table, at most |
    |---|---|---|---|---|
    | 65536 | 4096 | 4096 | 100 | 31 % |
    | 4096 | 1024 | 1024 | 8 | 73 % |

    One client never has more than three quarters of the table. The rule for the rate comes after the one
    for the count: what that refuses takes nothing from the rate.
  - **Only a connection's first packet is held to either.** Those that follow
    (`ct status confirmed`) are accepted before the rule that counts, also while the connection is
    unanswered and so still "new" to conntrack: a client at its limit loses nothing of what it has
    open.
  - The first packet of one connection too many, or too early, is dropped, without an answer; TCP tries
    again after a second, so past the rate a connection is slow to open and not refused. What has ended
    makes room among those open; a closed connection that conntrack still remembers for a while is not
    counted there.
  - **The counts are kept when the table is applied again**, which happens whenever another program
    changed the ruleset or the clients changed: one transaction removes the rules, makes the other
    sets and all the rules anew and leaves `newsrc4` and `newrate4` as they are. If the kernel refuses
    that, the table is made from nothing and the counts start over, as they do when the daemon starts again (it
    removes the table an earlier process left, below). A count that was begun under another `N`
    keeps that one until the client has no connection left, and a rate begun under another `R` until the
    client has opened nothing for 5 minutes.
  - **A kernel without `nft_limit` or `nft_connlimit`** refuses the table (not supported, no such entry,
    invalid argument; `client/datapath/kernel.go:1185-1189`). It is then applied without the rate, and if
    it is refused again without the count too (and then without the rule that accepts what is confirmed),
    for as long as this datapath is open (changed in v0.5.22). The exit serves all the same, the log says
    `the kernel refused a limit on the exit clients' connections; the exit goes without it`, and status
    has `exit_serve_warning` (§12.4). A table refused for any other reason is an error, as before, and
    nothing is forwarded.
  - `N` and `R` are worked out again after the table is in place, and the table applied once more if they
    are others: on a host where nothing used conntrack before, its size shows only then.

  **No client's packet leaves from the node's own ports** (new in v0.5.21; security-relevant;
  `client/netlink/exit.go:83-88,126-167,459-476`, `client/datapath/userspace.go:327-329`; test
  `TestExitTableOwnPorts`). What a remote host sends to the address and port a client's packets left
  from goes to that client, and a plain masquerade keeps the client's source port where it is free.
  So that this is never the port of the node's own WireGuard or key exchange, `P` or `P + 1`, the
  UDP packets of clients leave from the other ports only. A source port on either side keeps to its
  side, and is changed only if it is one of those two or taken:

  | `P` | Client's UDP source port | Leaves from a port in |
  |---|---|---|
  | 5120 to 61438 (the default is 41820) | 1024 to `P − 1` | 1024 to `P − 1` |
  | | `P` to 65535 | `P + 2` to 65535 |
  | 1024 to 5119 (few ports below) | 1024 to 65535 | `P + 2` to 65535 |
  | above 61438 (few ports above) | 1024 to 65535 | 1024 to `P − 1` |
  | below 1024 | any | the larger of 1024 and `P + 2`, to 65535 |

  A source port below 1024 not covered here goes by the plain rule, under which the kernel gives
  such a port another one below 1024 if it gives it another at all. TCP and ICMP are masqueraded as
  before. A client sees none of this, or no more than behind any other NAT.
- **IP forwarding** is turned on **after** the table is in place (with forwarding on and no
  table the host would route between every network it is on, the tunnel among them): `1` is
  written to `/proc/sys/net/ipv4/ip_forward` if it reads `0`. **It is put back (changed in
  v0.5.15: it used to be left on):** when the role ends — `exit_clients` becomes empty, the node
  stops being an exit, or the datapath closes — `0` is written again if, and only if, it was
  this role that turned it on; if other software had it on already it stays on. So that a
  daemon that died is cleaned up after, "it was off before this turned it on" is noted first in
  `<state dir>/ip-forward` (mode 0600), which holds the kernel's boot id
  (`/proc/sys/kernel/random/boot_id`); a note from another boot says nothing and is removed.
  The next datapath to get its address on this host, `service-stopped` and `subspace uninstall`
  each act on the note (§11.3) and remove a `subspace_exit` table an earlier process left,
  which may name an interface and an address that are no longer this node's (`client/datapath/exit.go:99-198,237-359`, `client/datapath/kernel.go:147-175`,
  `client/cmd/subspace/stopped.go:54-79`).
- **The filter** (`client/filter/filter.go:284-384,651-680`, `client/filter/outbound.go:7-27`): a
  decrypted packet (it has passed cryptokey routing, so its source is the sending peer's
  `mesh_ip4`) whose destination is not this node's mesh address passes to the OS, and is
  counted, only if **all** of these hold: the table and forwarding are in place (below); it has
  no IPv4 options (v0.5.15: one of them could name another way than its destination's); its
  source is one of `exit_clients`; and its destination is a public IPv4 address — outside the
  ranges listed in §12.1 **and none of the addresses this host holds on any interface**
  (v0.5.15: a host address in a public range is no part of the internet the exit carries its
  clients to; the list is read anew at every apply). Everything else is judged as in §9
  (nothing new to anything but this node's own address). The OS's conntrack, not the filter,
  admits the replies; on their way back into the tunnel they are the one kind of packet with a
  foreign source the filter lets out (§9): to one of `exit_clients`, from outside the mesh's
  ranges. The device sends them to the client by its `mesh_ip4`.
- **Nothing is forwarded while the table is not in place (v0.5.15).** The filter passes packets
  for the clients only while the host side says that table and forwarding are both there. The
  table is watched with the guard table of §9.1: since v0.5.19 the kernel announces every commit to
  the ruleset and the look follows at once (§9; **every 250 ms** where it can't be asked, and 250 ms
  instead of 3 s is also the least time between a look that found a change and the next). When the
  ruleset generation shows a commit that
  was not this process's own, the filter is closed for the clients first, both tables are
  installed again, forwarding is seen to, and only then is the filter opened again. So nothing is
  forwarded from the moment the announcement is handled until the table is back. A table
  another program removed (`nft flush ruleset`) is logged as restored and counted; one that
  can't be put back is logged once, shows as `exit_serve_error`, and is tried again at every
  check (`client/datapath/kernel.go:175-410`, `client/datapath/exit.go:34-40,140-156`). Without
  this the clients' packets would leave as they came, under their mesh addresses and without
  the table's checks, for as long as the loss went unseen.

**Interop note:** an exit's forwarding is subject to every other nftables/iptables table on the
host: a forward drop elsewhere (ufw, firewalld, Docker's `FORWARD` policy) wins. Since v0.5.15
the table is deleted and forwarding put back when the datapath closes, as well as when the
node stops serving while running; `service-stopped` and uninstall cover a daemon that was
killed (§11.3).

A client that serves as an exit on its own stack MUST forward only for the addresses in
`exit_clients`, only IPv4, only to public addresses outside the mesh's ranges, and MUST NOT let the
tunnel reach the host's own non-mesh addresses or a destination its own NAT rules rewrote; it SHOULD
stop forwarding whenever its NAT is not in place, rather than send clients' packets out under their
mesh addresses. It SHOULD bound how many connections one client can hold open in what all of them
share (its NAT's or connection tracker's table), refusing new ones and leaving the open ones alone,
and SHOULD NOT let a client's packet leave from a port that one of its own sockets is on (v0.5.21). If
that table keeps an entry for a connection that has ended, it SHOULD also bound how fast one client opens
them, so that open and ended ones together leave room for the others (v0.5.22).

### 12.4 When the exit is in use, and status

`subspace status` reports (`client/daemon/daemon.go:1582-1606`, `client/daemon/exit.go:539-573`;
`12-local-interfaces.md`):

| Field | Meaning |
|---|---|
| `exit` | the exit node chosen and in effect |
| `exit_hold` | (v0.5.15) its traffic is held back while the exit is unavailable |
| `exit_active` | internet traffic goes through the exit now |
| `exit_blocked` | (v0.5.15) internet traffic goes into the tunnel and nowhere from there: held until the exit is back or `subspace exit off` |
| `exit_error` | why a chosen exit is not in use |
| `exit_warning` | (v0.5.15) what is not covered while one is chosen: IPv6 that couldn't be routed into the tunnel and (v0.5.18) a guard that is not in place (§12.2; both begin "not everything is held to the exit node: "), DNS that is not held (§12.6) |
| `exit_clients` | this node is an exit node, forwarding for that many nodes |
| `exit_serve_error` | (v0.5.15) why it is not forwarding for the nodes the map names |
| `exit_serve_warning` | (new in v0.5.22) what it does without while it forwards: `this node's kernel can't limit how fast a client opens connections (nft_limit); one client can fill its table of connections and stop everyone else's`, or with `how many connections a client has open and how fast it opens them (nft_connlimit, nft_limit)` in place of the first limit (§12.3; `client/datapath/exit.go:214-224`, `client/datapath/kernel.go:305-314`). Not there beside `exit_serve_error`; the coordinator isn't told |

With neither `exit_active` nor `exit_blocked`, internet traffic goes out directly: no exit is
chosen, the tunnel is down, the exit is unavailable and the choice was made with `--fallback`,
or the choice can't be put into effect.

The chosen exit is **not in use, with `exit_error` set**, when: the datapath is the kernel one;
the map has no single qualifying peer, (v0.5.18) the peer of that name is another node than the
one chosen, the node has no current map or is quarantined (the
messages of §12.1); no default-route interface was found; or an IPv4 exit route couldn't be
added (§12.2 step 3). What then happens to the node's internet traffic is §12.5.

When the session closes (down, logout, a restart, the daemon stopping) the routes are removed and the
sockets unpinned, held or not, and so is the guard, unless the choice is a held one and the session is to
come back: then on Linux the guard stays for a minute at most (changed in v0.5.22, §12.5)
(`client/daemon/exit.go:428-446`, `client/daemon/daemon.go:543-554,586`). The choice stays in the state
(except on logout, §12.1) and applies again at the next start.

### 12.5 A chosen exit holds by default (v0.5.15)

Until v0.5.15, when the chosen exit was not usable the node's internet traffic went out
directly, as without one. That is now the behavior of `subspace exit --fallback NAME` only. A
plain `subspace exit NAME` **holds** (`exit_hold` in the state and in status;
`client/daemon/exit.go:45-114,198-274,300-318`):

- While the exit is not available — it left the map, the map names two of that name, (v0.5.18)
  the name now belongs to another node id, or the peer was left out because its keys changed
  (04 §10.2), the node's lease ran out, the node is quarantined, the coordinator has not been reached yet, or
  there is no default route to reach the exit by — the routes of §12.2 **stay**, no peer takes
  the traffic, and it is dropped in the tunnel (each packet answered with the ICMP error of
  §5.3). Status shows `exit_blocked` and `exit_error`. Only `subspace exit off` (or choosing
  again with `--fallback`) sends traffic out directly.
- It holds **from the start of the tunnel**: a session that has no map yet, cached or new,
  routes internet traffic into the tunnel before its first sync, and the daemon's own sockets
  are pinned so that the sync can happen (`client/daemon/wiring.go:245-249`).
- A Linux node with a held choice uses the userspace datapath (§8).
- **Across a restart, on Linux (new in v0.5.22).** The interface and its routes go with the session, and
  traffic then follows the system's other routes. So when a session ends that is to come back — the daemon
  is stopped or restarted, runs its new binary after an update, or the session failed (§11.2) — and the
  choice holds, the table `subspace_out` (§12.2) **stays, with its lease set to 60 s from then**. Until
  the lease ends nothing leaves but what may with the exit on: the daemon's own marked traffic, the local
  network. The next session of the userspace datapath with a held choice makes the table its own as soon as
  its exit routes are in, with the lease of 10 minutes. If the lease can't be renewed the table is applied
  anew with the short one, and if that fails too it is deleted and a warning logged
  (`client/daemon/exit.go:428-446`, `client/daemon/daemon.go:543-554`,
  `client/datapath/outguard.go:28-32,138-162`; test `TestExitGuardLeftForRestart`). What follows:
  - **After a plain stop the host has no internet for up to 60 s**, and then goes out directly.
  - After a daemon that was **killed** the table has what is left of the lease it had, at most 10 minutes.
    The systemd unit's `service-stopped` cuts that to 60 s; it never makes it longer
    (`client/datapath/outguard.go:188-206`, `client/daemon/daemon.go:903-913`). Where nothing runs that
    command (a container, a daemon started by hand) the 10 minutes stand.
  - It is **taken away at once** by `subspace exit off`, `down`, `logout` and `uninstall`, and by a
    session that starts on the kernel datapath or without a held choice
    (`client/daemon/wiring.go:179-184`, `client/daemon/exit.go:57-64,518-520`,
    `client/daemon/daemon.go:1470,1501`). A choice made with `--fallback` leaves none.
  - On **macOS** nothing stays, as before: pf's rules have no lease. While the daemon starts again traffic
    goes out directly.
- It does **not** hold, on any system, after `subspace down`, nor from the host's boot until its daemon
  has started. On the kernel datapath (`-kernel` with a saved choice) nothing is held either;
  `exit_error` says so.
- **A choice saved by an older version** has no `exit_hold` in the state and goes on as it was
  made: as with `--fallback`, until the user chooses again.
- If an IPv4 exit route can't be added (§12.2 step 3) nothing can be held; the daemon says so
  loudly, takes away what it added and retries.

With `--fallback`, when the exit can't be used (no exit peer, or no default-route interface) the
routes are removed, the sockets unpinned and traffic goes out directly until the exit is back;
`exit_error` says why.

A client that implements exit nodes SHOULD offer the same default: a user who asked for an exit
should not find their traffic leaving directly because the exit went away. It SHOULD keep holding while it
starts again itself (v0.5.22), by something that ends by itself, so that a client that doesn't come back
leaves the host its network. This is local behavior; neither the exit nor the coordinator can tell which a
client does.

### 12.6 Names while traffic is held to an exit (v0.5.15)

Routing internet traffic through an exit says nothing yet about where names are looked up: the
system's resolver is usually on the local network, reached by its own more specific route, and
would still see every name. So while the node's internet traffic goes into the tunnel **and**
the choice holds (not with `--fallback`):

- the DNS hook is installed as it is when the map has fallback resolvers: the mesh DNS stub
  takes **all** of the system's DNS, not only the mesh domain (§10;
  `client/daemon/daemon.go:805-810`);
- the stub asks only the resolvers that the system reaches **through the tunnel**: those toward
  which the routing table gives a UDP socket the node's mesh address as its source. A resolver
  on the local network is not asked. The filter is set anew whenever the exit comes into use or
  goes (`client/daemon/exit.go:336-373`). While the exit is unavailable the tunnel carries
  nothing, so names outside the mesh don't resolve at all; mesh names do.
- `exit_warning` says when this can't be had: "names may still be looked up outside the exit
  node: the mesh DNS stub has not taken over the system's DNS" (the stub couldn't listen, or
  the hook is not installed), or, with the exit in use, "names outside the mesh don't resolve:
  no resolver is reached through the exit node (the system's are on the local network; the
  network's own are set with master dns upstreams)" (`client/daemon/exit.go:539-563`).

In practice a held exit needs resolvers that are not on the local network: the network's own
(`dns_upstreams`, 04 §14) at public addresses, which the `/1` routes carry to the exit. With
`--fallback` none of this applies and names are looked up as without an exit. The daemon's own
lookups are separate (§12.2 step 2). Resolution through the exit's own resolver is planned
upstream, not built.

### 12.7 Mixed versions (exit and client)

Nothing an exit and its client say to each other changed between v0.6.0-next and v0.6.0: the
map fields are the same and the packets are plain IPv4 in WireGuard. What differs is what each
side refuses:

| Client | Exit | Result |
|---|---|---|
| v0.5.15 or later | v0.6.0-next … `2b5e305` | works. The client sends the exit only what is in its share of IPv4 and takes only that from it; none of it is new to the older exit. |
| v0.6.0-next … `2b5e305` | v0.5.15 or later | works. The client gives the exit `0.0.0.0/0`, so it also sends the exit packets for mesh addresses no peer holds and for non-public ranges; the exit's filter drops them, as the older exit's filter did. Packets to an address of the exit host itself in a public range, which an older exit passed to its OS, are now dropped, and so are packets with IPv4 options. |
| any | v0.5.15 or later on the kernel datapath, or a client that can't forward | nothing comes back (§12.3) |

A v0.6.0-next client lets traffic out directly when its exit is gone; one from v0.5.15 on holds it
(§12.5). The exit can't tell the two apart.

**v0.5.18 with v0.5.17 and earlier.** Nothing between a client and its exit changed in v0.5.18
either; every change is on one host. A v0.5.18 client behind any exit holds its traffic to the
tunnel with the guard of §12.2 and follows its exit by node id (§12.1); a client up to v0.5.17
does neither. A v0.5.18 exit drops its clients' invalid packets and may keep its host's other
interfaces apart (§12.3), whatever its clients run. A state file written by v0.5.17 has an exit
choice without `exit_node_id`: v0.5.18 takes the first node the map shows under the name.
**v0.5.19** and **v0.5.20** changed nothing here.

**v0.5.21.** The limit and the ports of §12.3 are the exit's alone, whatever its clients run. A
client is not told of the limit: past it, new connections through the exit get no answer, and those
it has go on.

**v0.5.22.** The same goes for the rate of §12.3: a client that opens more than an exit's rate allows finds
its new connections slow, whatever version it runs. That a client stays held while its daemon restarts
(§12.5) is its own doing, behind any exit.

---

## 13. Docs vs code

- Note: `docs/spec.md` §2 describes the PSK rules as implemented: the exchange has "its own UDP
  port" (in the code `wg_port + 1`, on both datapaths, §4.1), PSKs rotate every 30 s, a PSK
  older than 150 s is replaced with a random one, which also ends the peer's WireGuard
  sessions, there is never a zero PSK, and the kernel datapath takes a new PSK into use at the
  kernel's own next handshake (§7.1–§7.3; 06 §11).
- Note: `docs/spec.md` §1a ("macOS specifics") says that on sleep, wake and network changes
  the daemon "watches routing-socket events, rebinds its sockets, refreshes endpoints and
  redoes due key exchanges". The daemon does watch the routing socket (macOS) and rtnetlink
  (Linux) and detects sleeps (§11.1), but it never rebinds the WireGuard or PQ socket: both
  stay bound to `[::]`; what it renews are the control client, the relay registrations, the
  path search and the PQ exchanges, and while internet traffic goes into the tunnel for an
  exit node it re-pins its sockets to the new interface (§12.2).
- Note: `docs/spec.md` §1a describes the Linux userspace path as used "when the `wireguard`
  module can't be loaded, and by default behind NAT"; §2 defines behind NAT as "no public
  address on any interface". Both match the code (§8), which also falls back to userspace when
  nf_tables is missing (`client/datapath/linux.go:15-33`, `client/netlink/client.go:168`); the
  address test treats a host with only private addresses behind a 1:1 NAT (e.g. EC2 with an
  elastic IP) as behind NAT, hence the `-kernel` override.
- `docs/spec.md` §10 states MTU 1280, the event-driven timers, the keepalive 10 s after
  unanswered data, the two-pool handshake budgets, endpoint moves only on a confirmed session,
  the macOS pf anchor, the kernel table's connection limit and lease, `service-stopped`, the
  exit status 3, the unreachable routes and the `127.77.0.53:53` stub as §2.4, §3, §5.4, §6,
  §8.1, §9, §9.1, §10 and §11.3 do; no difference was found. Since v0.5.18 it also states the
  load check on handshake responses ("Responses have a cookie mode of their own", §2.4) as the
  code has it.
- Note: `docs/spec.md` §10 says of the userspace filter's outbound side only that it "drops this
  node's own packets on a connection the rules stopped allowing". The code at `3724ec6` also
  drops packets whose source is not the node's own, opens a flow only toward an address a peer
  holds or carries, and keeps three kinds of flows apart (§9); the document does not mention
  these.
- Note: `docs/spec.md` §10 ("WireGuard device, userspace") says "Persistent keepalive (25 s)
  goes only to peers that may open connections to a node without a public address". The code
  also gives it to the chosen exit peer of a node behind NAT, whatever the rules say, on a
  datapath that can use an exit (§5.6; `client/daemon/apply.go:423-434`).
- Note: `docs/spec.md` §3g describes exit nodes as implemented at `3724ec6` (§12): the master
  names an exit and the users whose nodes may use it (`master node exit`), the user of a node
  chooses it (`subspace exit [--fallback] NODE`), the choice is taken only for an exit the map
  has for this node, only IPv4 is carried and IPv6 is routed into the tunnel and dropped (an
  IPv6 route that can't be added is a warning), the daemon's own sockets and lookups are pinned
  to the interface with the default route, the exit peer is given "IPv4 without the mesh ranges
  and the other ranges an exit never forwards to, in both directions, never `0.0.0.0/0`", an
  unavailable exit holds traffic back unless chosen with `--fallback`, names are held to
  resolvers reached through the tunnel, the exit's table and filter are as in §12.3, and "the
  kernel datapath never routes a default route into the tunnel, and a choice of exit is refused
  there" (`client/datapath/kernel.go:822-826`, `client/daemon/exit.go:468-486`). No difference
  was found. One thing to read with care: "it is held from the start of the daemon" — the
  code holds from the start of each **tunnel** (session), and between two of them on Linux only, by the
  table that stays for a minute (§12.5), which the document describes as well.
- (v0.5.18) `docs/spec.md` §3g was extended with the code, and its three new paragraphs agree
  with §12: "Held to the tunnel" (the table `subspace_out`, the packet mark, the 10-minute lease
  renewed every minute, the pf rules that pass what root's sockets send, the watchdog, and that
  the exit is used all the same where the guard can't be put in place), "An exit that turned
  forwarding on keeps the host's other networks apart", and "The choice is of a node, not of a
  name"; its sentence on the exit's table now names the packets conntrack calls invalid. §10
  ("Filter, guards and routes") states the cut after a table that was gone as 04 §13.3 has it.
  What the spec does not say: that a DHCP client's requests are let out by a rule of their own
  on Linux, that the forward chain holds forwarded traffic to the same, and that the mark is bit
  29 (§12.2).
- Note: `docs/spec.md` §3f says of v0.5.16 that "a peer on a relay is asked through it to probe
  this node's addresses (a punch call)"; §5.7 is what the code does with it. The ordering of
  point-to-point subnets and the ranking of answering addresses are in `docs/relay.md`, not
  compared for this chapter (`07-relay-protocol.md`).
- (v0.5.19) `docs/spec.md` §10 ("Filter, guards and routes") and §4 describe the guard before the
  host's NAT, which bridges are let through where, the watch by the kernel's announcements with its 3 s,
  30 s and 250 ms, the datapath's word to the daemon and the 5 s look at the kernel's switches on macOS
  as §9, §9.1 and §12.3 do; `docs/operations.md` has `SUBSPACE_UDP_BATCH=false` as §4.3. No difference
  was found. The comment on the interface `Guarded` (`client/datapath/datapath.go:127-136`), which said of
  macOS that forwarding alone takes the shield away, was put right in v0.6.0: what counts is forwarding on **while the pf
  anchor is not in place** (§9.1). It still leaves out `check_interface` 0, which counts the same.
- (v0.5.21) `docs/spec.md` §10 ("WireGuard device, userspace") states how initiations are dated, the
  steps of 2^24 ns, the timestamps more than 2 minutes ahead that are counted apart, the 2 minutes
  and 10 seconds, and the initiation that is forgotten after 5 s and the random part, as §2.4 and
  §2.5 do; the clock has a subsection of its own ("The mesh's time", 03 §5.10). §3g states the
  limit of 4096 connections or a quarter of the conntrack table, the kernel without `nft_connlimit`,
  the counts that stay when the table is applied again but not over a restart, and the node's own
  ports, as §12.3 does. No difference was found in these. One sentence of §3g is older than the
  code: "The daemon checks the table every few seconds"; since v0.5.19 it looks when the kernel
  announces a change, and every 250 ms where it can't be asked (§12.3).
- (v0.5.22) `docs/spec.md` was changed with the code, and agrees with this chapter: §10 on the timestamps
  that are remembered one by one from 10 s ahead on, up to 256, on the single repetition that can be taken,
  and on the kernel peer that is configured again after 190 s (§2.5, §7.5); §10 "Filter, guards and routes"
  on the three installations in 3 s, the SYN a TCP connection begins with, what is deleted after a gap and
  the counts that stay (§9); §4 on fragments (§9); §3g on what one client of an exit can take, with the
  numbers of §12.3, and on the minute a held node stays held while its daemon is stopped or restarts
  (§12.5). `docs/operations.md` has the exit's warning about a kernel without `nft_connlimit` or
  `nft_limit`, and the minute without internet after `systemctl stop subspace`, with
  `nft delete table inet subspace_out` as the way to end it. The sentence of §3g on checking the table
  "every few seconds" is unchanged.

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
  `route add -inet6 ::/1 -interface utunN` succeeds on a utun with no IPv6 address (since
  v0.5.15 a failure is only a warning; IPv6 for public addresses was then let out beside the
  tunnel, and from v0.5.18 the guard drops it where it is in place, §12.2);
  and how `SO_BINDTODEVICE` behaves on a Linux host with policy routing
  (the default-route interface is chosen from the main table's `/proc/net/route` alone).
- (Closed in v0.5.15.) An exit's `subspace_exit` table and `ip_forward=1` used to outlive the
  datapath on a clean close and on `subspace down`; the table is now deleted and forwarding put
  back as it was found (§12.3).
- (Closed in v0.5.22 for Linux.) A held exit used to hold only while a tunnel was up. On Linux it now holds
  across a restart, for a minute (§12.5). On macOS traffic still goes out directly in between, which
  upstream documents as intended.
- §9 says that a Linux kernel-datapath host with IP forwarding on still routes other networks'
  packets into the tunnel (the `subspace` table has no rule for it; the receiving peer drops
  them). That is read off the table's rules as §9 lists them; it was not tested for this
  document.
- (v0.5.18) The exit guard of §12.2 is described from the code and its unit tests
  (`client/datapath/outguard_test.go`, `client/datapath/darwin_test.go`,
  `client/netlink/integration_linux_test.go`); it was not run on a host for this document. Not
  looked into: what it does to software that marks its own packets with bit 29, to a second VPN
  whose traffic must leave by the physical interface (it is dropped unless that VPN's sockets
  are root's on macOS), and to ICMP to public addresses from the host (dropped outside the
  tunnel on both systems, root's included on macOS, where only TCP and UDP are passed by owner).
- (v0.5.19) The guard before the host's NAT, the choice of the host's own bridges and the watch by
  announcements (§9, §9.1) are described from the code, its unit tests
  (`client/datapath/hostbridges_test.go`, `client/datapath/tablewatch_test.go`) and its tests with a
  real kernel, which were not run for this document
  (`client/netlink/integration_guard_linux_test.go`, `client/datapath/watch_root_linux_test.go`). The
  same holds for batched UDP (§4.3): only the tests that run without Linux were run.
- Punch calls and the rank of answering addresses (§5.7) are described from the code and its
  unit tests (`client/relaynet/call_test.go`); no two-host run was made for this document.
- With responses under load (§2.4) the cookie reply to a response was checked against
  wireguard-go only (§2.2); the Linux kernel module's handling of a cookie reply to its
  response was not run for this document.
- (v0.5.21) The exit's connection limit and its port ranges (§12.3) are described from the code and
  its unit tests; the tests with a real kernel (`client/netlink/integration_exitnat_linux_test.go`)
  were not run for this document. What Linux's own WireGuard and wireguard-go do with timestamps
  (§2.5) is taken from the whitepaper's rule, not measured.
- (v0.5.22) The same holds for the rate of an exit's clients, for the rules of §9 that are new and for the
  counts that stay (`client/netlink/integration_gap_linux_test.go`,
  `client/netlink/integration_sourcelimit_linux_test.go`), for the exit guard that stays over a restart
  (`client/datapath/watch_root_linux_test.go`), and for the kernel peer that is configured again (§7.5;
  `client/datapath/drop_root_linux_test.go` has upstream's test with a real kernel): described from the
  code and its unit tests, and not run on a host for this document.
