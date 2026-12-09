<!-- SPDX-License-Identifier: BSD-2-Clause -->

# 07 — Relay protocol (relayproto, node ↔ relay, node ↔ node punching, path selection)

Release: subspace **v0.5.7** (commit a622154). Copyright (c) 2026, Mirae Research.

This document is the wire contract between a **client** (`subspace` daemon) and a **relay**
(`relay serve`), and between two clients for hole punching. It also specifies the client's path
selection, since relay behaviour (freshness windows, status codes) only works with a client that
follows it. The coordinator side (relay tranche, enrollment, `POST /api/v1/relay/sync`, tickets
in the network map) is in `08-relay-coordinator.md`.

Sources (relative to the snapshot root): `core/relayproto/relayproto.go`, `core/api/api.go`,
`relay/engine/{engine,limit,usage,sync}.go`, `relay/cmd/relay/main.go`, `client/relaynet/
{relaynet,paths,magicsock,forwarder}.go`, `client/daemon/daemon.go`, `server/coord/netmap.go`,
`server/ca/ca.go`. Tests: `core/relayproto/relayproto_test.go`, `relay/engine/{engine,budget,
revoke}_test.go`, `client/relaynet/{frames,magicsock,paths,relaynet}_test.go`. Deterministic
frame vectors: [`vectors/relayproto/`](vectors/relayproto/) (§16).

**v0.3.x changed this protocol incompatibly** (upstream findings #17, #18, #19 and the punch key
leak): the wire version is now **2** (`"SR" 0x02`), every UDP frame between node and relay carries
a counter and a session MAC in **both** directions, punch probes are authenticated, and frames that
fail authentication are dropped without an answer. Version-1 (v0.2.x) nodes and relays and
version-2 (v0.3.x) ones ignore each other's frames entirely (§13).

**v0.5.7 changes no frame and nothing a relay does.** `core/relayproto` and `relay/engine` are
the code of v0.5.6, and the vectors of §16 are unchanged. What changed is the client
(`client/relaynet`, upstream commit 48d5d25, findings #34 and #35), in what it believes of a
relay and in what it does when a relay fails it:

- a `NotRegistered` or `Denied` Status is applied only for a current peer to which the client
  sent a frame through that relay in the last 10 s, and the per-destination state a relay can
  create is pruned and capped at 4096 entries (§7.1);
- frames for a relay's TLS stream go through a queue of 256 frames and a writer; a full queue
  drops the frame, and sending never waits for the relay (§11.3);
- a failed or timed-out stream write, and a `BadSession`, drop the registration at once; a
  relay whose stream timed out a write is tried after all others for 1 to 15 minutes (§11.7);
- a relay that gives one peer no handshake although packets went to it is passed over for that
  peer for 10 minutes to 1 hour, and the next relay gets its turn (§11.8);
- direct candidates are built from the map endpoints the client can use (§11.1).

A relay sees the same frames as from a v0.5.6 client. It can notice only that a v0.5.7 client
leaves sooner (and without a TLS close_notify) when the relay stops reading its stream, and
comes back to it later (§11.7).

---

## 1. Overview (informative)

- A relay is an enrolled node of the built-in `relay` tranche. It has a node identity certificate
  `<name>.relay.<mesh_domain>` and is **not** a mesh peer (no mesh IP, no WireGuard peers).
- Each client keeps one **mutually authenticated TLS connection** to every relay in its network
  map. The first message on that connection is a JSON **registration** carrying the client's
  coordinator-signed **ticket bundle**; the relay answers with a **session id** and a **session
  MAC key**.
- Data then flows either over **UDP** or, when UDP does not work, over the same **TLS stream**.
  Over UDP every frame in either direction (Bind, Keepalive, Data node → relay; Deliver, Status
  relay → node) carries a per-session, per-direction **counter** and a **MAC** with the session
  key, checked against a sliding **replay window**. On the TLS stream frames carry neither: TLS
  already authenticates the hop.
- The relay forwards only **opaque** payloads on two channels: WireGuard datagrams (channel 1) and
  PQ PSK exchange messages (channel 2, framing in `06-pq-psk.md`). Both are also authenticated end
  to end.
- The relay answers unauthenticated **Echo** requests (STUN-like, padded so the reply is never
  larger than the request) so clients learn their public UDP mapping, and enforces a **daily
  egress cap**, a **per-node share** of it and a **per-node rate**.
- Clients punch holes to each other with **Punch/PunchAck** frames sent directly between nodes
  (never via the relay), MAC'd with a key derived from the two peers' WireGuard keys.

All relayproto UDP datagrams and stream frames start with the 3-byte magic `"SR" 0x02`, which
cannot be confused with a WireGuard message (first byte 1..4) or a PQ exchange frame (`"SQ"`), so
all three share one UDP socket (`core/relayproto/relayproto.go:16-18,34-38`, test
`TestDistinctFromOtherProtocols`).

---

## 2. Constants

| Name | Value | Meaning | Source |
|---|---|---|---|
| `Magic` | `0x53 0x52 0x02` (`"SR"`, version 2) | starts every frame | `relayproto.go:38` |
| header length | 4 | magic (3) + type (1) | `relayproto.go:73` |
| `KeyLen` | 32 | WireGuard (X25519) public key | `relayproto.go:68` |
| `SessionLen` | 16 | session id | `relayproto.go:69` |
| `MACLen` | 16 | truncated HMAC-SHA-256 | `relayproto.go:70` |
| `TxIDLen` | 12 | echo/punch transaction id | `relayproto.go:71` |
| `CounterLen` | 8 | frame counter (uint64 BE) | `relayproto.go:72` |
| `echoPad` | 19 | zero bytes padding an Echo to the largest EchoReply | `relayproto.go:100` |
| `replayBits` | 1024 | replay window size (counters) | `relayproto.go:250` |
| `MaxPayload` | 1500 | max forwarded payload bytes | `relayproto.go:76` |
| `MaxStreamFrame` | 4096 | max stream frame (after registration) | `relayproto.go:480` |
| `maxRegisterFrame` (relay) | 65535 | max registration message | `relay/engine/engine.go:50` |
| session MAC key length | 32 | random bytes | `engine.go:407,414`, `relaynet.go:386` |
| `BindFresh` (relay) | 60 s | a UDP binding is used this long after its last accepted Bind/Keepalive | `engine.go:41` |
| `handshakeTimeout` (relay) | 3 s | TCP accept → TLS handshake done | `engine.go:44` |
| `registerTimeout` (relay) | 5 s | handshake done → registration read and reply written | `engine.go:45` |
| `streamQueue` (relay) | 512 frames | per-connection delivery backlog | `engine.go:53` |
| `writeTimeout` (relay) | 10 s | per stream write | `engine.go:54` |
| `maxPreHandshake` / `maxPerSource` (relay) | 256 / 8 | connections before the handshake completes: total / per source (IPv4 address or IPv6 /64); at the total the oldest gives way (since v0.5.6, §5.1) | `engine.go:60-65` |
| `maxConns` / `maxConnsPerNode` (relay) | 4096 / 4 | connections with a verified node certificate: total / per node id | `engine.go:58-59` |
| `DefaultNodeShare` (relay) | 0.25 | part of the daily cap one node may use (env `RELAY_NODE_SHARE`) | `engine.go:68` |
| `DefaultNodeRate` (relay) | 12 500 000 B/s | egress one node may cause (100 Mbit/s); bucket `max(2 000 000, rate/4)` = 3 125 000 B | `engine.go:71-72,174` |
| `sourceRate`/`sourceBurst` (relay) | 20 000/s, 20 000 | UDP datagrams per source (IPv4 address or IPv6 /64), before any MAC | `engine.go:77` |
| `echoRate`/`echoBurst` (relay) | 10/s, 20 | Echo answers per source | `engine.go:78` |
| `statusRate`/`statusBurst` (relay) | 20/s, 20 | UDP Status frames per node | `engine.go:80` |
| `maxLimited` (relay) | 65 536 | buckets per limiter table | `engine.go:82` |
| relay maintenance tick | 5 s | sweep expired registrations + flush usage | `engine.go:355` |
| UDP receive buffer (relay) | 2048 bytes | longer datagrams are truncated (and then fail the MAC); the longest valid frame is 1577 | `engine.go:701` |
| `keepaliveEvery` (client) | 20 s | Bind + Echo to every relay | `relaynet.go:38` |
| `udpFresh` (client) | 60 s | UDP path usable this long after an EchoReply | `relaynet.go:39` |
| `dialTimeout` (client) | 10 s | resolve+dial+TLS; also registration deadline | `relaynet.go:40` |
| reconnect backoff (client) | 2 s doubling to `maxBackoff` 60 s, reset to 2 s after any session that registered | per relay object | `relaynet.go:41,300-320` |
| `unreachableFor` (client) | 5 s | after a NotRegistered/Denied that the client applies for a dst (§7.1) | `relaynet.go:42` |
| `statusWindow` (client) | 10 s | **new in v0.5.7:** a NotRegistered/Denied is applied only for a dst a frame went to through that relay this recently (§7.1) | `relaynet.go:46` |
| `maxTracked` (client) | 4096 | **new in v0.5.7:** per relay, dsts marked unreachable, and dsts remembered as sent to (§7.1) | `relaynet.go:47` |
| `maxExhausted` (client) | 25 h | upper bound on a LimitReached exclusion | `relaynet.go:50` |
| `sendQueue` (client) | 256 frames | **new in v0.5.7:** frames waiting for one TLS connection's writer; more are dropped (§11.3) | `relaynet.go:53` |
| `stallHold` / `maxStallHold` / `stallForget` (client) | 1 min / 15 min / 1 h | **new in v0.5.7:** how long a relay whose stream timed out a write sorts after the others: first hold / longest hold / time without a timeout after which the hold starts over (§11.7) | `relaynet.go:57-59` |
| re-register lead (client) | 30 s | before `RelayRegistered.Expires` | `relaynet.go:492` |
| re-register retry (client) | 5 s | after a failed re-registration, while the old one serves | `relaynet.go:516` |
| stream write deadline (client), `writeTimeout` | 5 s | per frame written to the TLS stream; since v0.5.7 by the connection's writer, not by the sender (§11.3) | `relaynet.go:64,432` |
| `handshakeLive` (client) | 150 s | a WG handshake this recent = path works | `paths.go:20` |
| `tryDirectFor` (client) | 5 s | per direct candidate | `paths.go:21` |
| `tryRelayFor` (client) | 15 s | on one relay before the next relay is tried (v0.5.7, §11.8) or direct is retried | `paths.go:22` |
| `maxDirectTries` (client) | 4 | candidates kept per peer | `paths.go:23` |
| `punchHold` (client) | 15 s | relayed packets keep a fresh punched endpoint | `paths.go:24` |
| `relayAvoidFor` / `maxRelayAvoid` (client) | 10 min / 1 h | **new in v0.5.7:** how long a relay that gave a peer no handshake is passed over for that peer: first time / longest (§11.8) | `paths.go:28-29` |
| path evaluation tick (client) | 1 s | `pathLoop` | `daemon.go:1445` |
| punch probe interval (client) | > 30 s since last round | userspace only | `daemon.go:1463` |
| probe/echo bookkeeping expiry | 30 s (probes), 20 s (echoes) | | `magicsock.go:192`, `relaynet.go:589-593` |
| per-destination state pruning (client) | every 20 s, and when a table is full | **new in v0.5.7** (§7.1) | `relaynet.go:595-599,736-747` |

Default listen ports (relay): UDP `:41900`, TLS `:443` (`relay/cmd/relay/main.go:198-199`).

---

## 3. Frame formats

All multi-byte integers are **big-endian**. Offsets are from the start of the frame (the first
magic byte). In every table, bytes 0..3 are the common header:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 1 | magic[0] | `0x53` (`'S'`) |
| 1 | 1 | magic[1] | `0x52` (`'R'`) |
| 2 | 1 | magic[2] (version) | `0x02` |
| 3 | 1 | type | see §3.1 |

`IsFrame(b)` is true iff `len(b) > 4` and bytes 0..2 equal the magic (`relayproto.go:82-84`); a
4-byte frame (header only) is **not** a frame, and neither is any frame with version byte `0x01`
(v0.2.x).

### 3.1 Frame types

| Type | Name | Direction | Transport | Authenticated by |
|---|---|---|---|---|
| `0x01` | Echo | node → relay | UDP | nothing |
| `0x02` | EchoReply | relay → node | UDP | nothing (matched by txid) |
| `0x10` | Bind | node → relay | UDP | counter + session MAC |
| `0x11` | Keepalive | node → relay | UDP | counter + session MAC |
| `0x20` | Data | node → relay | UDP (session + counter + MAC) or TLS stream (none) | MAC on UDP; TLS on stream |
| `0x21` | Deliver | relay → node | UDP (counter + MAC) or TLS stream (none) | MAC with the **receiving** node's session key on UDP; TLS on stream |
| `0x22` | Status | relay → node | UDP (counter + MAC) or TLS stream (none) | as Deliver |
| `0x30` | Punch | node → node | UDP | punch MAC (§3.10) |
| `0x31` | PunchAck | node → node | UDP | punch MAC (§3.10) |

Channels (Data/Deliver): `0x01` = WireGuard datagram, `0x02` = PQ exchange message
(`relayproto.go:54-57`). Any other channel value makes a Data frame malformed.

Status codes (`relayproto.go:60-65`): `1` LimitReached, `2` NotRegistered, `3` Denied,
`4` BadSession (semantics in §7).

### 3.2 Address encoding (`AddrPort`)

Used in EchoReply and PunchAck (`relayproto.go:490-526`):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | family: `4` or `6` |
| 1 | 4 or 16 | address bytes |
| 5 or 17 | 2 | port (uint16 BE) |

Total 7 bytes (IPv4) or 19 bytes (IPv6). The writer MUST unmap IPv4-mapped IPv6 addresses
(`::ffff:a.b.c.d`) and encode them as family 4. Any family byte other than 4/6, or a short
buffer, is malformed. The EchoReply parser ignores trailing bytes after the address; the PunchAck
parser requires the address to end exactly where the MAC begins.

### 3.3 MAC

`MAC(key, msg) = HMAC-SHA-256(key, msg)[0:16]` (`relayproto.go:146-150`). For a sealed frame,
`msg` is **every byte before the MAC**, including magic, type and counter. The MAC is appended as
the last 16 bytes. Verification MUST be constant-time (`hmac.Equal`, `relayproto.go:205-211`).
For node ↔ relay frames `key` is the 32-byte session MAC key from `RelayRegistered.key`; for
punch frames it is the pair's punch key (§3.10).

### 3.4 Echo (`0x01`) — exactly 35 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (random) |
| 16 | 19 | zero padding (`echoPad`); the relay does not check the padding's content |

A relay MUST ignore an Echo whose length is not exactly 35 (`relayproto.go:103-121`). The padding
makes the Echo as large as the largest EchoReply, so a spoofed Echo cannot be amplified.

### 3.5 EchoReply (`0x02`) — 23 (IPv4) or 35 (IPv6) bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (copied from the Echo) |
| 16 | 7 / 19 | observed source `AddrPort` of the Echo, as the relay saw it (§3.2) |

Parser requires `len ≥ 16` and a valid address (`relayproto.go:124-131`). EchoReply has no MAC.

### 3.6 Bind (`0x10`) and Keepalive (`0x11`) — exactly 44 bytes

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay) |
| 28 | 16 | MAC over bytes 0..27 |

(`relayproto.go:154-168`.) The relay requires the length to be exactly 44 (`engine.go:752`).

### 3.7 Data (`0x20`)

UDP form (session-authenticated), 77..1577 bytes:

| Offset | Size | Field |
|---|---|---|
| 4 | 16 | session id |
| 20 | 8 | counter (node → relay) |
| 28 | 32 | dst: destination's WireGuard public key |
| 60 | 1 | channel (1 or 2) |
| 61 | n (0..1500) | payload |
| 61+n | 16 | MAC over bytes 0..60+n |

TLS-stream form (no session id, no counter, no MAC), 37..1537 bytes:

| Offset | Size | Field |
|---|---|---|
| 4 | 32 | dst |
| 36 | 1 | channel |
| 37 | n (0..1500) | payload |

`SessionOf` (`relayproto.go:191-202`) reads session id and counter of a UDP Bind/Keepalive/Data of
at least 44 bytes; `ParseData` (`relayproto.go:222-244`) rejects: wrong type; (UDP) body shorter
than 40 (session + counter + MAC); body shorter than 33 after stripping; payload longer than 1500;
channel not 1/2. A zero-length payload is valid. The builder (`Data(..., key=nil, ...)`) emits the
stream form; there is no flag in the frame saying which form it is — the transport decides.

### 3.8 Deliver (`0x21`)

UDP form (authenticated for the receiving node), 61..1561 bytes:

| Offset | Size | Field |
|---|---|---|
| 4 | 8 | counter (relay → node) |
| 12 | 32 | src: sender's WireGuard public key (the key from the sender's tickets) |
| 44 | 1 | channel (copied from the Data frame) |
| 45 | n (0..1500) | payload (copied verbatim) |
| 45+n | 16 | MAC over bytes 0..44+n, keyed with the **destination** node's session key |

TLS-stream form, 37..1537 bytes: `src` (32) at offset 4, channel at 36, payload at 37; no counter,
no MAC.

The client parser (`relayproto.go:326-364`) on UDP requires `len ≥ 4 + 8 + 16`, a valid MAC, then
body `≥ 33` and payload ≤ 1500; on the stream it requires body `≥ 33` and payload ≤ 1500. It does
**not** validate the channel; the daemon ignores channels other than 1/2 (`daemon.go:1395-1406`).

### 3.9 Status (`0x22`)

UDP form, exactly 69 bytes; stream form, exactly 45 bytes:

| Offset (UDP) | Offset (stream) | Size | Field |
|---|---|---|---|
| 4 | — | 8 | counter (relay → node) |
| 12 | 4 | 1 | code (1..4) |
| 13 | 5 | 32 | dst the refused Data frame was for |
| 45 | 37 | 8 | resume_at: uint64 BE Unix seconds; `0` = none |
| 53 | — | 16 | MAC over bytes 0..52 (receiving node's session key) |

(`relayproto.go:368-398`.) A parser MUST require the body (after counter and MAC on UDP) to be
exactly 41 bytes. The v0.5.7 parser treats a `resume_at` of 0 **or ≥ 2⁶²** as "none"
(`relayproto.go:394-396`).

### 3.10 Punch (`0x30`) — exactly 64 bytes; PunchAck (`0x31`) — 39 or 51 bytes

```
punch_key = HKDF-SHA256(ikm  = X25519(own WireGuard private key, peer WireGuard public key),
                        salt = min(WG_a, WG_b) ‖ max(WG_a, WG_b),   # the two public keys, bytewise order
                        info = "subspace-punch",                   # 14 bytes
                        L    = 32)
```

(`relayproto.go:415-437`.) Both peers derive the same key; `PunchKey` fails (and the peer is
neither probed nor answered) if the X25519 result is all zero (low-order key).

Punch:

| Offset | Size | Field |
|---|---|---|
| 4 | 32 | from: the sender's WireGuard public key |
| 36 | 12 | txid (random) |
| 48 | 16 | MAC over bytes 0..47 with `punch_key` |

PunchAck:

| Offset | Size | Field |
|---|---|---|
| 4 | 12 | txid (copied from the Punch) |
| 16 | 7 / 19 | observed source `AddrPort` of the Punch (§3.2) |
| 23 / 35 | 16 | MAC over all preceding bytes with `punch_key` |

(`relayproto.go:400-475`.) `ParsePunch` requires exactly 64 bytes; `ParsePunchAck` requires
`len ≥ 32` and the address to fill the space before the MAC exactly. A PunchAck names **no key**
(the prober knows whom it probed from the txid) and is never larger than the Punch. Compared with
v0.2.x, Punch gained the MAC and PunchAck lost the responder's key.

### 3.11 TLS stream framing

On the TLS connection every message — the JSON registration, the JSON reply, and every relayproto
frame afterwards — is framed as:

| Offset | Size | Field |
|---|---|---|
| 0 | 2 | length L (uint16 BE) of what follows |
| 2 | L | message |

(`relayproto.go:483-486`.) `L = 0` is invalid. Limits:

- registration request (node → relay): the relay accepts `1 ≤ L ≤ 65535` (`engine.go:50,570`);
- every later frame in **either direction**: `1 ≤ L ≤ 4096` (`MaxStreamFrame`). The relay
  (`engine.go:599`) and client (`relaynet.go:503-507,538-550`) treat a violation as fatal and close the
  connection. The client also reads the **registration reply** with the 4096 limit
  (`relaynet.go:376`).

**Interop note:** the v0.5.7 client still writes the length as `uint16(len(b))` without checking
(`relayproto.go:484`). A registration over 65535 bytes (roughly 1000 peers: each ticket dst costs
about 63 bytes after double base64) silently produces a corrupt frame. Implementations SHOULD
refuse to send a registration larger than 65535 bytes rather than truncate.

### 3.12 Counters and the replay window

Node ↔ relay UDP frames carry a **counter** (`u64` BE) per session and per direction
(`relayproto.go:133-143,295-305`):

- **node → relay** (Bind, Keepalive, Data): the client keeps one counter per registration, set to
  0 when the registration is installed and incremented before each frame, so the first UDP frame
  of a registration carries 1 (normally the Bind sent right after registering). Bind/Keepalive and Data share it
  (`relaynet.go:400,553-567,780-793`).
- **relay → node** (Deliver, Status over UDP): the relay keeps one counter per registration
  (`reg.tx`), incremented for each Deliver or Status it sends to that node over UDP
  (`engine.go:149,775-778,832-836`); the first frame carries 1.

A receiver MUST verify the MAC **first** and only then pass the counter to a sliding window of
1024 (`Replay.Accept`, `relayproto.go:263-290`, modelled on RFC 6479 / WireGuard):

```
accept(ctr):
    if ctr == 0: reject
    if ctr > last:  clear the bits for (last, ctr] (all of them if ctr − last ≥ 1024); last = ctr
    elif last − ctr ≥ 1024: reject                 # too old
    if bit[ctr mod 1024] set: reject                # seen
    set bit[ctr mod 1024]; accept
```

Counters are therefore accepted out of order within 1023 of the highest seen, at most once each.
Example (vector §16): after 1, 5, 3, 2000 the window accepts 977 but not 976. The window is
per registration on both sides (a new registration starts a new window,
`relaynet.go:400,693-700`). Counter 0 and wrapped counters are never used (2⁶⁴ frames).

**The last counter (fixed in v0.5.4).** The window is defined for every counter from 1 to
2⁶⁴−1, and a receiver, relay or client, MUST treat the largest like any other: `accept(2⁶⁴−1)`
returns, accepts that counter once, and leaves every unseen counter within 1023 below it
acceptable once. An implementation that walks `(last, ctr]` with a 64-bit variable has to end
the walk on reaching `ctr`, not on passing it: nothing is greater than 2⁶⁴−1, and the variable
wraps to 0 instead (`relayproto.go:271-278`). Vector (upstream `TestReplayLastCounter`,
`relayproto_test.go:220-241`): a fresh window accepts 2⁶⁴−6, then 2⁶⁴−4, then 2⁶⁴−1; rejects
each of the three when offered again; then accepts 2⁶⁴−5, 2⁶⁴−3 and 2⁶⁴−2; the highest
counter it has seen is 2⁶⁴−1.

**Interop note (relays and clients from v0.3.x to v0.5.3):** their `accept` never returns
when it is given counter 2⁶⁴−1 while the highest counter seen so far is within 1023 below it
(2⁶⁴−1024 … 2⁶⁴−2). (From any lower position the window is cleared without a walk, and
2⁶⁴−1 is accepted normally.) The window is consulted only after the MAC, so it takes two
frames with a valid session MAC, for instance two Keepalives with counters 2⁶⁴−2 and 2⁶⁴−1:
any node registered with a relay can send them to it, and a relay can send the equivalent
Deliver or Status frames to any node registered with it. Such a relay handles the frame on
its only UDP-reading goroutine while holding the relay's lock (`engine.go:696-712,787-810`),
so it stops serving **every** node until it is restarted; such a client handles it in the
goroutine that reads the socket the frame arrived on, which on the userspace datapath is
the WireGuard socket (`magicsock.go:143-146`, `relaynet.go:607-634,693-700`), so the node
stops receiving until its daemon is restarted (upstream commit 03b1c92). Consequences for a
compatible implementation:

- A sender MUST number its frames as above (from 1, plus one per frame); it then never comes
  near 2⁶⁴−1. A sender that chose counters some other way, which the window would otherwise
  tolerate, MUST NOT send counter 2⁶⁴−1 to a relay or client older than v0.5.4.
- Nothing on the wire tells a peer on v0.5.4 or later from an older one here. An operator removes the
  exposure of a relay by upgrading that relay, and of a client (toward its relays) by
  upgrading that client; neither depends on the other side being upgraded.

---

## 4. UDP vs stream: what may be sent where

| Frame | Over UDP | Over the TLS stream |
|---|---|---|
| Echo / EchoReply | yes | no (relay ignores non-Data on the stream) |
| Bind / Keepalive | yes | no |
| Data | UDP form (§3.7) | stream form (§3.7) |
| Deliver | UDP form, to the dst's bound UDP address | stream form |
| Status | UDP form, to the source address of the refused datagram | stream form, for Data received on the stream |
| Punch / PunchAck | node ↔ node only | no |

A relay MUST ignore every node→relay stream frame that is not a well-formed stream-form Data
frame (`engine.go:598-609`), without closing the connection. A relay MUST silently ignore UDP
datagrams that are not frames, whose type it does not handle, or that fail authentication
(`engine.go:723-785`). A client MUST drop UDP Deliver/Status frames that fail the MAC or the
replay window (`relaynet.go:654-700`).

---

## 5. TLS connection and registration

### 5.1 TLS

- Transport: TCP to the relay's `tls` endpoint (`api.RelayEndpoint{transport:"tls"}`).
- **TLS 1.3 only** on both sides (`engine.go:205`, `relaynet.go:350`).
- Relay server certificate: its node identity certificate chain (leaf + relay-tranche
  intermediate). The client MUST verify it against the **pinned mesh root** (from enrollment) as
  the only root and MUST verify the DNS name equals `api.Relay.identity`
  (`<name>.relay.<mesh_domain>`). **New in v0.3.x:** the client then refuses the connection if the
  relay leaf's serial (lower-case hex, no leading zeros) is in the current map's
  `revoked_serials` (`relaynet.go:349-360`, `daemon.go:1378-1385`; test `TestRevokedRelayRefused`).
  Standard Go verification also requires the serverAuth EKU (see `01-pki.md`).
- Client certificate: the node identity certificate chain (leaf + tranche intermediate)
  (`daemon.go:1386-1394`). The relay MUST require it and verify it against its pinned root only
  (`tls.RequireAndVerifyClientCert`, `ClientCAs` = root; `engine.go:203-215`), which in Go also
  requires the clientAuth EKU. The relay then extracts the identity with `api.ParseIdentity`
  (subject `O=subspace node`, `serialNumber` = node id, `OU=owner=…`, `OU=tranche=…`;
  `core/api/api.go:405-421`). If that fails the relay closes the connection **without any
  reply** (`engine.go:555-563`).
- Revocation (**new in v0.3.x**): the relay refuses a registration whose client certificate serial
  is in the `revoked_serials` it got from the coordinator (`08` §4.3) with `certificate revoked`
  (§5.3 check 7), and drops live registrations whose serial becomes revoked (§5.5). It still does
  not consult node status or the certificate's tranche; beyond revocation it relies on ticket
  validity and the denylist (§5.3, `08` §6). Any non-revoked node certificate chaining to the root
  (including another relay's) can open a connection; it can register only with tickets whose
  `src_node` is its own node id.
- **Connection budgets (relay, new in v0.3.x, upstream finding #18;** `engine.go:438-542`,
  tests `TestPreHandshakeBudget`, `TestConnectionBudgets`):
  1. On TCP accept the connection takes a slot of the **pre-handshake budget**: at most 256 such
     connections in total and 8 per source (the IPv4 address, or the IPv6 /64; IPv4-mapped
     addresses unmapped, `limit.go:66-75`). A source that already holds 8 gets no slot: the
     relay closes the new TCP connection at once, without TLS. **Changed in v0.5.6, unchanged
     in v0.5.7** (`preAcquire`, `engine.go:475-499`): when all 256 slots are held and the source is below
     its 8, the new connection is no longer refused. The relay closes the **oldest**
     connection that still holds a slot (the one accepted first, whatever its source), takes
     that slot back and gives the new connection one, so the total stays at 256. Up to v0.5.5
     the new connection was closed instead, and a host that kept 256 idle connects open (32
     sources at 8 each) locked every node out of registering, "after a restart, a roam, or a
     lost stream" (upstream commit 8f1c33a). The connection that gives way sees its TCP
     connection closed before the TLS handshake completes, with no TLS alert and no reply; a
     client handles that like any failed connection attempt (§11.2).
  2. The TLS handshake must complete within **3 s** of the start of the connection's handler
     (`engine.go:548`); the pre-handshake slot is released when the handshake ends, successfully
     or not (once: a slot taken back in step 1 is not released again, `engine.go:501-517`). A
     slot is therefore held for about 3 s at most, and a connection that completes its
     handshake promptly is rarely the oldest.
  3. With a verified certificate and parsable identity the connection takes a slot of the **main
     budget**: at most 4096 in total and **4 per node id**. If either is full the relay closes the
     connection without any reply (`engine.go:564-568`). Four per node lets a client hold its old
     registration while it registers new tickets on a second connection (§11.2).
  4. From then the registration must be read and the reply written within **5 s**
     (`engine.go:569`).

  A relay MAY size these budgets differently. It SHOULD NOT refuse a new connection only
  because many unfinished handshakes are open, and it MUST keep allowing a node the
  concurrent connections of step 3.
- The client uses a 10 s context for DNS resolution + TCP connect + TLS handshake, then a separate
  10 s deadline for writing the registration and reading the reply (`relaynet.go:336,371`).

### 5.2 Registration request (node → relay)

Immediately after the handshake the client MUST send exactly one stream-framed (§3.11) JSON
object `api.RelayRegister` (`core/api/api.go:258-260`), unchanged from v0.2.x:

| JSON name | Type | Encoding | Required | Meaning |
|---|---|---|---|---|
| `tickets` | object | `SignedTickets` | yes | the bundle from the client's current network map (`NetMap.tickets`), byte-for-byte |
| `tickets.payload` | string | std base64 (padded) of the JSON `Tickets` bytes | yes | signed bytes |
| `tickets.sig` | string | std base64 of a 64-byte Ed25519 signature | yes | signature over the raw payload bytes |

The client MUST send the `payload` bytes exactly as received from the coordinator (the signature
covers those bytes, not a re-encoding). The relay parses with Go `encoding/json` (unknown fields
ignored; field names matched case-insensitively).

If the relay cannot read this first frame (EOF, the 5 s deadline, `L = 0` or `L` > 65535), it
closes the connection **without a reply** (`engine.go:570-573`). Only the JSON parse failure of a
frame that was read gets the `malformed registration` reply (§5.3 check 0).

`Tickets` (the decoded payload, `core/api/api.go:226-232`):

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `src_node` | string | node id | the node the bundle was issued to |
| `src_key` | string | std base64 of 32 bytes | its WireGuard public key |
| `dsts` | array of string | std base64 of 32-byte keys; `[]` when empty | keys it may send to |
| `issued` | string | RFC 3339 (Go `time.Time`, UTC, nanoseconds) | not checked by relays |
| `expires` | string | RFC 3339 | end of validity (= map `lease_expires`) |

Example registration (inside the 2-byte length prefix; the keys inside the payload and the
signature are abbreviated, so this example does not verify):

```json
{"tickets":{"payload":"eyJzcmNfbm9kZSI6Im4xIiwic3JjX2tleSI6IkFBQUEuLi4iLCJkc3RzIjpbIkJCQkIuLi4iXSwiaXNzdWVkIjoiMjAyNi0xMS0yMFQwMzowMDowMFoiLCJleHBpcmVzIjoiMjAyNi0xMS0yMVQwMzowMDowMFoifQ==","sig":"q2Vm...64 bytes base64...=="}}
```

### 5.3 Ticket validation (relay)

The relay MUST perform these checks, in this order, and refuse the registration at the first
failure with the given `error` string (`engine.go:387-424`):

| # | Check | Error string |
|---|---|---|
| 0 | the request JSON parses | `malformed registration` (`engine.go:578-579`) |
| 1 | the relay has a ticket public key (from coordinator sync or its cache) | `relay has no ticket key yet` |
| 2 | `Ed25519.Verify(ticket_key, payload, sig)` succeeds **and** the payload parses as `Tickets` JSON; the ticket key must be exactly 32 bytes | `bad ticket signature` |
| 3 | `tickets.src_node == node id of the TLS client certificate` | `tickets are for another node` |
| 4 | `now < tickets.expires` (relay clock) | `tickets expired` |
| 5 | `len(src_key) == 32` | `malformed tickets` |
| 6 | `src_key` is not on the denylist | `denied` |
| 7 | the client certificate's serial is not in `revoked_serials` (**new in v0.3.x**) | `certificate revoked` |

Notes:
- The signature is plain Ed25519 over the raw `payload` bytes, with **no context prefix**
  (unlike the network map, which uses `"subspace-netmap-v1\x00"`; `server/ca/ca.go:565-576`,
  `core/api/api.go:140,234-252`).
- **What binds the ticket to the connection is only check 3** (`src_node` = certificate node
  id). The relay does not know node WireGuard keys; `src_key` is taken from the ticket and becomes
  the registration's key. `issued` is not checked. `dsts` entries that are not 32 bytes are
  silently skipped (`engine.go:408-412`).
- The relay keeps exactly one ticket key. A registration verified under an older key stays valid
  after the key changes until it expires (`engine.go:237-244`).
- The `enabled` flag is **not** checked at registration: a disabled relay still accepts
  registrations (and answers Echo) but refuses Data with `Denied` (§8.2, `08` §7).

### 5.4 Registration reply (relay → node)

The relay MUST answer with one stream-framed JSON `api.RelayRegistered` (`core/api/api.go:263-268`),
unchanged from v0.2.x:

| JSON name | Type | Encoding | Meaning |
|---|---|---|---|
| `session` | string / null | std base64 of 16 bytes | session id (`null` on error) |
| `key` | string / null | std base64 of 32 bytes | session MAC key (`null` on error) |
| `expires` | string | RFC 3339 | = `tickets.expires`; `"0001-01-01T00:00:00Z"` on error |
| `error` | string | omitempty | non-empty means refused |

Success example:

```json
{"session":"q83vEjRWeJCrze8SNFZ4kA==","key":"3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","expires":"2026-11-21T03:00:00Z"}
```

Refusal example (the relay then closes the connection, `engine.go:583-588`):

```json
{"session":null,"key":null,"expires":"0001-01-01T00:00:00Z","error":"certificate revoked"}
```

A client MUST treat a non-empty `error` as refusal, and MUST treat `session` ≠ 16 bytes or `key`
≠ 32 bytes as a malformed answer (`relaynet.go:383-388`). After a successful reply both sides
clear the deadline and the connection carries relayproto frames (§3.11) until either side closes
it. If writing the reply fails, the relay drops the new registration (`engine.go:589-593`).

The relay MUST NOT write any relayproto frame on the stream before the registration reply: the
client parses the first frame it reads as `RelayRegistered` JSON. (The v0.5.7 relay makes the registration
visible to forwarding before writing the reply, so Deliver frames for the new registration may be
queued meanwhile; its stream writer starts only after the reply is written, `engine.go:425-434,
589-596`.) The registration's UDP session is likewise live before the reply, so a Bind that
overtakes the reply is accepted.

### 5.5 Session id, key and lifetime

- The relay MUST generate the 16-byte session id and the 32-byte MAC key from a CSPRNG for every
  successful registration (`engine.go:413-414`). Both counters (§3.12) start fresh with it.
- A registration is keyed by `src_key`. **The newest registration for a key wins**: an existing
  registration for the same key is removed and its TLS connection closed (`engine.go:425-434`);
  its session id stops working at once (its UDP frames are then silently dropped, §6.1).
- A registration ends when: its TLS connection closes, with or without a TLS close_notify
  (`engine.go:597,616-621`; a v0.5.7 client closes the socket without one in the cases of
  §11.2 and §11.7); its tickets
  expire (`now ≥ expires`; swept every 5 s, `engine.go:332-350`, and checked on every use,
  `engine.go:801,821,827`); it is superseded; its key becomes denylisted; or (**new**) its client
  certificate serial becomes revoked (both dropped at once on config apply, `engine.go:256-266`;
  test `TestRevokedCertificates`).
- The relay holds no state for a node after the registration ends, except per-node egress
  accounting (§9), which is kept per node id for the cap day.

---

## 6. UDP binding, Keepalive and Echo

### 6.1 Bind / Keepalive semantics (relay)

On a UDP Bind or Keepalive the relay (`engine.go:751-762,790-811`):

1. requires length exactly 44, a known session id, the registration not expired, a valid MAC with
   that session's key, and a counter the session's replay window accepts (§3.12); **otherwise it
   drops the datagram silently** (v0.2.x answered BadSession);
2. if the counter is greater than the counter of the Bind/Keepalive that last set the binding,
   sets the registration's UDP binding to the datagram's source address (IPv4-mapped addresses
   unmapped) and `lastSeen = now`. A delayed, reordered Bind from an old address cannot take the
   binding back.

Bind and Keepalive are **processed identically**; the distinction is advisory. A binding is
**fresh** while `now − lastSeen < 60 s` (`BindFresh`). The relay sends deliveries to a node's UDP
binding only while it is fresh (§8).

### 6.2 Client binding behaviour

- A client MUST send **Bind** to the relay's UDP endpoint immediately after registering (and after
  every re-registration) and then every 20 s while registered (`relaynet.go:488,525,553-567,576-602`).
- **Interop note:** the v0.5.7 client never sends `Keepalive` (`0x11`); it repeats `Bind` every
  20 s, each with the next counter. Relays MUST accept both. docs/relay.md says "Bind +
  Keepalive"; v0.5.7 sends Bind only.
- Bind is sent from the socket whose NAT mapping should receive deliveries: the WireGuard socket
  on the userspace datapath; the relay manager's own ephemeral UDP socket on the kernel datapath
  (§11.6).

### 6.3 Echo / EchoReply

- A relay MUST answer a well-formed Echo (exactly 35 bytes) with an EchoReply carrying the same
  txid and the source address the Echo arrived from, sent to that address, **subject to rate
  limits** (`engine.go:740-750`): the datagram first passes the per-source budget for all UDP
  frames (20 000/s, burst 20 000), then the per-source Echo budget (10/s, burst 20); beyond either
  it is dropped silently. Echo needs no registration, works while the relay is disabled, and is
  **not** counted against the cap (test `TestEcho`).
- A client sends an Echo with a fresh random txid to each relay's UDP endpoint right after
  registering and every 20 s **whether or not it is registered** (as soon as the UDP endpoint
  resolved) (`relaynet.go:553-574,576-602`). It remembers `(txid → relay, send time)`; entries older than
  20 s are discarded on the next tick (`relaynet.go:589-593`).
- On an EchoReply matching an outstanding txid the client records: `udpOK = now`,
  `rtt = now − sent`, `mapped = observed address` (`relaynet.go:612-626`). EchoReplies are
  matched by txid only, not by source address, and are not authenticated.

### 6.4 NAT classification (client)

`Manager.Mapped()` (`relaynet.go:895-936`): over all relays that have reported a mapping, collect
the distinct mapped `AddrPort`s and the relays' UDP host IPs. Result:

| Condition (in order) | `nat` |
|---|---|
| fewer than 2 distinct relay host IPs, or fewer than 2 relays with a mapping | `unknown` |
| exactly one distinct mapping | `endpoint-independent` |
| otherwise (mappings differ in address or port) | `symmetric` |

The mappings and classification are reported to the coordinator in `SyncRequest.mapped` and
`SyncRequest.nat` **only on the userspace datapath** (`daemon.go:388-390`); on the kernel datapath
the echo socket is not the WireGuard socket, so both fields are omitted. v0.5.7 never reports
`none`. A mapping, once learned, is kept until the relay object is replaced (when the relay's
description changes or it leaves the map; new tickets alone no longer replace it, §11.2). **New in
v0.3.x (coordinator):** a v0.5.7 coordinator offers a node's reported mappings to its peers as
direct candidates when the node reports `nat = endpoint-independent` (`04-netmap-and-policy.md`;
`server/coord/netmap.go:254-280`, `server/coord/coord.go:91-96`). Since v0.5.7 it first drops
a reported mapping that has an IPv6 zone or lies inside the deployment's `mesh_cidr`, as it
does for reported endpoints and observations (`04` §6.1).

---

## 7. Status codes

| Code | Name | Sent by relay when | resume_at | Client reaction (`relaynet.go:676-733`) |
|---|---|---|---|---|
| 1 | LimitReached | forwarding would exceed the daily cap (or cap = 0), or the sending node's daily share of it (§9) | next cap-day boundary | mark relay exhausted until `min(resume_at, now + 25 h)`; excluded from `Usable` |
| 2 | NotRegistered | dst has no live registration on this relay | 0 | mark dst unreachable via this relay for **5 s**; since v0.5.7 only if dst is a current peer and a frame for it went to this relay in the last 10 s (§7.1), else ignored |
| 3 | Denied | relay disabled; src or dst denylisted; dst ∉ sender's ticket `dsts` | 0 | as NotRegistered |
| 4 | BadSession | an authenticated Data frame whose registration was superseded or expired by the time it is forwarded | 0 | clear `udpOK`; since v0.5.7 drop the registration at once (the relay is not usable until the client has registered again) and close the connection's socket (§7.1). Up to v0.5.6: close the TLS connection, the registration staying listed until the reader ended |

The `dst` field is always the refused Data frame's dst. Statuses are sent **only in answer to an
authenticated Data frame** (UDP frames that passed MAC and replay checks, or stream Data). A relay
MUST NOT answer a frame that fails authentication (unknown session, bad MAC, replayed or
too-old counter, wrong length, expired registration) — v0.2.x answered those with BadSession to an
unauthenticated source; v0.3.x drops them silently (`engine.go:723-726`; test `TestBadSession`).
Over UDP, BadSession can therefore only arise from a race (the registration superseded or expired
between authentication and forwarding); on the stream it arises for Data still arriving on a
superseded connection.

A relay MUST NOT send a Status on success, for malformed frames (after authentication), for
frames dropped by the per-node rate limit (§8.4), for queue-full drops, or for Echo. UDP Status
frames go to the source address of the refused datagram, are MAC'd with the **sender's** session
key and carry the relay's next relay→node counter for that registration; they are limited to
20/s (burst 20) per node, and a Status over that budget is not sent (the counter is not consumed)
(`engine.go:772-783`). Stream Status frames go on the connection that carried the refused Data
and are not rate limited (`engine.go:610-612`).

A client matches a UDP Deliver/Status to a relay by comparing the datagram's source with each
relay's resolved UDP address (IPv4-mapped unmapped) and ignores it if none matches
(`relaynet.go:627-648`); it then requires a valid MAC under that relay's **current** session key
and a counter its replay window accepts (`relaynet.go:654-700`; test
`TestSpoofedRelayFramesDropped`). A relay MUST therefore send every UDP Deliver and Status **from
the address and port of its advertised `udp` endpoint** (the v0.5.7 relay writes everything through its
single listening socket, `engine.go:714-721`). EchoReplies are matched by txid only, but their
source still determines the NAT mapping the client learns. **Interop note:** the v0.5.7 relay binds the
wildcard address (`:41900`); on a multihomed host the kernel may pick a different source address
for replies than the one the `udp` endpoint resolves to; clients then silently drop every UDP
Deliver and Status while their Binds keep the relay's binding fresh, so traffic relayed to them
is lost. Operators SHOULD bind the advertised address (`--udp ADDR:PORT`).

**Interop note:** a v0.5.7 client reacts to **any** authenticated BadSession (UDP or stream),
whatever its `dst`, by dropping its registration and closing its connection; it reconnects
after its per-relay back-off, which is reset to 2 s after every session that registered
(§11.2).

**Interop note:** a LimitReached whose `resume_at` is 0 (or ≥ 2⁶²) sets the exhaustion time to
"none", so it excludes the relay for no time at all (`relaynet.go:707-711`). Relays MUST send the
next day boundary.

### 7.1 What a client believes of a Status (changed in v0.5.7)

(`handleFrame`, `relaynet.go:676-687`; `status`, `relaynet.go:702-733`; `prune` and `sent`,
`relaynet.go:735-761`; `Send`, `relaynet.go:788-790`; test `TestStatusFloodBounded`,
`client/relaynet/frames_test.go:81-128`; upstream finding #34.)

A Status reaches these rules only after §7's checks: on UDP from the relay's address, with a
valid MAC under the current session key and a counter the window accepts; on the stream, from
the relay's own connection. A relay is authenticated but not trusted with the client's memory
or its choice of path, so:

**NotRegistered (2) and Denied (3)** are applied only if all of these hold, and are otherwise
ignored without any effect (on UDP the counter has been consumed by then):

1. `dst` is a **current peer** of the client (a WireGuard key in its current map; the
   predicate that filters deliveries, §8.3).
2. The client **sent this relay a frame for `dst` within the last 10 s** (`statusWindow`).
   `Send` notes the destination and the time whenever it hands a frame for `dst` to this relay
   over UDP or to its stream queue (§11.3), also when the queue then turns out to be full;
   the time kept for a destination is refreshed at most once a second, so the window is
   measured from a moment up to 1 s before the last frame.
3. There is room: a relay object holds at most **4096** destinations marked unreachable and at
   most 4096 destinations remembered as sent to (`maxTracked`). When a new destination would
   go over either bound, entries that have run out are removed first (marks whose 5 s are
   over, sent-to notes older than 10 s); if the table is still full, the frame's destination
   is not noted, or the Status is not applied.

Then `dst` is marked unreachable through this relay for 5 s (`unreachableFor`), as before. The
same clean-up runs for every relay every 20 s, with the keepalive tick.

Up to v0.5.6 every authenticated NotRegistered or Denied was applied, for any 32-byte `dst`, and
its entry was never removed: a relay could make a node remember one more entry with every
Status frame, without bound, and could mark any key unreachable.

**BadSession (4):** `udpOK` is cleared, and if the relay object has a connection, its
registration is dropped at once: no connection, no send queue, not registered. `Usable` (§11.4)
leaves the relay out and `Send` fails with `relay unavailable` until a new registration is
installed. The connection's socket is closed without a TLS close_notify (§11.2). The session
then ends and the relay object registers again after its back-off.

**LimitReached (1)** is applied as before, whatever its `dst` and whether or not a frame was
sent: the relay is left out of `Usable` until `min(resume_at, now + 25 h)`.

**Interop notes for relays.**

- A relay MUST send a NotRegistered or Denied only in answer to a Data frame, naming that
  frame's `dst` (§7), and SHOULD send it at once. A v0.5.7 client ignores one that names a key
  it did not just send to, or that arrives more than 10 s after its last frame for that key.
  A relay built to §8.2 already does this.
- A Status that a v0.5.7 client ignores changes nothing for it; the destination stays usable
  through the relay, and what moves the peer elsewhere is then the missing handshake (§11.8).

---

## 8. Forwarding

### 8.1 Accepting Data

- **UDP Data** (`engine.go:763-783`): the relay MUST first pass the datagram through the
  per-source budget (§6.3), then authenticate it (session known, registration not expired, MAC
  valid, counter accepted by the window); any failure → silently dropped. Then it parses it
  (§3.7); a malformed frame is dropped silently. The source address of a Data datagram is **not**
  checked against, and does not update, the binding.
- **Stream Data** (`engine.go:598-613`): parsed in stream form; malformed → ignored. The sender is
  the registration of that connection.

### 8.2 Decision order (`engine.go:816-875`)

For a Data frame from registration `src` to key `dst`, the relay MUST evaluate, under one lock:

1. `src` is no longer the current registration for its key, or `now ≥ src.expires` →
   **BadSession**.
2. relay not enabled, **or** `src.key` denylisted, **or** `dst` denylisted, **or** `dst` ∉
   `src`'s ticket `dsts` → **Denied**. (Only the **sender's** tickets are consulted; the
   destination's tickets need not list the sender. Coordinator tickets include reply-only peers
   for that reason.)
3. no registration for `dst`, or it has expired → **NotRegistered**.
4. If `dst` has a valid UDP binding and `now − dst.lastSeen < 60 s`: build the UDP Deliver
   `(dst session key, dst.tx + 1, src.key, channel, payload)` and charge `len(Deliver)` bytes
   (§8.4 order); if the rate limit refuses → drop silently; if the share or the cap refuses →
   **LimitReached**(next day); else increment `dst.tx` and send the datagram to the binding.
5. Otherwise (no fresh binding): build the stream Deliver and charge `2 + len(Deliver)` bytes; same
   refusals; else enqueue on `dst`'s TLS stream. If the stream's 512-frame queue is full or
   closed, the frame is dropped and the charge **refunded** (cap and share; the rate-limit tokens
   are not returned); no Status is sent.

The relay MUST forward payload and channel byte unmodified and MUST NOT forward to a destination
other than `dst`. A node may send to itself only if its own key is in its tickets (the coordinator
never includes it).

### 8.3 Delivery path choice

The delivery path is chosen per frame, by the **destination's** binding freshness only, regardless
of how the source sent. A client MUST therefore accept Deliver frames both on UDP (at the
address it bound) and on its TLS stream. A client MUST drop deliveries whose `src` is not one of
its current peers (**new in v0.3.x**, upstream finding #19; `relaynet.go:673`, `daemon.go:1407-1409`;
test `TestUnknownSourceDropped`).

### 8.4 Rate limits (relay, new in v0.3.x)

Per frame, `takeLocked` (`engine.go:857-875`) applies, in this order:

1. **Per-node rate:** a token bucket per sending node id, refilled at `NodeRate` bytes/s
   (default 12 500 000) with capacity `max(2 000 000, NodeRate/4)` (default 3 125 000). A frame
   whose size exceeds the tokens left is **dropped silently** (no Status, nothing counted), like
   congestion. `NodeRate` is not configurable from the command line or environment in v0.5.7.
2. **Per-node share:** if `NodeShare < 1`, a node's bytes today plus this frame may not exceed
   `floor(cap × NodeShare)`; otherwise → **LimitReached**, and `cap_reached_total` is incremented.
   `NodeShare` comes from `RELAY_NODE_SHARE` (default `25%`, §9). Per-node byte counts are kept in
   memory per node id, reset at the cap-day boundary and lost on restart.
3. **Daily cap** (§9) → **LimitReached**.

Other limits: per source address (IPv4 address or IPv6 /64), all UDP datagrams 20 000/s (burst
20 000) before any MAC is computed, and Echo 10/s (burst 20); UDP Status 20/s (burst 20) per node;
connection budgets (§5.1); the 512-frame per-stream queue; the 10 s stream write timeout (a
stalled reader's connection is closed, `engine.go:669-682`); frame size limits. Each limiter table
holds at most 65 536 keys; a new key arriving when the table is full (after pruning buckets that
have refilled, at most once a second) is refused (`limit.go:28-54`): for the per-source budget
that means the datagram is dropped.

---

## 9. Daily egress cap and per-node share (relay)

Source: `relay/engine/usage.go`, `engine.go:181-190,311-371,857-882`.

- **Configuration:** `RELAY_DAILY_CAP` (default `1GB`), `RELAY_NODE_SHARE` (**new**, default
  `25%`) and `RELAY_DAY_UTC_OFFSET` (default `+09:00`), parsed at start
  (`relay/cmd/relay/main.go:203-215`).
  - Cap grammar: trim, upper-case; optional suffix `TB`(10¹²) `GB`(10⁹) `MB`(10⁶) `KB`(10³) `B`(1)
    (decimal units); the number is a base-10 unsigned integer or a non-negative float (result
    truncated); spaces between number and unit allowed (`"2 kb"` = 2000). `0` refuses all
    relaying. Overflow (> about 1.8×10¹⁹) is an error (`usage.go:18-44`).
  - Share grammar (`main.go:505-518`): trim; a number with an optional `%` suffix (`25%` = 0.25,
    `0.25` = 0.25); MUST be `> 0` and `≤ 1` (else the relay refuses to start). `100%` / `1`
    disables the per-node limit.
  - Offset grammar: `Z` or `UTC`, or `±HH`, `±HHMM`, `±HH:MM` with `HH ≤ 14`, `MM ≤ 59`. Fixed
    offsets only; IANA zone names are rejected (`usage.go:48-74`).
- **What counts:** only bytes the relay sends in **Deliver** frames: the whole UDP Deliver frame
  (`len(Deliver)` = 61 + payload since v0.3.x; IP/UDP headers not counted), and `2 + len(Deliver)`
  = 39 + payload for the stream (length prefix included; TLS overhead not counted). Echo replies,
  Status frames, registration replies and refused frames do not count. Bytes are charged when the
  frame is handed to the UDP socket or the stream queue; a failed UDP write, or a queued stream
  frame whose connection later fails, is **not** refunded (only a full or closed queue at enqueue
  time is, §8.2). The same bytes count toward the sending node's share.
- **Admission:** a frame is sent only if `bytes_today + size ≤ cap` (the relay never exceeds the
  cap) and the node's share allows it (§8.4). Otherwise the relay sends **LimitReached** with
  `resume_at` = the next `00:00` in the configured offset, as Unix seconds (e.g. offset `+09:00`,
  refused at `2026-11-20T10:00Z` → `resume_at = 2026-11-20T15:00:00Z`; test `TestCap`), and
  increments `cap_reached_total` by one **per refused frame** (cap or share; test
  `TestNodeShare`).
- **Day boundary:** the cap day is the calendar date (`YYYY-MM-DD`) of `now` in the fixed offset.
  When it differs from the stored day (checked on every charge, flush, snapshot and sync request),
  the counter and all per-node counts reset to 0 (cap_reached_total is cumulative and never
  resets) (`usage.go:103-110`, `engine.go:185-188`).
- **Warning (informative):** a log line once per day when bytes reach 80 % of the cap.
- **Persistence:** `usage.json` = `{"day","bytes","cap_reached_total"}` in the state directory,
  written atomically (temp file, fsync, rename, directory fsync) **every 5 s if changed** and on
  shutdown; loaded at start, so a restart within the same day resumes the counter (test
  `TestUsagePersistsAcrossRestart`). Up to 5 s of counting can be lost on a crash. Per-node counts
  are not persisted.
- The usage is reported to the coordinator with every relay sync (`08` §4).

---

## 10. Hole punching (node ↔ node)

Source: `client/relaynet/magicsock.go`, `client/daemon/daemon.go:1444-1470`.

- Only the **userspace datapath** punches: its WireGuard socket is wrapped by `relaynet.Sock`,
  which demultiplexes relayproto frames (magic) from WireGuard and answers Punch. **New in
  v0.3.x:** a Linux node with no public address on any interface uses the userspace datapath by
  default so that it can punch (`daemon.go:1559-1576`; `-kernel` overrides; see `05-datapath.md`).
- Every control frame's source address is **unmapped** (`::ffff:a.b.c.d` → `a.b.c.d`) before it is
  used (`magicsock.go:106-109`). This fixes the v0.2.1 hazard "IPv4 hole punching doesn't complete
  on the userspace datapath" (upstream commit fd38d8d; test `TestPunchConfirmsOnDualStackSocket`).
- **Responder:** a node receiving a well-formed Punch (exactly 64 bytes) on its WireGuard socket
  MUST answer only if `from` is one of its **current peers** and the MAC verifies under
  `punch_key(own key, from)`; it then sends, to the datagram's (unmapped) source address,
  `PunchAck(txid = the Punch's txid, observed = that source address)` MAC'd with the same key
  (`magicsock.go:111-121`). Anything else gets **no answer** (test `TestPunchAuthenticated`), so a
  scanner learns nothing, not even the node's WireGuard key.
- **Prober:** every round (when more than 30 s have passed since the last round, checked every
  1 s) the node sends, for every peer currently in relay mode (§11), one Punch with a fresh random
  txid, `from` = its own WireGuard key, MAC'd with the pair's punch key, from its WireGuard socket
  to each of that peer's direct candidates (≤ 4; §11.1: since v0.5.7 built only from the map
  endpoints the client can use) (`daemon.go:1463-1468`, `paths.go:352-362`,
  `magicsock.go:188-209`). Outstanding probes older than 30 s are forgotten.
- **Confirmation:** a PunchAck counts only if its txid matches an outstanding probe, its (unmapped)
  source address equals the address probed, and its MAC verifies under the probed peer's punch
  key (`magicsock.go:122-142`; test `TestForgedPunchAckIgnored`). Then the probe is forgotten and
  the candidate is recorded as **confirmed** for that peer (only if the peer is still in relay
  mode). The `observed` field of PunchAck is not used by v0.5.7.
- Kernel-datapath nodes neither send nor answer Punch (the kernel owns their WireGuard socket and
  drops non-WireGuard datagrams). Nodes older than v0.2.0 do not answer Punch either; v0.2.x nodes
  speak relayproto version 1 and neither side answers the other's probes (§13).

---

## 11. Client path selection

### 11.1 Inputs

From each network map (`daemon.go:582-628`):

- per peer, **direct candidates** = `[pickEndpoint(usable, self.public_addr, local
  prefixes)]` followed by `usable` in map order, de-duplicated (invalid addresses dropped)
  and truncated to the first **4** (`paths.go:143-178`); see `05-datapath.md` for `pickEndpoint`.
  **Changed in v0.5.7:** `usable` is the peer's `endpoints` from the map after the client's own
  filter (`usableEndpoints`, `daemon.go:592-594,689-710`), which leaves out an entry that is
  invalid, has an IPv6 zone or port 0, or whose address is unspecified, multicast, loopback,
  link-local or inside one of the map's `mesh_ranges`, unmaps IPv4-mapped addresses and drops
  duplicates. The rule itself is specified in `04-netmap-and-policy.md` §12; the same list gives
  the peer's PQ addresses (`06` §7.2). Up to v0.5.6 the candidates were built from
  `peer.endpoints` as received. These candidates are what path selection walks (§11.5) and
  what punch probes are sent to (§10);
- `NetMap.relays` and `NetMap.tickets`, given to the relay manager only if the map is not
  quarantined and its lease has not expired; otherwise the manager is given no relays (all relay
  connections close) (`daemon.go:617-621`);
- the current peer set (`Paths.Has`), used to filter deliveries and punch probes, and the map's
  `revoked_serials`, used to refuse relay certificates (§5.1).

### 11.2 Relay manager lifecycle

- `Update(relays, tickets)` (`relaynet.go:189-228`): relays that disappeared or whose JSON
  description changed are stopped (their connection closed; since v0.5.7 by closing the socket,
  without a TLS close_notify, `relaynet.go:245-256`), and all relays are stopped if
  `tickets` is absent. **Changed in v0.3.x:** if only the tickets' `payload` bytes differ from the
  previous map's, a running relay is **not** restarted: it is handed the new tickets and
  re-registers them **over a second connection while the first keeps serving** (upstream commit
  626eaca; test `TestNewTicketsKeepRelayUsable`). Tickets carry `issued = map build time`, so every
  map a node receives triggers such a re-registration with every relay. Up to v0.5.6 a node
  received one for every version of the mesh, whatever had changed. **Since v0.5.7** the
  coordinator sends a node a map only when it changes something for that node, when the lease
  the node holds is half over (12 h), or when the coordinator has no record of what the node
  holds (`03-node-api.md` §5.9; `08` §6.2), so a v0.5.7 coordinator's nodes re-register far
  less often. Relays MUST tolerate frequent
  re-registration and a node briefly holding two connections; the newest-wins rule (§5.5) drops
  the older one.
- `Reregister()` (**new in v0.4.1**, `client/relaynet/relaynet.go:274-286`): makes every running
  relay register again the same way (second connection first). The client calls it after every
  successful node-certificate renewal (03 §7.1), so a registration made with a certificate the
  coordinator just retired (rename, identity change) is replaced before the relay drops it.
- Per relay (`relaynet.go:299-536`):
  1. Requires a `tls` endpoint (the first one listed); a relay without one is never used.
  2. Resolves the TLS host (IP literal or DNS name, first address used) and, if present, the first
     `udp` endpoint's host (first address, unmapped) — the UDP address is fixed for this
     connection attempt.
  3. TLS-dials with the node certificate, `ServerName = relay.identity`, TLS 1.3, pinned root,
     revocation check (§5.1).
  4. Registers (§5.2), installs session/key (counter 0, fresh replay window and, since v0.5.7,
     a new send queue for this connection, §11.3), sends Bind + Echo at once (§6), and starts
     the connection's reader and, since v0.5.7, its writer.
  5. Reads stream frames (Deliver, Status) until the connection ends. When new tickets arrive, or
     **30 s before `expires`**, it registers again on a **new** connection; on success it installs
     the new session, starts the new connection's reader and writer, closes the old connection
     (a TLS close), waits for the old reader to end and sends Bind + Echo for the new session;
     on failure it keeps the current registration and tries again after `min(5 s, expires − 30 s −
     now)`, but never sooner than 1 s (so every second once within 30 s of `expires`).
     (Up to v0.5.6 the new connection was read only after the old one had been closed. Frames
     still waiting in the old connection's queue when it is closed are lost.)
  6. When the connection fails or closes: the registration is cleared if that connection still
     held it, then wait the backoff and repeat with the relay object's
     **current** tickets. The backoff is 2 s, doubling to 60 s across consecutive failures, and
     **reset to 2 s** after any session in which the relay accepted a registration (v0.2.1 never
     reset it).
- Every 20 s for every relay: the per-destination clean-up of §7.1 (v0.5.7), Bind (if
  registered, next counter) and Echo (if the UDP address is known).
- **How the client ends a connection (v0.5.7).** Since v0.5.7 the client can end a connection by
  closing its TCP socket without sending a TLS close_notify (`hangUp`, `relaynet.go:254-256`),
  because a close_notify is a write and "can block for seconds on a relay that stopped
  reading". It always does so after a BadSession (§7.1) and after a failed stream write
  (§11.7), and it may do so when a relay object is stopped (the relay left the map or its
  description changed, the map has no tickets, the daemon shuts down), depending on which of
  two goroutines closes first. The old connection of a re-registration (step 5) is still
  closed with a TLS close. A relay MUST treat a connection that ends without close_notify
  like any other closed connection (§5.5).

### 11.3 Sending through a relay (`relaynet.go:412-441,763-804`)

- UDP is used when `now − udpOK < 60 s` (an EchoReply arrived within the last 60 s), the UDP
  address is valid, and the relay is registered: send the UDP-form Data (session, next counter,
  MAC) to the relay's UDP address, from the shared socket (§11.6).
- Otherwise, if the relay has a registered TLS connection: the stream-form Data,
  length-prefixed, is put on that connection's **send queue** (**changed in v0.5.7**). The
  queue holds 256 frames (`sendQueue`). The sender never waits: if the queue is full the frame
  is dropped (`relay send queue full`), "as a full socket buffer would". One writer per
  connection takes the frames in order and writes each with a **5 s write deadline**
  (`writeTimeout`); what a failed or timed-out write does is in §11.7.
- Otherwise: the send fails (`relay unavailable`) and the datagram is dropped.
- In the first two cases the destination and the time are noted for §7.1.

Up to v0.5.6 the sender itself wrote the frame to the TLS connection, under a per-connection
lock and with the same 5 s deadline. The senders are the datapath's own goroutines
(WireGuard's on the userspace datapath, the forwarder's on the kernel datapath, the PQ
engine's), so a relay that registered a node and then stopped reading its stream held up all
of that node's traffic through it, 5 s per frame, and its connection stayed installed after
the write had failed (upstream finding #35; test `TestStalledRelayNeverBlocksSend`,
`client/relaynet/relaynet_test.go:206-274`). The frames a relay receives are the same; they
arrive in the order they were queued.

### 11.4 Relay choice (`relaynet.go:808-854`, `paths.go:94-103,286-304`)

`Usable(dst)` lists relays that are registered, not exhausted (`now > exhaustedUntil`) and not
marked unreachable for `dst` (`now > unreachable[dst]`), sorted, **since v0.5.7**, first by
whether the relay is **stalled** (`now < stalledUntil`, §11.7): relays that are not come before
those that are; then by `priority` ascending, then
measured echo RTT ascending (no RTT yet = 1 h), then name. A stalled relay is still in the
list: it is used when no other relay is usable. A UDP path
is not required for a relay to be usable.

The relay for a packet is chosen **per packet** (WireGuard datagrams and PQ messages alike) by
`RelayFor(peer)`: **since v0.5.7** the first relay of `Usable(peer)` that is not passed over
for that peer (§11.8); if every usable relay is passed over, `Usable(peer)[0]`; if none is
usable, the packet is dropped. Up to v0.5.6 it was always `Usable(peer)[0]`. `RelayFor` also
notes, per peer, which relay it chose and when, which is what §11.8 goes by.

### 11.5 Per-peer state machine (`paths.go:200-284`)

Modes: `direct`, `punched`, `relay`. Every 1 s `Evaluate` reads each peer's current WireGuard
endpoint and last-handshake time from the datapath and computes, per peer:

- `live` = a handshake within the last 150 s;
- `onRelay` = the endpoint is the peer's relay endpoint (virtual address on userspace, loopback
  forwarder socket on kernel; §11.6);
- `since` = when the mode was last set (initialized on first evaluation).

First matching rule wins:

| # | Condition | Action |
|---|---|---|
| 1 | live ∧ onRelay ∧ a punch-confirmed address exists | set endpoint = confirmed address, mode `punched`, clear confirmation (WireGuard keeps its session; the peer roams to us) |
| 2 | live ∧ onRelay | mode `relay` (no change) |
| 3 | live (direct) | mode stays `punched` if it was, else `direct`; remember endpoint |
| 4 | mode ∈ {direct, punched} ∧ not live | if `now − since < 5 s`: wait. Else if another candidate remains: advance to the next candidate (mode `direct`). Else: wrap to candidate 0, record reason "no handshake on any direct address", and if `Usable(peer)` is non-empty set the relay endpoint (mode `relay`), else set candidate 0 again (mode `direct`) |
| 5 | mode = relay ∧ not live | if `now − since < 15 s`: wait. Else (**changed in v0.5.7**, §11.8): if packets for the peer went to a relay in the last 15 s, pass that relay over for this peer; if another usable relay is then not passed over, stay in mode `relay` and reset `since` (the next relay gets its 15 s; no endpoint change); otherwise clear the peer's marks. Unless it stayed on a relay: if the peer has candidates, go back to candidate 0 (mode `direct`); otherwise just reset `since`. Up to v0.5.6: after the 15 s straight back to candidate 0 |

Endpoint changes are pushed to the datapath (`SetEndpoint`) only when the endpoint actually
changes. Initial endpoint when a peer is first configured: the last endpoint set, else candidate
0, else the relay endpoint (`paths.go:181-195`).

Effective timeline for a peer with N ≤ 4 candidates, R usable relays and no handshake: about
`5 s × N` walking candidates, then 15 s on each relay in turn, best first (v0.5.7; one relay
only, the best, up to v0.5.6), then back to candidate 0, repeating. With a live relayed
session the peer stays on the relay and is probed every ~30 s (§10); a confirmed punch moves it to
`punched`.

**Keeping a punched endpoint (new in v0.3.x, upstream commit f52905a;** `paths.go:318-339`): for
**15 s** after a peer was switched to `punched`, WireGuard datagrams that still arrive from that
peer through a relay are injected into the userspace datapath as coming from the punched direct
address instead of the peer's virtual address. Otherwise WireGuard, which roams to the source of
every authenticated packet, would roam back to the relay before the peer had seen our direct
packets, and the switch would never stick. After 15 s relayed packets again appear from the
virtual address, so a broken direct path heals by roaming back to the relay. This is local
behaviour; it needs nothing from the peer or the relay.

Note: docs/relay.md describes "re-check the lowest-priority relay every 60 s"; v0.5.7 has no such
timer — relay choice is re-evaluated per packet (§11.4), status-driven exclusions last 5 s or
until `resume_at` (at most 25 h), a stalled relay goes last for 1 to 15 minutes (§11.7) and a
relay that gave a peer no handshake is passed over for that peer for 10 minutes to 1 hour
(§11.8).

### 11.6 Datapath integration

**Userspace datapath** (`magicsock.go`): one UDP socket (the WireGuard port) carries WireGuard,
relayproto frames and punch probes. Inbound datagrams starting with the magic are handled as
control (Punch → PunchAck; PunchAck → confirmation; everything else → relay manager); others go to
WireGuard (`magicsock.go:81-148`). A relayed peer's WireGuard endpoint is a **virtual address**
in `fd73:7562:7370::/48` (ULA, never routed): bytes 12..15 hold a per-peer counter (from 1, stable
for the daemon session), port `1` for WireGuard and `2` for PQ (`paths.go:32-140`). WireGuard
writes to a virtual address become `Data(channel 1)` via `RelayFor(peer)` (§11.4; `magicsock.go:223-240`);
Deliver(channel 1) from a current peer is injected into WireGuard as if received from the source
peer's virtual address (or its punched address, §11.5), so WireGuard roaming moves peers between
paths without new handshakes.

**Kernel datapath** (`forwarder.go`): the kernel owns the WireGuard socket, so:
- the relay manager uses its **own** ephemeral UDP socket (all addresses, OS-chosen port) for
  Echo, Bind, UDP Data and receiving Deliver/Status (`relaynet.go:147-172`);
- for each relayed peer the forwarder opens a UDP socket on `127.0.0.1:<ephemeral>` and that
  becomes the peer's kernel WireGuard endpoint. Datagrams arriving there **from
  `127.0.0.1:<wg port>` only** are sent as `Data(channel 1)` to the peer via `RelayFor(peer)`;
  other sources are ignored. Deliver(channel 1) from the peer is written from that same socket to
  `127.0.0.1:<wg port>`, so the kernel sees a consistent endpoint and roams to a direct address by
  itself when the peer appears there. Sockets are opened only for current peers (**new**) and
  closed for peers no longer in the map (`forwarder.go:35-99`).
- No punching and no Mapped/NAT reporting on this datapath.

**PQ messages** (both datapaths, `daemon.go:596-604,1403-1404,1428-1437`): each peer's PQ
endpoint list starts with its virtual PQ address (`…:2`); PQ frames addressed there are sent as
`Data(channel 2)` via `RelayFor(peer)`, and Deliver(channel 2) is injected into the PQ exchange as
coming from the source's virtual PQ address. PQ framing is in `06-pq-psk.md`.

**Deliveries from non-peers** (both datapaths): the relay manager drops every Deliver whose `src`
is not a current peer before handing it to the datapath (`relaynet.go:673`, `IsPeer` =
`daemon.go:1407-1409`), so a misbehaving relay cannot make a node allocate virtual addresses,
sockets or goroutines for arbitrary keys.

### 11.7 A relay that stops taking frames on its stream (new in v0.5.7)

(`serve`, `relaynet.go:408-441`; `writeFailed`, `relaynet.go:443-474`; `Usable`,
`relaynet.go:825-840`; tests `TestStalledRelayNeverBlocksSend`,
`client/relaynet/relaynet_test.go:206-274`, and `TestPathsPriorityAndCap`,
`client/relaynet/paths_test.go:107-116`; upstream finding #35.)

When the writer of a relay's TLS connection (§11.3) gets an error from a write, or the write
is not taken within 5 s:

1. **If that connection is still the relay's registration, the registration is dropped at
   once:** no connection, no send queue, not registered. `Usable` leaves the relay out and
   `Send` fails with `relay unavailable` until a new registration is installed; the relay's
   error text becomes `write: <error>`. If the connection is not the registration any more
   (the old connection during a re-registration, §11.2), nothing else changes.
2. The connection's socket is closed without a TLS close_notify. If it held the registration,
   that ends the session; the relay object waits its back-off (2 s after a session that
   registered) and registers again (§11.2 step 6).
3. **If the error was a timeout** (the relay did not take the bytes within the 5 s) and step 1
   applied, the relay is also marked **stalled** until `now + hold`. The hold is 1 minute
   (`stallHold`) the first time and twice the previous hold each further time (2, 4, 8
   minutes), at most 15 minutes (`maxStallHold`); it starts again at 1 minute when more than 1
   hour (`stallForget`) has passed since the end of the previous hold. The client logs `relay
   stopped reading its stream`. A write that fails for another reason (the connection was
   reset or closed) marks nothing.

While it is stalled, a relay that has registered again is usable but sorts after every relay
that is not stalled, whatever its priority (§11.4): peers use it only when they have no other
usable relay. Upstream's reason: the relay "would otherwise swallow traffic again as soon as it
is back". The mark is kept per relay object, in memory; it is lost when the relay's description
changes or the daemon restarts.

What leads up to it: a relay that stops reading lets the client's TCP send buffer fill; one
write then blocks for 5 s and times out. Until then up to 256 frames wait in the queue and
further frames are dropped (§11.3); the frames in the queue at that moment are lost. Only the
stream is watched. While a relay's UDP path is fresh (§11.3), Data goes over UDP, nothing is
written to the stream, and a relay that drops what it is given is found only by the missing
handshakes (§11.8).

**Interop note (relays).** A relay MUST keep reading the stream of every registered connection
(§12.1 item 14). One that pauses long enough for a v0.5.7 client's write to wait 5 s loses
that client's registration and, once the client is back, carries its traffic only when no other
relay can, for 1 to 15 minutes. The v0.5.7 relay reads each stream in its own goroutine and
does not wait for a destination while it reads (the delivery queue of §8.2 drops instead),
so it does not meet this against a v0.5.7 client in normal operation. A client up to v0.5.6
gave such a relay its write deadline too, but on the datapath's goroutines, and kept the relay
first in line.

### 11.8 Passing a relay over for one peer (new in v0.5.7)

(`paths.go:25-29,82-103,248-281,286-304`; test `TestPathsNextRelayWhenNoHandshake`,
`client/relaynet/paths_test.go:119-199`; upstream finding #35.)

Up to v0.5.6 a peer that got no handshake on its relay went back to its direct candidates
after 15 s and then to the same relay again: the best usable one. A relay that accepted a
node's frames and delivered nothing (or that the peer could not reach) kept that pair apart
although another relay could have carried them. v0.5.7 keeps, per peer:

- `relay`, `lastAsk`: the relay `RelayFor` last chose for a packet to the peer, and when;
- `avoid[name] = (until, hold)`: relays passed over for this peer.

**Marking** (rule 5 of §11.5: mode `relay`, no live handshake, `now − since ≥ 15 s`). If a relay
was chosen for this peer and `now − lastAsk < 15 s` (`tryRelayFor`), that is, packets for the
peer did go to a relay during the wait, the relay last chosen is passed over:

```
hold  = 10 min                      # relayAvoidFor: no mark for this relay yet, or its last one
                                    # ended more than 1 h ago
      = min(2 · previous hold, 1 h) # otherwise (maxRelayAvoid): 20 min, 40 min, 1 h, 1 h, …
until = now + hold
```

Then:

- if `Usable(peer)` contains a relay that is not passed over (`now ≥ until`, or no mark), the
  peer **stays in relay mode** and `since = now`. Its datapath endpoint does not change; its
  next packet goes to that relay (§11.4), which gets 15 s in its turn;
- otherwise every usable relay has had its turn. All of the peer's marks are **cleared** (the
  peer is probably offline, which says nothing about any relay) and the peer goes back to
  direct candidate 0, or, without candidates, stays where it is with `since = now`.

If no packet for the peer went to a relay in those 15 s (nothing was sent to it), no relay is
marked and the peer goes back to direct as in v0.5.6.

**Choosing** (`RelayFor`, §11.4): the first relay of `Usable(peer)` that is not passed over;
when all are, the best usable one.

Properties:

- Marks are per peer: a relay passed over for one peer still carries the others. They are in
  memory, kept for as long as the peer stays in the map, and keyed by relay **name**.
- A mark ends only by time or by the clearing above; a handshake through another relay does
  not end it. When it ends, the peer's packets go to that relay again if it is the best usable
  one. If the relay still delivers nothing, what the node sends to that peer is lost from then
  on, until the peer's last handshake is 150 s old and the peer counts as not live (§11.5);
  rule 5 then passes the relay over again at once (`since` has not moved), for twice as long,
  and the next relay takes over. A relay that keeps dropping one pair's traffic therefore
  costs that pair up to 150 s after 10 minutes, again after 20 and 40 more, and then once an
  hour. (Derived from the code; upstream's test covers the first hold, its doubling, the
  return to the best relay when a mark ends, and the clearing.)
- The 5 s exclusion after a NotRegistered or Denied (§7.1) works as before, per destination
  and inside `Usable`: while it lasts, `RelayFor` cannot choose that relay. The relay rule 5
  marks is the one chosen for the peer's last packet, whichever that was (§15).
- Nothing here is visible to a relay or to the peer except which relay a node's frames arrive
  through.

---

## 12. Normative requirements summary

### 12.1 Relay MUST

1. Listen on UDP and TCP; require TLS 1.3 with a verified client certificate chaining to the
   pinned mesh root, present its relay identity chain, and extract the node identity with the
   `ParseIdentity` rules (§5.1).
2. Read exactly one registration (≤ 65535 bytes, stream-framed JSON) after the handshake, validate
   it in the order of §5.3 (including the revoked-serial check), and answer with
   `RelayRegistered` (§5.4); close the connection after a refusal.
3. Generate a fresh random 16-byte session id and 32-byte MAC key per registration; let the newest
   registration per WireGuard key win and close the superseded connection; allow a node at least
   two concurrent connections so it can re-register before dropping the old one.
4. Verify the length, session, expiry, truncated HMAC-SHA-256 MAC (constant time) and counter
   (1024-frame replay window, after the MAC) of every UDP Bind, Keepalive and Data frame, and drop
   failures **silently** (§3.12, §6.1, §7). The window MUST give an answer for every counter,
   2⁶⁴−1 included (§3.12; relays before v0.5.4 hang on it).
5. Treat Bind and Keepalive identically: set the binding to the source address and refresh
   `lastSeen`, but only for a counter above the one that last set the binding.
6. Answer well-formed (35-byte) Echo with EchoReply to its source, regardless of registration,
   enablement or cap, rate limited per source, and not count it as egress.
7. Apply the forwarding decision order of §8.2 exactly, including Status codes and `resume_at`;
   send Status only for authenticated Data.
8. Deliver over UDP only to a binding refreshed within the last 60 s, with the destination's
   session MAC and the next relay→node counter, else over the destination's TLS stream; never
   block forwarding on a slow stream (bounded queue, drop + refund).
9. Enforce the daily egress cap and per-node share as specified in §9 (bytes counted, never
   exceed, fixed-offset day, persisted counter), and send LimitReached with the next day boundary.
10. Drop registrations whose tickets expired (at least every 5 s and on every use) and, at once,
    registrations whose key becomes denylisted or whose certificate serial becomes revoked.
11. Forward payload and channel unmodified; accept only channels 1 and 2 and payloads ≤ 1500 bytes;
    reject stream frames of length 0 or > 4096 after registration by closing the connection.
12. Ignore non-Data frames on the stream and unknown/malformed/unauthenticated UDP frames without
    replying.
13. Write the registration reply before any other frame on the stream (§5.4), and send every UDP
    EchoReply, Deliver and Status from the address and port of its advertised `udp` endpoint (§7).
14. (**For clients on v0.5.7 or later.**) Keep reading the stream of every registered
    connection: a client whose stream write is not taken within 5 s drops its registration and
    puts the relay behind all others for 1 to 15 minutes (§11.7). Treat a connection that ends
    without a TLS close_notify like any other closed connection (§5.5, §11.2). Send
    NotRegistered and Denied only in answer to a Data frame, with that frame's `dst`, and
    without delay: such a client ignores any other (§7.1).

### 12.2 Client MUST

1. Connect to every relay in a non-quarantined, unexpired map that has a `tls` endpoint, verify the
   relay certificate against the pinned root and `relay.identity`, refuse it if its serial is in
   the map's `revoked_serials`, and present its node certificate chain (TLS 1.3).
2. Send the map's `tickets` verbatim as `RelayRegister` in the first stream frame, and refuse to
   use a reply with an `error` or wrong-length `session`/`key`.
3. Re-register before `expires` (v0.5.7: 30 s before) and whenever the map's tickets change; it
   SHOULD do so on a new connection before closing the old one (v0.5.7 does).
4. Send Bind to the relay's UDP endpoint right after registering and at least every 20 s (relays
   consider a binding fresh for only 60 s), from the socket on which it wants deliveries, with a
   counter that starts at 1 for each registration and grows by one per UDP frame (Bind and Data).
5. Use UDP Data only while the UDP path is confirmed (EchoReply within 60 s), otherwise use the TLS
   stream; accept Deliver on both.
6. Accept a UDP Deliver or Status only from a relay's UDP address, with a valid MAC under that
   relay's current session key and a counter its replay window accepts (a window that gives an
   answer for every counter, 2⁶⁴−1 included: §3.12; clients before v0.5.4 hang on it); drop
   deliveries from keys that are not current peers.
7. Honour Status: LimitReached → stop using that relay until `resume_at` (v0.5.7: at most 25 h);
   NotRegistered/Denied → avoid that relay for that destination for a while (v0.5.7: 5 s, and
   only when the Status answers a frame the client sent to that destination, a current peer,
   through that relay within the last 10 s: §7.1);
   BadSession → re-register (v0.5.7: the relay is not used until it has).
8. Choose relays by `priority` ascending first (v0.5.7 tie-breaks: RTT, then name; and it puts
   a relay whose stream stalled behind all others, and passes a relay over for a peer it gave
   no handshake: §11.4, §11.7, §11.8).
9. Treat relayed WireGuard and PQ payloads exactly as if received directly from the peer (they are
   authenticated end to end; the Deliver `src` key only selects the peer).
10. On the userspace datapath, answer only authenticated Punch frames from current peers with an
    authenticated PunchAck (§3.10, §10), and confirm a punch only from an authenticated PunchAck
    from the probed address (compared unmapped).
11. Report `mapped`/`nat` only when the echoes were sent from the WireGuard socket.
12. (**New in v0.5.7; SHOULD.**) Not let a relay decide what the client remembers or where its
    traffic waits: apply a NotRegistered or Denied only for a current peer it just sent to
    through that relay, and bound the state kept per relay (§7.1); never wait for a relay's
    stream on the path that sends datagrams (§11.3); stop using a relay whose stream no
    longer takes frames (§11.7); and try another relay for a peer that gets no handshake
    through the one in use (§11.8). None of this is needed to interoperate with a relay that
    behaves; all of it is local, and a relay cannot tell whether a client does it.

---

## 13. Compatibility (informative but relevant to interop)

- **relayproto version 2 is not compatible with version 1, and there is no negotiation.** The
  version is the third magic byte; v0.3.x nodes and relays send `"SR" 0x02` and treat anything
  else as "not a relay frame", and v0.2.x ones do the reverse (`relayproto.go:34-38`; v0.2.1 contract, `07` §3).
  The registration (JSON over TLS, §5.2–5.4) did not change, so across versions **registration
  succeeds but nothing else works**:
  - a **v0.3.x client with a v0.2.x relay** registers, but its Bind and Echo (UDP) and its stream
    Data are ignored by the relay, and the relay's stream Deliver/Status (version 1) are ignored by
    the client. The client never gets an EchoReply, so it sends over the stream; the relay counts
    as **registered and usable** (`Usable` does not require UDP), so peers whose direct paths fail
    are moved onto it and their traffic is silently lost; because no Status ever comes back, a
    client up to v0.5.6 never steers to another relay. A v0.5.7 client does, peer by peer: after
    15 s without a handshake it passes that relay over for the peer and uses the next usable
    relay, if its map has one, and comes back to the first when the mark ends (§11.8; derived
    from the code, not run against a v0.2.x relay). The same holds for a **v0.2.x client with a
    v0.3.x relay**, except that a v0.2.x client has no such rule.
  - relayed traffic between a v0.2.x node and a v0.3.x node is impossible through either kind of
    relay (each relay speaks only one version, and each node only one).
  - punch probes are ignored across versions (a v0.3.x node never answers an SR1 Punch; a v0.2.x
    node passes an SR2 Punch to WireGuard, which drops it).

  A deployment SHOULD therefore upgrade all relays and all clients together. During a mixed period
  a relay that a client cannot speak to is worse than none when it has the better `priority`. The
  coordinator does not filter relays by version (`server/coord/netmap.go:151-176`); `serves`
  (`08` §3) is the only lever (e.g. serve upgraded tranches only from upgraded relays).
- Clients older than v0.2.0 do not register with relays and do not answer Punch. A v0.5.7 node
  relaying to such a peer gets `NotRegistered` and keeps walking direct candidates and, in
  turn, its relays (§11.8). Since
  v0.5.5 no path carries traffic between the two in any case: they have no PQ PSK (`06` §10.2).
- A v0.1.x coordinator sends maps without `relays`/`tickets`; a v0.5.7 client then runs no relay
  connections (`Update(nil, nil)`), and path selection keeps retrying direct candidates.
- The PQ exchange over a direct path is unaffected by the relayproto change (`06` §10).
- **Among relayproto-2 releases** (v0.3.x … v0.5.7) nodes and relays interoperate in every
  combination; v0.5.4 changed no frame and no rule that a peer numbering its frames from 1 can
  observe, and v0.5.5, v0.5.6 and v0.5.7 change nothing in this protocol (v0.5.5's relay is the v0.5.4
  code; v0.5.6's differs only in how it treats connections before the TLS handshake, §5.1;
  v0.5.7's relay engine is v0.5.6's, and its client differs only in the local rules of §7.1,
  §11.3, §11.4, §11.7 and §11.8). The one
  difference is the replay window's last counter (§3.12): relays and clients before v0.5.4 can
  be stopped by a registered peer that sends it.
- **v0.5.7 clients with relays from v0.3.x to v0.5.6, and v0.5.7 relays with clients from
  v0.3.x to v0.5.6:** nothing on the wire differs, in either direction. Neither side has to
  be upgraded first.

---

## 14. Interop notes and docs/code differences (summary)

- **Interop note:** relayproto v2 (v0.3.x) and v1 (v0.2.x) do not interoperate; cross-version
  registrations succeed and then black-hole relayed traffic (§13).
- **Interop note:** registrations > 65535 bytes are silently truncated by the v0.5.7 client (§3.11).
- **Interop note:** the client reads the registration *reply* with a 4096-byte limit; a relay
  must keep the reply small (it is ~150 bytes).
- **Interop note:** v0.5.7 clients send Bind every 20 s and never Keepalive (§6.2).
- **Interop note:** every map a node receives re-registers it with every relay, over a second
  connection (§11.2; a v0.5.7 coordinator sends a node far fewer maps than earlier ones did);
  a relay must allow a node more than one connection (v0.5.7 relays allow 4).
- **Interop note:** a LimitReached with `resume_at = 0` excludes the relay for no time (§7).
- **Interop note (v0.5.7 clients):** a NotRegistered or Denied is believed only for a current
  peer the client sent to through that relay in the last 10 s (§7.1); a relay whose stream
  takes no frame for 5 s loses the registration and goes behind all other relays for 1 to 15
  minutes (§11.7); a relay that gives a peer no handshake in 15 s is passed over for that peer
  for 10 minutes to 1 hour (§11.8); connections can end without a TLS close_notify (§11.2).
  A full client send queue (256 frames) drops frames instead of delaying them (§11.3).
- **Interop note:** relays and clients from v0.3.x to v0.5.3 hang on a MAC-valid frame with
  counter 2⁶⁴−1 that follows one within 1023 below it; fixed in v0.5.4 (§3.12).
- **Interop note:** Echo is the only unauthenticated relay answer; it is padded (35 → ≤ 35 bytes)
  and rate limited, so it no longer amplifies. EchoReply is unauthenticated, so an on-path
  attacker can still forge the mapping a client learns (and reports to the coordinator).
- Fixed since v0.2.1: IPv4 hole punching on the userspace datapath (§10); BadSession reflection to
  unauthenticated sources (§7); the never-reset reconnect backoff (§11.2); every new map closing
  all relay connections before re-registering (§11.2).
- docs/relay.md vs v0.5.7 (the doc was not changed in v0.5.7):
  - the doc's client rule "NotRegistered/unreachable → next; re-check the lowest-priority
    relay every 60 s" describes neither the 10 s condition on a Status (§7.1) nor the per-peer
    pass-over of 10 minutes to 1 hour (§11.8); it does not mention the send queue or the
    stalled-relay ordering (§11.3, §11.7); these exist only in code and here;
  - the doc gives the pre-handshake budget (256, 8 per source) but not what a full one does;
    the relay closes its oldest connection to admit the new one (since v0.5.6, §5.1);
  - usage flush every 5 s (doc: "fsynced at least every 10 s");
  - kernel-datapath echoes go from a separate ephemeral socket and no Mapped/NAT is reported (doc:
    "from the PQ socket (kernel datapath)");
  - no 60 s relay re-check timer;
  - userspace socket code is `client/relaynet/magicsock.go` (doc: `client/magicsock`);
  - per-node rate burst: the doc says "100 Mbit/s, 2 MB burst"; the code's bucket is
    `max(2 MB, rate/4)` = 3.125 MB at the default rate (`engine.go:174`);
  - "`Status(BadSession)` on the TLS stream only": the relay can also send it over UDP in the race
    of §7 (MAC'd, to an authenticated sender);
  - "v0.2.1 nodes' unauthenticated probes (wire version SR1) are ignored; punching is an
    optimisation, relays still work": relays do **not** work between v0.2.x and v0.3.x either
    (§13).

## 15. Open questions

- Ticket key rotation: v0.5.7 has no rotation mechanism (see `08` §5); behaviour during a rotation
  (relays keep one key; registrations verified under the old key survive until expiry, new
  registrations with old-key tickets fail with `bad ticket signature`) is derived from code, not
  exercised by any test. With make-before-break re-registration (§11.2) a client whose new
  registration is refused keeps its old one until it expires.
- `RelayRegistered.expires` equals the ticket expiry; the client does not check it against its own
  clock beyond scheduling re-registration (a timer of at least 1 s).
- The relay→node counter is shared by Deliver and Status; it is taken under the relay's lock but
  the datagram is written after the lock is released (`engine.go:832-840`), so concurrent UDP
  frames can leave slightly out of counter order; the 1024-frame window absorbs this. A from-scratch relay should keep counters strictly increasing per
  session.
- A LimitReached is still applied from any authenticated Status, with no check that the client
  sent the relay anything (§7.1); v0.5.7 tightened only NotRegistered and Denied. A relay can
  thus take itself out of a client's list for up to 25 h, which harms nobody but its own users.
- §11.8's mark is put on the relay `RelayFor` chose last for the peer, at the moment rule 5
  runs. If the choice changed within the 15 s (the first relay became unusable, a mark ended),
  the relay marked is the newer one, although it had less than 15 s. No upstream test covers
  that; it costs that relay its hold, 10 minutes or more, for that one peer.
- Whether a v0.5.7 client's stream writes can stall for 5 s against a healthy relay under
  load was not measured. The relay's reader does not wait for destinations (§11.7), so it is
  not expected.

---

## 16. Test vectors

[`vectors/relayproto/`](vectors/relayproto/) builds every frame type independently and checks it
byte for byte against the snapshot's `core/relayproto` (builders, `CheckMAC`, `SessionOf`,
`ParseDeliver`, `ParseStatus`, `PunchKey` from both sides); `go run .` with the `replace` in its
`go.mod` pointing at upstream `a622154`; full output in
[`expected-output.txt`](vectors/relayproto/expected-output.txt). **v0.5.7 changes no vector:**
`core/relayproto` is unchanged, `main.go` and `expected-output.txt` are the files of v0.5.6
(only the comment in `go.mod` names the new commit), and the generator, run against this
release's source, prints that file byte for byte.

Inputs: session id `000102…0f`; session MAC key `seq(0x20, 32)` = `2021…3f`; txid `a0a1…ab`;
WireGuard private keys `seq(0x10, 32)` (node I) and `seq(0x30, 32)` (node R), giving
`WG_I = d89e3bad…67ff66` and `WG_R = 34e42d4a…8e5847` (the same keys as `06` §9); payload
`040000 00dead`; observed address `198.51.100.7:41641`; `resume_at` 2026-11-21T15:00:00Z.

| Frame | Bytes (hex) |
|---|---|
| Echo (35) | `53520201` `a0a1a2a3a4a5a6a7a8a9aaab` `00`×19 |
| EchoReply, IPv4 (23) | `53520202a0a1a2a3a4a5a6a7a8a9aaab04c6336407a2a9` |
| Bind, counter 1 (44) | `53520210000102030405060708090a0b0c0d0e0f0000000000000001ae834f36d20864110a2f7c6136fa30bf` |
| Data UDP, counter 3, dst `WG_R`, channel 1 (83) | `53520220000102030405060708090a0b0c0d0e0f0000000000000003` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `01` `04000000dead` `7ceb7f710cf4fb67a0e1c59dddb17da8` |
| Deliver UDP, counter 1, src `WG_I` (67) | `535202210000000000000001` `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` `01` `04000000dead` `3668e8e654ad192d37be3e55c6eeab33` |
| Status UDP, counter 2, LimitReached, dst `WG_R` (69) | `535202220000000000000002` `01` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `000000006b01b1f0` `34be25665a7da8a52ee0a8807a713381` |
| Status stream, NotRegistered (45) | `5352022202` `34e42d4af5ef94a07a3a84201b889d4cd1a743cb27b11b6a10438a8feb8e5847` `0000000000000000` |
| `punch_key(I, R)` | `9592c34da9d08ea54c8bb72edfa27192790b43ad011c0057b26f260816f3c878` |
| Punch from I (64) | `53520230` `d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66` `a0a1a2a3a4a5a6a7a8a9aaab` `b7e2882f748e62bb90bee4f2ea59ed19` |
| PunchAck, IPv4 (39) | `53520231a0a1a2a3a4a5a6a7a8a9aaab04c6336407a2a9` `4524efe163e04100331177e317a1338b` |
